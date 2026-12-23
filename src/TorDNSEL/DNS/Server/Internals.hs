-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.DNS.Server.Internals
-- License     : Public domain (see LICENSE)
--
-- Maintainer  : tup.tuple@googlemail.com
-- Stability   : alpha
-- Portability : non-portable (pattern guards, GHC primitives)
--
-- /Internals/: should only be imported by the public module and tests.
--
-- Implements a DNS server thread that answers DNS queries for exit list
-- information, as described in @doc/torel-design.md@:
--
-- [Query type 1, \"ip-port\"]
--   @{IP1}.{port}.{IP2}.ip-port.{zone}@ is listed iff {IP1} is a Tor exit
--   that permits connections to {port} on {IP2}.
--
-- [Query type 2, \"list\"]
--   @{IP}.{listname}.list.{zone}@ is listed iff {IP} is a Tor exit that
--   permits connections to any member of the operator-configured list
--   {listname}.
--
-- [Query type 0, \"exit\"]
--   @{IP}.{zone}@ is listed iff {IP} is a Tor exit (one whose exit policy
--   permits connections somewhere). This is the form of the Tor Project's
--   own exit list service; TXT records give the relays' fingerprints.
--
-- [Query type 3, \"me\"]
--   @{IP}.{port}.me.{zone}@ is listed iff {IP} is a Tor exit that permits
--   connections to {port} on the host that sent the query. Because the answer
--   depends on who asks, it is sent with a TTL of zero so that resolvers
--   don't hand it to other clients.
--
-- Listed names have an A record of 127.0.0.2 and a TXT record explaining the
-- listing. Unlisted names are NXDOMAIN; names that are a proper prefix of a
-- valid query exist as empty non-terminals (NOERROR with no data), which keeps
-- resolvers using QNAME minimisation (RFC 9156) working.
--
-- Queries are answered over UDP and TCP (RFC 7766). Over UDP, responses can
-- be rate limited per client network ('rateLimit').
--
-----------------------------------------------------------------------------

-- #not-home
module TorDNSEL.DNS.Server.Internals where

import Prelude hiding (log)
import qualified Control.Exception as E
import Control.Monad (when, guard, forever)
import Data.Bits ((.|.), (.&.), shiftL, shiftR)
import Data.IORef (IORef, newIORef, readIORef, atomicModifyIORef')
import qualified Data.ByteString.Char8 as B
import Data.ByteString (ByteString)
import Data.Char (toLower, toUpper, isDigit, isHexDigit, digitToInt)
import qualified Data.List as L
import qualified Data.Map as M
import qualified Data.Set as S
import Data.Maybe (isJust, isNothing)
import Data.Time.Clock.POSIX (POSIXTime, getPOSIXTime)
import Data.Word (Word32)
import Network.Socket (Socket, HostAddress, HostAddress6, SockAddr(..), accept)
import Control.Concurrent (threadDelay)
import qualified Control.Concurrent as C

import TorDNSEL.ConnLimit
import TorDNSEL.Control.Concurrent.Link
import TorDNSEL.Control.Concurrent.Util
import TorDNSEL.DNS
import TorDNSEL.Directory (encodeBase16RouterID)
import TorDNSEL.ExitList
import TorDNSEL.Log
import TorDNSEL.NetworkState
import TorDNSEL.NetworkState.Types
import TorDNSEL.Util

-- | The DNS server configuration.
data DNSConfig
  = DNSConfig
  { dnsSockets    :: ![Socket]     -- ^ The server's bound UDP sockets.
  , dnsTCPSockets :: ![Socket]     -- ^ The server's listening TCP sockets.
  , dnsAuthZone :: !DomainName     -- ^ The zone we're authoritative for.
  , dnsMyName   :: !DomainName     -- ^ The domain name where we're located.
  , dnsSOA      :: !ResourceRecord -- ^ Our SOA record.
  , dnsNS       :: !ResourceRecord -- ^ Our own NS record.
  -- | The A record we return for our authoritative zone.
  , dnsA        :: !(Maybe ResourceRecord)
  -- | Operator-configured lists of destinations for \"list\" queries.
  , dnsLists    :: !NamedLists
  -- | Responses per second allowed over UDP to each client network, or 0
  -- for no limit (see 'rateLimit').
  , dnsRateLimit :: !Int
  -- | Answer \"me\" queries about the client subnet a resolver gives us
  -- (RFC 7871) rather than about the resolver.
  , dnsClientSubnet :: !Bool
  -- | An action invoked with bytes received and sent for recording statistics.
  , dnsByteStats :: !(Int -> Int -> IO ())
  -- | A statistics tracking action invoked with each response.
  , dnsRespStats :: !(ResponseType -> IO ()) }

instance Eq DNSConfig where
  x == y = all (\(===) -> x === y)
    [ eq dnsSockets, eq dnsTCPSockets, eq dnsAuthZone, eq dnsMyName, eq dnsSOA
    , eq dnsNS, eq dnsA, eq dnsLists, eq dnsRateLimit, eq dnsClientSubnet ]
    where
      eq :: Eq b => (a -> b) -> a -> a -> Bool
      eq = on (==)

-- | The response type reported in statistics. 'Positive' and 'Negative' are for
-- valid DNSEL queries.
-- 'Limited' counts queries we didn't answer fully because of the rate
-- limit (truncated or dropped).
data ResponseType = Positive | Negative | Other | Limited

-- | A handle to the DNS server.
newtype DNSServer = DNSServer ThreadId

instance Thread DNSServer where
  threadId (DNSServer tid) = tid

-- | An internal type for messages sent to the DNS server thread.
data DNSMessage
  = Reconfigure (DNSConfig -> DNSConfig) (IO ()) -- ^ Reconfigure the DNS server
  | Terminate ExitReason -- ^ Terminate the DNS server gracefully

-- This is to please the Exception instance.
instance Show DNSMessage where
  showsPrec _ (Terminate a)     = ("Terminate " ++) . shows a
  showsPrec _ (Reconfigure _ _) = ("Reconfigure" ++)

instance E.Exception DNSMessage

-- | Given an initial 'DNSConfig', start the DNS server and return a handle to
-- it. Link the DNS server to the calling thread.
startDNSServer :: DNSConfig -> IO DNSServer
startDNSServer initConf = do
  log Info "Starting DNS server."
  limiter <- newIORef emptyRateLimiter
  conns <- newTCPConnections
  fmap DNSServer . forkLinkIO $ E.mask $ \restore ->
    loop limiter conns restore initConf
  where
    loop :: IORef RateLimiter -> TCPConnections -> (forall a. IO a -> IO a)
         -> DNSConfig -> IO ()
    loop limiter conns restore conf = do
      -- The TCP server runs in its own thread for the current config, and is
      -- restarted whenever we're reconfigured. The connections it serves are
      -- counted across restarts.
      tcp <- forkIO . restore $ runTCPServer conns conf
      r <- (E.tryJust fromExitSignal . restore $
              runServerWith (dnsSockets conf) (dnsByteStats conf)
                            (dnsUDPAdmit limiter conf))
             -- We're about to be replaced by a new server: leave it the
             -- listening sockets.
             `E.onException` (killThread tcp >> closeTCPConnections conns)
      killThread tcp
      case r of
        Left (_,Reconfigure reconf signal) -> do
          let newConf = reconf conf
          when (conf /= newConf) $ do
            log Notice "Reconfiguring DNS server."
            -- Connections still being served would answer from the old
            -- config. Close them; clients will reconnect.
            closeTCPConnections conns
          -- Sockets the new config doesn't use any more.
          mapM_ closeSocket [ sk | sk <- dnsSockets conf
                                 , sk `notElem` dnsSockets newConf ]
          mapM_ closeSocket [ sk | sk <- dnsTCPSockets conf
                                 , sk `notElem` dnsTCPSockets newConf ]
          signal
          loop limiter conns restore newConf
        Left (_,Terminate reason) -> do
          log Info "Terminating DNS server."
          closeTCPConnections conns
          exit reason
        Right _ -> loop limiter conns restore conf -- impossible

-- | Reconfigure the DNS server synchronously with the given function. If the
-- server exits abnormally before reconfiguring itself, throw its exit signal in
-- the calling thread.
reconfigureDNSServer :: (DNSConfig -> DNSConfig) -> DNSServer -> IO ()
reconfigureDNSServer reconf (DNSServer tid) =
  sendSyncMessage (throwTo tid . exitReason . Reconfigure reconf) tid

-- | Terminate the DNS server gracefully. The optional parameter specifies the
-- amount of time in microseconds to wait for the thread to terminate. If the
-- thread hasn't terminated by the timeout, an uncatchable exit signal will be
-- sent.
terminateDNSServer :: Maybe Int -> DNSServer -> IO ()
terminateDNSServer mbWait (DNSServer tid) =
  terminateThread mbWait tid (throwTo tid $ exitReason $ Terminate NormalExit)

-- | Accept connections on the TCP socket and serve each in its own thread
-- ('serveTCPConnection'): at most 'maxTCPConnections' at a time, and at most
-- 'maxTCPConnectionsPerNetwork' from one client network, a few times that
-- from the larger networks around it (see "TorDNSEL.ConnLimit"), so that
-- one client can't take them all. Connections beyond that are closed
-- right away; clients will retry. Connections are closed after
-- 'maxTCPQueriesPerConnection' queries, or when idle for 'tcpIdleTimeout', or
-- only 'tcpBusyIdleTimeout' when more than half the connections are in use
-- (RFC 7766, section 6.2.3).
runTCPServer :: TCPConnections -> DNSConfig -> IO ()
runTCPServer (TCPConnections active threads) conf =
  -- One thread accepts on each listening socket; they're killed with this
  -- one.
  case dnsTCPSockets conf of
    [] -> forever $ threadDelay maxBound
    l0 : ls -> E.bracket (mapM (fork . acceptOn) ls) (mapM_ C.killThread)
                         (const $ acceptOn l0)
  where
    fork io = C.forkIOWithUnmask $ \unmask -> unmask io

    reserve addr = atomicModifyIORef' active $ \(n, perNet) ->
      case reserveConn maxTCPConnectionsPerNetwork addr perNet of
        Just perNet' | n < maxTCPConnections -> ((n + 1, perNet'), True)
        _                                    -> ((n, perNet), False)
    release addr = atomicModifyIORef' active $ \(n, perNet) ->
      ((n - 1, releaseConn addr perNet), ())
    idle = do
      (n, _) <- readIORef active
      return $ if 2 * n > maxTCPConnections then tcpBusyIdleTimeout
                                            else tcpIdleTimeout

    -- Masked, so that being killed (on reconfiguration) between accepting a
    -- connection and handing it to its thread doesn't lose the socket or
    -- leave the connection counted for good. Waiting for one can still be
    -- interrupted.
    acceptOn listener = forever . E.mask_ $ do
      r <- E.try $ accept listener
      case r of
        -- E.g. too many open files. Don't spin.
        Left (e :: E.IOException) -> do
          log Warn "Accepting a DNS connection over TCP failed: " e
          threadDelay 1000000
        Right (sock, addr) -> do
          ok <- reserve addr
          if not ok
            then closeSocket sock
            else do
              let done = closeSocket sock >> release addr
                  serve = serveTCPConnection sock addr idle
                            maxTCPQueriesPerConnection
                            (dnsByteStats conf) (dnsHandler conf)
              -- The thread registers itself before it can be interrupted,
              -- so that closeTCPConnections finds it.
              _ <- (C.forkIOWithUnmask $ \unmask -> do
                     tid <- C.myThreadId
                     atomicModifyIORef' threads $ \ts -> (S.insert tid ts, ())
                     unmask (ignoreErrors serve) `E.finally` do
                       atomicModifyIORef' threads $ \ts ->
                         (S.delete tid ts, ())
                       done)
                     `E.onException` done
              return ()

    -- A connection that fails (e.g. the client resets it) concerns no-one
    -- else.
    ignoreErrors io = io `E.catch` \(_ :: E.IOException) -> return ()

-- | The DNS over TCP connections being served: how many, from which client
-- networks, and the threads serving them.
data TCPConnections =
  TCPConnections !(IORef (Int, ConnCounts)) !(IORef (S.Set C.ThreadId))

newTCPConnections :: IO TCPConnections
newTCPConnections =
  TCPConnections <$> newIORef (0, emptyConnCounts) <*> newIORef S.empty

-- | Close every connection being served. Each thread uncounts its connection
-- as it ends.
closeTCPConnections :: TCPConnections -> IO ()
closeTCPConnections (TCPConnections _ threads) =
  mapM_ C.killThread . S.toList =<< readIORef threads

-- | How many connections are being served (for tests).
tcpConnectionCount :: TCPConnections -> IO Int
tcpConnectionCount (TCPConnections active _) = fst <$> readIORef active

-- | How many DNS over TCP connections we serve at the same time.
maxTCPConnections :: Int
maxTCPConnections = 128

-- | How many of them may come from one client network (an IPv4 /24 or an
-- IPv6 /56).
maxTCPConnectionsPerNetwork :: Int
maxTCPConnectionsPerNetwork = 8

-- | How many queries we answer on one connection before closing it.
maxTCPQueriesPerConnection :: Int
maxTCPQueriesPerConnection = 100

-- | How long, in microseconds, a DNS over TCP connection may be idle.
tcpIdleTimeout :: Int
tcpIdleTimeout = 10 * 1000000

-- | ... and when more than half of the connections are in use.
tcpBusyIdleTimeout :: Int
tcpBusyIdleTimeout = 2 * 1000000

-- | How to answer a UDP datagram from the given source, with the per-client
-- rate limit applied: with 'dnsHandler', with a truncated response, or not at
-- all ('Nothing'). This is decided when the datagram arrives, before it's
-- queued (see 'runServerWith'), so that a flood from one client doesn't take
-- the queue's places from others.
dnsUDPAdmit
  :: IORef RateLimiter -> DNSConfig -> SockAddr
  -> IO (Maybe (Message -> IO (Maybe Message)))
dnsUDPAdmit limiter conf src
  | dnsRateLimit conf <= 0 || isLoopback src =
      return . Just $ dnsHandler conf src
  | otherwise = do
      now <- getPOSIXTime
      decision <- atomicModifyIORef' limiter $ \rl ->
        let (d, rl') = rateLimit (dnsRateLimit conf) now src rl in (rl', d)
      case decision of
        Allow -> return . Just $ dnsHandler conf src
        -- A truncated response makes a real client retry over TCP, which
        -- can't be spoofed; it's no bigger than the query.
        Slip  -> return . Just $ \msg -> do
          dnsRespStats conf Limited
          return . Just . truncateMessage $
            msg { msgQR = True, msgAA = False, msgRA = False
                , msgAD = False, msgAdditional = [] }
        Drop  -> dnsRespStats conf Limited >> return Nothing

-- | A stateful wrapper for 'dnsResponse'.
dnsHandler :: DNSConfig -> SockAddr -> Message -> IO (Maybe Message)
{-# INLINE dnsHandler #-}
dnsHandler conf src msg
  -- draft-arends-dnsext-qr-clarification-00
  | msgQR msg = return Nothing
  | otherwise = do
      now <- getPOSIXTime
      ns <- readNetworkState
      let (typ,resp) = dnsResponse conf src msg now ns
      dnsRespStats conf typ
      return $ Just resp

-- | Given our config data, the address a query came from and the query itself,
-- parse the exit list query contained therein and generate an appropriate DNS
-- response based on our knowledge of the current state of the Tor network.
dnsResponse :: DNSConfig -> SockAddr -> Message -> POSIXTime -> NetworkState
            -> (ResponseType, Message)
{-# INLINE dnsResponse #-}
dnsResponse c src msg now ns = withEDNS $ case () of
  _ | msgOpCode msg /= StandardQuery -- RFC 3425
    -> (Other, r { msgAA = False, msgRCode = NotImplemented
                 , msgAnswers = [], msgAuthority = [dnsSOA c] })
    -- RFC 6891: at most one OPT record, owned by the root
    | badOPT
    -> (Other, r { msgAA = False, msgRCode = FormatError
                 , msgAnswers = [], msgAuthority = [] })
    -- RFC 6891: we only speak EDNS version 0
    | Just e <- edns, ednsVersion e > 0
    -> (Other, r { msgAA = False, msgRCode = fst badVersRCode
                 , msgAnswers = [], msgAuthority = [] })
    -- malformed EDNS options (RFC 6891, section 7) or client subnet option
    -- (RFC 7871, section 7.1.1)
    | Just e <- edns, isNothing (ednsOptions e) || badSubnet
    -> (Other, r { msgAA = False, msgRCode = FormatError
                 , msgAnswers = [], msgAuthority = [] })
    -- draft-koch-dns-unsolicited-queries-01
    | isNothing mbQLabels
    -> (Other, r { msgAA = False, msgRCode = Refused
                 , msgAnswers = [], msgAuthority = [dnsSOA c] })
    -- Our data is all in class IN; QCLASS * asks for that too.
    | qc /= IN, qc /= AnyClass -> (Other, nxDomain soa)
    -- a request matching our authoritative zone
    | Just [] <- mbQLabels -> case qt of
        TA | Just a <- dnsA c
             -> (Other, noErr { msgAnswers = [a], msgAuthority = [dnsNS c] })
        TNS  -> (Other, noErr { msgAnswers = [dnsNS c], msgAuthority = [] })
        TSOA -> (Other, noErr { msgAnswers = [dnsSOA c]
                              , msgAuthority = [dnsNS c] })
        -- RFC 8482: answer ANY with one RRset, not all of them, so that
        -- ANY queries can't be used to amplify a flood.
        TAny -> (Other, noErr { msgAnswers = [dnsSOA c]
                              , msgAuthority = [dnsNS c] })
        _    -> (Other, emptyAnswer soa)
    | Just qLabels <- mbQLabels -> case parseExitListQuery (dnsLists c) qLabels of
        -- an empty non-terminal on the way to a valid query
        PartialQuery -> (Other, emptyAnswer soa)
        NoSuchName   -> (Other, nxDomain soa)
        FullQuery query
          | isListed query     -> positive query
          -- There may be IPv6 names below this one, and NXDOMAIN would deny
          -- those too (RFC 8020).
          | hasNamesBelow query -> (Negative, emptyAnswer (soaFor query))
          | otherwise          -> (Negative, nxDomain (soaFor query))
    | otherwise -> (Other, nxDomain soa) -- impossible
  where
    badOPT = malformedOPT msg
    -- Which of several OPT records would we answer? None: a FORMERR without
    -- one, as a server that didn't speak EDNS would send.
    edns | badOPT    = Nothing
         | otherwise = findEDNS msg
    withEDNS (typ,resp) = case edns of
      Nothing -> (typ, resp)
      Just e  -> (typ, resp { msgAdditional =
                                [ednsRecord ext (ednsDO e) subnetReply] })
        where ext | ednsVersion e > 0 = snd badVersRCode
                  | otherwise         = 0

    -- The client subnet option (RFC 7871). A "me" query is about the client
    -- the resolver asks for, so its answer depends on the subnet, which we
    -- say with a scope equal to the source prefix; other answers don't
    -- depend on it (scope 0).
    subnetData = edns >>= ednsOptions >>= lookup clientSubnetOption
    subnet = subnetData >>= parseClientSubnet
    badSubnet = isJust subnetData && isNothing subnet
    useSubnet q = dnsClientSubnet c && isMeQuery q && isJust subnet
    subnetReply = case subnet of
      Just cs | rCodeOK -> [(clientSubnetOption, renderClientSubnet cs
                               { csScopePrefix = if usedSubnet
                                                   then csSourcePrefix cs
                                                   else 0 })]
      _ -> []
    rCodeOK = not badSubnet
    usedSubnet = case mbQLabels >>= Just . parseExitListQuery (dnsLists c) of
      Just (FullQuery q) -> useSubnet q
      _                  -> False

    -- The IPv4 address the destination of a "me" query is, if any: the
    -- client subnet's address if we use it, otherwise the asker's.
    requester q
      | useSubnet q = subnet >>= clientSubnetIPv4
      | otherwise   = requesterIPv4 src
    -- ... and whether it's an IPv6 host. (IPv6 exit policies are summaries
    -- by port, so its address doesn't matter.)
    requesterIs6 q
      | useSubnet q = isJust (subnet >>= clientSubnetIPv6)
      | otherwise   = isJust (requesterIPv6 src)

    isListed q = case q of
      IPExit6 a     -> a == testAddress6 || isExitTo6 now ns a DestAny6
      IPPort6 a _ p -> a == testAddress6 || isExitTo6 now ns a (DestPort6 p)
      IPMe6 a p     -> a == testAddress6 ||
                       requesterIs6 q && isExitTo6 now ns a (DestPort6 p)
      _ -> queryAddr q == testAddress ||
           maybe False (isExitTo now ns (queryAddr q))
                 (queryDestination (dnsLists c) (requester q) q)

    positive q
      | qt `elem` [TA, TTXT, TAny] =
          (Positive, noErr { msgAnswers = [rr | (t,rr) <- records, wanted t]
                           , msgAuthority = [dnsNS c] })
      -- RFC 2308
      | otherwise = (Positive, emptyAnswer (soaFor q))
      where
        records = [ (TA,   A name (ttlFor q) testAddress)
                  , (TTXT, TXT name (ttlFor q) (txtFor q)) ]
        -- RFC 8482: ANY gets the A record alone, which is what a DNSBL
        -- client wants; the TXT record (fingerprints) can be large.
        wanted t = qt == t || (qt == TAny && t == TA)

    -- Like the Tor Project's service, "exit" queries are explained by the
    -- fingerprints of the exits (upper case hex).
    txtFor q@(IPExit a)
      | fps@(_:_) <- exitFingerprints now ns a anyDestination
      = map (B.map toUpper . encodeBase16RouterID) fps
      | otherwise = [explainListing q]
    txtFor q@(IPExit6 a)
      | fps@(_:_) <- exitFingerprints6 now ns a DestAny6
      = map (B.map toUpper . encodeBase16RouterID) fps
      | otherwise = [explainListing q]
    txtFor q = [explainListing q]

    -- Answers to "me" queries depend on the asker, so they mustn't be cached,
    -- not even negatively (RFC 2308 uses the SOA's TTL and MINIMUM).
    ttlFor q | isMeQuery q = 0
             | otherwise   = ttl
    soaFor q | isMeQuery q = uncacheable soa
             | otherwise   = soa
    uncacheable (SOA n _ m rn se re rt ex _) = SOA n 0 m rn se re rt ex 0
    uncacheable rr                           = rr
    soa = dnsSOA c

    mbQLabels = dropAuthZone (dnsAuthZone c) name
    noErr = r { msgAA = True, msgRCode = NoError }
    emptyAnswer s = noErr { msgAnswers = [], msgAuthority = [s] }
    nxDomain s = r { msgAA = True, msgRCode = NXDomain, msgAnswers = []
                   , msgAuthority = [s] }
    r = msg { msgQR = True, msgTC = False, msgRA = False, msgAD = False
            , msgAdditional = [] }
    question = msgQuestion msg
    name = qName question
    (qt,qc) = (qType question, qClass question)

-- | Given @authZone@, a sequence of labels ordered from top to bottom
-- representing our authoritative zone, return @Just labels@ if @name@ is a
-- subdomain of @authZone@, where @labels@ is the lower part of @name@ ordered
-- from top to bottom. Otherwise, return Nothing.
--
-- For example:
--
-- >  dropAuthZone \"com.example.torhosts\"
-- >               \"1.0.0.10.80.4.3.2.1.ip-port.torhosts.example.com\"
--
-- would return
--
-- >  Just \"ip-port.1.2.3.4.80.10.0.0.1\"
dropAuthZone :: DomainName -> DomainName -> Maybe [Label]
{-# INLINE dropAuthZone #-}
dropAuthZone (DomainName authZone) (DomainName name) =
  dropAuthZone' authZone (reverse name)
  where
    dropAuthZone' (Label x:xs) (Label y:ys)
      | x == B.map toLower y = dropAuthZone' xs ys
    dropAuthZone' [] ys      = Just ys
    dropAuthZone' _  _       = Nothing

--------------------------------------------------------------------------------
-- Exit list queries

-- | Queries asking whether there's a Tor exit node at a specific IP address.
data ExitListQuery
  -- | Query type 1 from @doc/torel-design.md@:
  -- @{IP1}.{port}.{IP2}.ip-port.{zone}@.
  = IPPort
  { -- | The address of the candidate exit node.
    queryAddr :: !HostAddress,
    -- | The destination address.
    destAddr  :: !HostAddress,
    -- | The destination port.
    destPort  :: !Port
  }
  -- | Query type 2: @{IP}.{listname}.list.{zone}@.
  | IPList
  { queryAddr :: !HostAddress,
    -- | The name of the configured destination list.
    listName  :: !ListName
  }
  -- | Query type 3: @{IP}.{port}.me.{zone}@. The destination address is the
  -- address the query came from.
  | IPMe
  { queryAddr :: !HostAddress,
    destPort  :: !Port
  }
  -- | @{IP}.{zone}@: is the address a Tor exit at all? Compatible with the
  -- Tor Project's exit list service.
  | IPExit
  { queryAddr :: !HostAddress
  }
  -- | The IPv6 forms, with addresses in RFC 5782's nibble format (32 labels
  -- of one hex digit each, least significant first, as in @ip6.arpa@). An
  -- exit at an IPv6 address can only reach IPv6 destinations, and its exit
  -- policy is summarised by port, so these ask about ports alone; there is
  -- no IPv6 list query.
  --
  -- @{IP1}.{port}.{IP2}.ip-port.{zone}@, both addresses IPv6.
  | IPPort6
  { queryAddr6 :: !HostAddress6,
    destAddr6  :: !HostAddress6,
    destPort   :: !Port
  }
  -- | @{IP}.{port}.me.{zone}@ with an IPv6 address, asked by an IPv6 host.
  | IPMe6
  { queryAddr6 :: !HostAddress6,
    destPort   :: !Port
  }
  -- | @{IP}.{zone}@ with an IPv6 address.
  | IPExit6
  { queryAddr6 :: !HostAddress6
  } deriving Eq

instance Show ExitListQuery where
  showsPrec _ (IPPort qAddr dAddr dPort) =
    cat "query ip: " (inet_htoa qAddr) " dest ip: " (inet_htoa dAddr)
        " dest port: " dPort
  showsPrec _ (IPList qAddr name) =
    cat "query ip: " (inet_htoa qAddr) " list: " name
  showsPrec _ (IPMe qAddr dPort) =
    cat "query ip: " (inet_htoa qAddr) " dest: requester port: " dPort
  showsPrec _ (IPExit qAddr) =
    cat "query ip: " (inet_htoa qAddr) " dest: anywhere"
  showsPrec _ (IPPort6 qAddr dAddr dPort) =
    cat "query ip: " (inet_htoa6 qAddr) " dest ip: " (inet_htoa6 dAddr)
        " dest port: " dPort
  showsPrec _ (IPMe6 qAddr dPort) =
    cat "query ip: " (inet_htoa6 qAddr) " dest: requester port: " dPort
  showsPrec _ (IPExit6 qAddr) =
    cat "query ip: " (inet_htoa6 qAddr) " dest: anywhere"

-- | The result of parsing the part of a query name below our zone.
data ParsedQuery
  = FullQuery !ExitListQuery -- ^ A complete exit list query.
  | PartialQuery             -- ^ A proper prefix of a possible query.
  | NoSuchName               -- ^ Neither.
  deriving (Eq, Show)

-- | Is this a query whose answer depends on who is asking?
isMeQuery :: ExitListQuery -> Bool
isMeQuery IPMe{}  = True
isMeQuery IPMe6{} = True
isMeQuery _       = False

-- | Is the name of this query also the start of the names of IPv6 queries?
-- An IPv4 address of four one-digit numbers looks like the first four
-- nibbles of an IPv6 address: @1.0.0.2.{zone}@ is 2.0.0.1, but also what a
-- resolver minimising query names (RFC 9156) asks about on its way to any
-- address in @2001::\/16@.
hasNamesBelow :: ExitListQuery -> Bool
hasNamesBelow q = case q of
  IPExit a     -> digits a
  IPMe a _     -> digits a
  IPPort a d p -> digits a && digits d && p <= 9
  _            -> False
  where digits a = and [ (a `shiftR` i) .&. 0xff <= 9 | i <- [0, 8, 16, 24] ]

-- | The address used to test DNSBL configurations (RFC 5782, section 5).
-- It is always listed.
testAddress :: HostAddress
testAddress = 0x7f000002

-- | The IPv6 address used to test DNSBL configurations, @::ffff:7f00:2@
-- (RFC 5782, section 5). It is always listed.
testAddress6 :: HostAddress6
testAddress6 = (0, 0, 0xffff, 0x7f000002)

-- | The destination a query asks about, given the configured lists and the
-- IPv4 address of the host a \"me\" query is about. 'Nothing' means no Tor
-- exit node can reach the destination: an unknown list, or a \"me\" query
-- about an IPv6 host (we only have exit policies for IPv4).
queryDestination
  :: NamedLists -> Maybe HostAddress -> ExitListQuery -> Maybe Destination
queryDestination _ _ (IPPort _ dAddr dPort) = Just $ DestAddrPort dAddr dPort
queryDestination lists _ (IPList _ name)  =
  listDestination name `fmap` M.lookup name lists
queryDestination _ _ (IPExit _)           = Just anyDestination
queryDestination _ me (IPMe _ dPort)      = (`DestAddrPort` dPort) `fmap` me
queryDestination _ _ _                    = Nothing

-- | The IPv4 address of the host a query came from, if it has one.
requesterIPv4 :: SockAddr -> Maybe HostAddress
requesterIPv4 (SockAddrInet _ addr)                     = Just (ntohl addr)
requesterIPv4 (SockAddrInet6 _ _ (0, 0, 0xffff, addr) _) = Just addr
requesterIPv4 _                                         = Nothing

-- | The IPv6 address of the host a query came from, if it has one (and it
-- isn't an IPv4-mapped address).
requesterIPv6 :: SockAddr -> Maybe HostAddress6
requesterIPv6 (SockAddrInet6 _ _ (0, 0, 0xffff, _) _) = Nothing
requesterIPv6 (SockAddrInet6 _ _ addr _)              = Just addr
requesterIPv6 _                                       = Nothing

-- | A short human-readable explanation of a positive answer, returned in TXT
-- records (RFC 5782, section 2.1).
explainListing :: ExitListQuery -> ByteString
explainListing q = B.pack $ case q of
  IPPort a d p -> inet_htoa a ++ " is a Tor exit node permitting connections \
                                  \to " ++ inet_htoa d ++ ":" ++ show p
  IPList a n   -> inet_htoa a ++ " is a Tor exit node permitting connections \
                                  \to list " ++ B.unpack n
  IPMe a p     -> inet_htoa a ++ " is a Tor exit node permitting connections \
                                  \to port " ++ show p ++ " of the querying host"
  IPExit a     -> inet_htoa a ++ " is a Tor exit node"
  IPPort6 a d p -> inet_htoa6 a ++ " is a Tor exit node permitting \
                                    \connections to [" ++ inet_htoa6 d ++
                   "]:" ++ show p
  IPMe6 a p    -> inet_htoa6 a ++ " is a Tor exit node permitting \
                                   \connections to port " ++ show p ++
                  " of the querying host"
  IPExit6 a    -> inet_htoa6 a ++ " is a Tor exit node"

-- | Parse an exit list query from a sequence of labels ordered from top to
-- bottom representing the query portion of a domain name, e.g.
-- @\"ip-port.{IP2}.{port}.{IP1}\"@. Prefixes of valid queries are recognised
-- so that they can be answered as empty non-terminals.
parseExitListQuery :: NamedLists -> [Label] -> ParsedQuery
parseExitListQuery lists labels = case map (B.map toLower . unLabel) labels of
  []           -> PartialQuery
  typ : rest
    | typ == B.pack "ip-port" ->
        parseWith (addr4 ++ [port] ++ addr4) ipPort rest `orElse`
        parseWith (addr6 ++ [port] ++ addr6) ipPort6 rest
    | typ == B.pack "list", not (M.null lists)
                              -> parseWith (listLabel : addr4) ipList rest
    | typ == B.pack "me"      ->
        parseWith (port : addr4) ipMe rest `orElse`
        parseWith (port : addr6) ipMe6 rest
    -- {IP}.{zone}: the labels from the top are the address in the usual
    -- order (for IPv6, its nibbles from the most significant)
    | octet typ || nibble typ ->
        parseWith addr4 ipExit (typ : rest) `orElse`
        parseWith addr6 ipExit6 (typ : rest)
  _            -> NoSuchName
  where
    addr4 = replicate 4 octet
    addr6 = replicate 32 nibble

    -- The first that's a full query, or else a prefix of one.
    orElse a@(FullQuery _) _ = a
    orElse _ b@(FullQuery _) = b
    orElse PartialQuery _    = PartialQuery
    orElse _ b               = b

    nibble bs = B.length bs == 1 && isHexDigit (B.head bs)
    toAddress6 xs
      | length xs == 32, all nibble xs =
          let n = map (fromIntegral . digitToInt . B.head) xs :: [Word32]
              w ds = L.foldl' (\acc d -> acc `shiftL` 4 .|. d) 0 ds
              chunk i = w (take 8 (drop (8 * i) n))
          in Just (chunk 0, chunk 1, chunk 2, chunk 3)
      | otherwise = Nothing
    ipPort6 xs
      | (d, p : q) <- splitAt 32 xs =
          IPPort6 `fmap` toAddress6 q `ap'` toAddress6 d `ap'` toPort p
    ipPort6 _ = Nothing
    ipMe6 (p : a) = IPMe6 `fmap` toAddress6 a `ap'` toPort p
    ipMe6 _ = Nothing
    ipExit6 a = IPExit6 `fmap` toAddress6 a

    parseWith fields mk xs
      | length xs > length fields          = NoSuchName
      | not . and $ zipWith ($) fields xs  = NoSuchName
      | length xs < length fields          = PartialQuery
      | otherwise = maybe NoSuchName FullQuery (mk xs)

    ipPort [a,b,c,d,p,e,f,g,h] =
      IPPort `fmap` toAddress [e,f,g,h] `ap'` toAddress [a,b,c,d] `ap'` toPort p
    ipPort _ = Nothing
    ipList [n,a,b,c,d] = (`IPList` n) `fmap` toAddress [a,b,c,d]
    ipList _ = Nothing
    ipMe [p,a,b,c,d] = IPMe `fmap` toAddress [a,b,c,d] `ap'` toPort p
    ipMe _ = Nothing
    ipExit [a,b,c,d] = IPExit `fmap` toAddress [a,b,c,d]
    ipExit _ = Nothing

    ap' mf mx = do { f <- mf; x <- mx; return (f x) }

    octet bs = isDecimal 3 bs && maybe False (<= 255) (readDecimal bs)
    port bs  = isDecimal 5 bs && maybe False (<= 65535) (readDecimal bs)
    listLabel n = n `M.member` lists

    isDecimal maxLen bs = not (B.null bs) && B.length bs <= maxLen &&
                          B.all isDigit bs
    readDecimal bs = case B.readInt bs of
      Just (n,rest) | B.null rest -> Just n
      _                           -> Nothing

    toPort bs = fromIntegral `fmap` (guard (port bs) >> readDecimal bs)
    toAddress xs = do
      os <- mapM readDecimal xs
      guard $ all (<= 255) os
      return $! L.foldl' (.|.) 0 . zipWith shiftL (map fromIntegral os) $
                [24,16..]

-- | The time-to-live set for caching.
ttl :: Word32
ttl = 30 * 60

--------------------------------------------------------------------------------
-- Rate limiting

-- | What to do with a query from a client that may be over its rate limit.
data RateDecision
  = Allow -- ^ Answer it.
  | Slip  -- ^ Send a truncated response, so that a real client retries
          --   over TCP.
  | Drop  -- ^ Don't answer.
  deriving (Eq, Show)

-- | The clients we've seen recently: a token bucket per client network.
data RateLimiter = RateLimiter
  { rlBuckets   :: !(M.Map RateKey Bucket)
  , rlLastPurge :: !POSIXTime
    -- | Queries refused because we track too many networks already.
  , rlOverflow  :: !Int
    -- | Buckets for the wider networks ('overflowKey') of clients that came
    -- while 'rlBuckets' was full.
  , rlOverflowBuckets :: !(M.Map RateKey Bucket) }

-- | A client network: an IPv4 /24 or an IPv6 /56. Rate limiting by network
-- rather than by address stops an attacker from spreading spoofed queries
-- over neighbouring addresses, as other response rate limiting schemes do.
-- 'Wide4' and 'Wide6' are the wider networks of 'overflowKey'.
data RateKey = Net4 !Word32 | Net6 !Word32 !Word32
             | Wide4 !Word32 | Wide6 !Word32
  deriving (Eq, Ord, Show)

-- | Tokens left, when they were last counted, and how many queries have been
-- refused since then.
data Bucket = Bucket !Double !POSIXTime !Int
  deriving Show

-- | No clients seen.
emptyRateLimiter :: RateLimiter
emptyRateLimiter = RateLimiter M.empty 0 0 M.empty

-- | The most client networks we keep track of. Queries spoofed from random
-- networks could otherwise make the state grow with the query rate. While we
-- track this many, queries from other networks share a bucket with their
-- wider network ('overflowKey'), of which we track up to a quarter as many;
-- when those are full too, they're treated as over their limit (so every
-- second one still gets a truncated response).
maxRateBuckets :: Int
maxRateBuckets = 100000

-- | The wider network a client counts in while 'rlBuckets' is full: an IPv4
-- /16 or an IPv6 /32, allowed 'overflowRateFactor' times the rate. A flood
-- spoofed from many networks then takes the wider networks' share, rather
-- than every new client's.
overflowKey :: RateKey -> RateKey
overflowKey (Net4 a)   = Wide4 (a .&. 0xffff0000)
overflowKey (Net6 a _) = Wide6 a
overflowKey k          = k

overflowRateFactor :: Double
overflowRateFactor = 4

-- | Given the number of responses per second allowed to each client network,
-- the current time and a query's source, decide what to do with the query.
--
-- Each network may send bursts of up to @rate@ queries and @rate@ queries per
-- second on average. Of the queries over the limit, every second one is
-- answered with a truncated response ('Slip') and the rest are dropped: a
-- spoofed flood is then reflected at a fraction of its own size, while real
-- clients still get through over TCP (cf. BIND's RRL "slip 2").
rateLimit :: Int -> POSIXTime -> SockAddr -> RateLimiter -> (RateDecision, RateLimiter)
rateLimit = rateLimitWith maxRateBuckets

-- | 'rateLimit' tracking at most the given number of networks.
rateLimitWith :: Int -> Int -> POSIXTime -> SockAddr -> RateLimiter
              -> (RateDecision, RateLimiter)
rateLimitWith maxBuckets rate now src
              (RateLimiter buckets lastPurge overflow wide)
  -- a network we track, or room for one more
  | key `M.member` buckets' || M.size buckets' < maxBuckets =
      let (d, b) = charge rate' key buckets'
      in (d, RateLimiter (M.insert key b buckets') lastPurge' overflow wide')
  -- full: count it in its wider network
  | wkey `M.member` wide' || M.size wide' < maxWide =
      let (d, b) = charge (rate' * overflowRateFactor) wkey wide'
      in (d, RateLimiter buckets' lastPurge' overflow (M.insert wkey b wide'))
  | otherwise =
      ( if even overflow then Slip else Drop
      , RateLimiter buckets' lastPurge' (overflow + 1) wide' )
  where
    rate' = fromIntegral rate :: Double
    key = rateKey src
    wkey = overflowKey key
    maxWide = max 1 (maxBuckets `div` 4)
    charge r k m =
      let Bucket tokens _ refused = refill r now $
            M.findWithDefault (Bucket r now 0) k m
      in if tokens >= 1 then (Allow, Bucket (tokens - 1) now refused)
         else if even refused then (Slip, Bucket tokens now (refused + 1))
         else (Drop, Bucket tokens now (refused + 1))
    refill r t (Bucket k t0 n) =
      Bucket (min r (k + r * realToFrac (t - t0))) t n
    -- Forget networks whose buckets are full again, at most once a second.
    (buckets', wide', lastPurge')
      | now - lastPurge >= 1 =
          ( M.filter (not . full rate') buckets
          , M.filter (not . full (rate' * overflowRateFactor)) wide
          , now )
      | otherwise = (buckets, wide, lastPurge)
    full r b = let Bucket k _ _ = refill r now b in k >= r

-- | Queries over loopback can't be spoofed from outside the host (the kernel
-- drops such packets), and often come from a local resolver serving many
-- clients: don't rate limit them.
isLoopback :: SockAddr -> Bool
isLoopback (SockAddrInet _ addr) = ntohl addr .&. 0xff000000 == 0x7f000000
isLoopback (SockAddrInet6 _ _ (0, 0, 0, 1) _) = True
isLoopback (SockAddrInet6 _ _ (0, 0, 0xffff, a) _) = a .&. 0xff000000 == 0x7f000000
isLoopback _ = False

-- | The client network an address belongs to: a /24 for IPv4, a /56 for
-- IPv6. An IPv4-mapped IPv6 address (from a dual-stack socket) counts as
-- IPv4, as for the connection limits (see "TorDNSEL.ConnLimit"); otherwise
-- every IPv4 client would share one network.
rateKey :: SockAddr -> RateKey
rateKey (SockAddrInet _ addr)            = Net4 (ntohl addr .&. 0xffffff00)
rateKey (SockAddrInet6 _ _ (0, 0, 0xffff, a) _) = Net4 (a .&. 0xffffff00)
rateKey (SockAddrInet6 _ _ (a, b, _, _) _) = Net6 a (b .&. 0xffffff00)
rateKey _                                = Net4 0
