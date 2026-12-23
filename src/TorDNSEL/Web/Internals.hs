-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.Web.Internals
-- License     : Public domain (see LICENSE)
--
-- Maintainer  : Masayuki Hatta <mhatta@mhatta.org>
-- Stability   : alpha
-- Portability : non-portable (concurrency, extended exceptions)
--
-- /Internals/: should only be imported by the public module and tests.
--
-- The web interface. @doc/torel-design.md@ says it \"should provide the same
-- data as the dns interface\", so each DNS query type has an HTTP equivalent
-- returning JSON, and the exit list can also be fetched in bulk:
--
-- [@GET \/api\/v1\/ip-port?ip=IP1&port=PORT&dest=IP2@]
--   Query type 1: is IP1 a Tor exit that permits connections to PORT on IP2?
--
-- [@GET \/api\/v1\/list?ip=IP&list=NAME@]
--   Query type 2: is IP a Tor exit that permits connections to any member of
--   the configured list NAME? (@GET \/api\/v1\/lists@ shows the lists.)
--
-- [@GET \/api\/v1\/me?ip=IP&port=PORT@]
--   Query type 3: is IP a Tor exit that permits connections to PORT on the
--   host making this HTTP request?
--
-- [@GET \/api\/v1\/exit?ip=IP@]
--   Is IP a Tor exit at all, and which relays exit from it? The same as the
--   DNS query @{IP}.{zone}@ (and the Tor Project's exit list service).
--
-- [@GET \/api\/ip@]
--   Is the host making this request connecting from a Tor exit (that permits
--   connections to this web server)? The JSON has the same shape as the one
--   returned by check.torproject.org's @\/api\/ip@.
--
-- [@GET \/torbulkexitlist?ip=IP&port=PORT@]
--   The addresses of all Tor exits permitting connections to IP:PORT, one per
--   line, compatible with check.torproject.org's @\/torbulkexitlist@. Without
--   parameters, every address from which some Tor exit may exit is listed.
--
-- [@GET \/exit-addresses@]
--   The results of our active exit tests, in the @exit-addresses@ format.
--
-- The server is deliberately small: HTTP\/1.1 with one request per
-- connection, @GET@ and @HEAD@ only. Put a reverse proxy in front of it if you
-- need TLS.
--
-----------------------------------------------------------------------------

-- #not-home
module TorDNSEL.Web.Internals (
  -- * Server
    WebConfig(..)
  , WebServer(..)
  , WebMessage(..)
  , startWebServer
  , reconfigureWebServer
  , terminateWebServer

  -- * Requests and responses
  , Request(..)
  , Response(..)
  , parseRequest
  , renderResponse
  , handleRequest
  , cacheable
  , cachedResponse
  , bulkCacheTTL
  , bulkCacheSize
  , bulkCache
  , metricsResponse
  , clientAddress
  , urlDecode
  , JSON(..)
  , renderJSON
  ) where

import Prelude hiding (log)
import Control.Concurrent.QSem (QSem, newQSem, waitQSem, signalQSem)
import qualified Control.Exception as E
import Control.Monad (when, forever, unless, join)
import Control.Monad.Fix (fix)
import qualified Data.ByteString.Char8 as B
import Data.Bits ((.&.))
import Data.ByteString (ByteString)
import Data.Char (chr, digitToInt, isHexDigit, toLower, toUpper, isDigit)
import qualified Data.Map as M
import Data.Maybe (isJust, isNothing, mapMaybe)
import qualified Data.Set as S
import Data.Word (Word32)
import Data.Time.Clock.POSIX (POSIXTime, getPOSIXTime)
import Data.IORef (IORef, newIORef, readIORef, atomicModifyIORef')
import System.IO.Unsafe (unsafePerformIO)
import System.Mem.StableName (StableName, makeStableName)
import Network.Socket
  (Socket, SockAddr(..), HostAddress, accept, getSocketName)
import Network.Socket.ByteString (recv, sendAll)
import System.Timeout (timeout)

import TorDNSEL.AddressPattern
import TorDNSEL.Control.Concurrent.Link
import TorDNSEL.Control.Concurrent.Util
import TorDNSEL.Directory (Descriptor(..), encodeBase16RouterID)
import TorDNSEL.ExitList
import TorDNSEL.Log
import TorDNSEL.NetworkState
import TorDNSEL.NetworkState.Storage (mkExitAddress, renderExitAddress)
import TorDNSEL.NetworkState.Types
import TorDNSEL.Util

--------------------------------------------------------------------------------
-- Server

-- | The web interface configuration.
data WebConfig = WebConfig
  { -- | The listening HTTP socket.
    webSocket        :: !Socket
    -- | Operator-configured lists of destinations for \"list\" queries.
  , webLists         :: !NamedLists
    -- | The address and port at which clients reach us, if it differs from
    -- the address we're listening on. Used by @\/api\/ip@.
  , webPublicAddress :: !(Maybe (HostAddress, Port))
    -- | Count requests for statistics.
  , webRequestStats  :: !(IO ())
    -- | Reverse proxies whose X-Forwarded-For headers we believe.
  , webTrustedProxies :: ![AddressPattern]
    -- | Clients allowed to fetch @\/metrics@ (none: it doesn't exist).
  , webMetricsAllowFrom :: ![AddressPattern]
    -- | Render the metrics.
  , webMetrics       :: !(IO ByteString)
  }

instance Eq WebConfig where
  x == y = webSocket x == webSocket y && webLists x == webLists y &&
           webPublicAddress x == webPublicAddress y &&
           webTrustedProxies x == webTrustedProxies y &&
           webMetricsAllowFrom x == webMetricsAllowFrom y

-- | A handle to the web server thread.
data WebServer = WebServer (WebMessage -> IO ()) ThreadId

instance Thread WebServer where
  threadId (WebServer _ tid) = tid

-- | Messages the web server thread can receive.
data WebMessage
  = NewClient Socket SockAddr -- ^ A new client has connected.
  | Reconfigure (WebConfig -> WebConfig) (IO ()) -- ^ Reconfigure the server.
  | Terminate ExitReason -- ^ Terminate the server gracefully.
  | Exit ThreadId ExitReason -- ^ An exit signal sent to the server.

-- | The server's state.
data WebState = WebState
  { webConf         :: !WebConfig
  , listenerTid     :: !ThreadId
    -- | Running handlers and the client each one serves.
  , handlers        :: !(M.Map ThreadId ClientKey)
    -- | How many handlers each client has.
  , perClient       :: !(M.Map ClientKey Int)
    -- | Listener threads we killed ourselves, whose exit signals we ignore.
  , deadListeners   :: !(S.Set ThreadId)
  , terminateReason :: !(Maybe ExitReason) }

-- | Start the web server with an initial config, returning a handle to it.
-- Link the server thread to the calling thread.
startWebServer :: WebConfig -> IO WebServer
startWebServer initConf = do
  log Info "Starting web server."
  chan <- newMsgChan
  sem <- newQSem maxHandlers
  tid <- forkLinkIO $ do
    setTrapExit $ (writeMsgChan chan .) . Exit
    initListener <- forkListener chan sem (webSocket initConf)
    flip fix (WebState initConf initListener M.empty M.empty S.empty Nothing) $
     \loop (!s) -> do
      message <- readMsgChan chan
      case message of
        NewClient client _
          -- Accepted before we were told to terminate; don't serve it.
          | isJust (terminateReason s) -> do
              closeSocket client `E.finally` signalQSem sem
              loop s
        NewClient client addr
          -- One client may not take all the handlers (except a reverse proxy
          -- we trust, which speaks for many).
          | not (trusted addr)
          , M.findWithDefault 0 key (perClient s) >= maxPerClient -> do
              log Debug "Web client " addr " has too many connections."
              closeSocket client `E.finally` signalQSem sem
              loop s
          | otherwise -> do
          let conf = webConf s
              -- When more than half the handlers are taken, give clients
              -- less time to send their request, so that ones that hold
              -- connections open without sending anything are let go
              -- sooner.
              waitForHead | 2 * M.size (handlers s) > maxHandlers =
                              busyHeadTimeout
                          | otherwise = headTimeout
          handler <- forkLinkIO . (`E.finally` signalQSem sem) .
                       (`E.finally` closeSocket client) $ do
            webRequestStats conf
            r <- E.try . timeout handlerTimeout $
                   serveClient conf waitForHead client addr
            case r of
              Left (e :: E.IOException) ->
                log Debug "Error serving web client " addr ": " e
              Right Nothing -> log Debug "Web client " addr " timed out."
              Right _ -> return ()
          loop s { handlers = M.insert handler key (handlers s)
                 , perClient = M.insertWith (+) key 1 (perClient s) }
          where key = clientKey addr
                trusted = maybe False (matchesAny (webTrustedProxies (webConf s)))
                          . hostAddressOf

        Reconfigure reconf signal -> do
          let newConf = reconf (webConf s)
          when (newConf /= webConf s) $
            log Notice "Reconfiguring web server."
          if webSocket newConf /= webSocket (webConf s)
            then do
              terminateThread Nothing (listenerTid s)
                              (killThread $ listenerTid s)
              closeSocket . webSocket $ webConf s
              newListener <- forkListener chan sem (webSocket newConf)
              signal
              loop s { webConf = newConf, listenerTid = newListener
                     , deadListeners = S.insert (listenerTid s)
                                                (deadListeners s) }
            else signal >> loop s { webConf = newConf }

        Terminate reason -> do
          log Info "Terminating web server."
          terminateThread Nothing (listenerTid s) (killThread $ listenerTid s)
          if M.null (handlers s)
            then do
              pending <- drainMsgChan chan
              sequence_ [closeSocket c | NewClient c _ <- pending]
              exit reason
            -- Wait for the handlers' exit signals. They may already be
            -- queued behind this message, so don't drain the channel: that
            -- would lose them and leave us waiting forever. Clients queued
            -- meanwhile are closed as their messages arrive.
            else loop s { terminateReason = Just reason }

        Exit t reason
          | t == listenerTid s ->
              if isNothing (terminateReason s)
                then do
                  log Warn "The web listener thread exited unexpectedly: "
                           (show reason) "; restarting."
                  newListener <- forkListener chan sem (webSocket $ webConf s)
                  loop s { listenerTid = newListener }
                else loop s
          | t `S.member` deadListeners s ->
              loop s { deadListeners = S.delete t (deadListeners s) }
          | Just key <- M.lookup t (handlers s) -> do
              let remaining = M.delete t (handlers s)
                  perClient' = M.update (\n -> if n <= 1 then Nothing
                                                        else Just (n - 1))
                                        key (perClient s)
              case terminateReason s of
                Just r | M.null remaining -> exit r
                _ -> loop s { handlers = remaining, perClient = perClient' }
          | isAbnormal reason -> exit reason
          | otherwise -> loop s

  return $ WebServer (writeMsgChan chan) tid
  where
    maxHandlers = 128
    maxPerClient = 8
    handlerTimeout = 10 * 10^(6 :: Int)

-- | Who a client is, for limiting connections per client: its network, as
-- for the DNS server's limits, a /24 for IPv4 and a /56 for IPv6. Counting
-- single addresses would let anyone with a handful of IPv4 addresses, or one
-- IPv6 network (which holds more addresses than we have handlers), take
-- every handler.
data ClientKey = Client4 !HostAddress | Client6 !Word32 !Word32 | OtherClient
  deriving (Eq, Ord)

clientKey :: SockAddr -> ClientKey
clientKey (SockAddrInet _ a)                       = Client4 (net4 (ntohl a))
clientKey (SockAddrInet6 _ _ (0, 0, 0xffff, a) _)  = Client4 (net4 a)
clientKey (SockAddrInet6 _ _ (a, b, _, _) _)       = Client6 a (b .&. 0xffffff00)
clientKey _                                        = OtherClient

net4 :: HostAddress -> HostAddress
net4 = (.&. 0xffffff00)

-- | Fork the thread accepting connections on the listening socket.
forkListener :: MsgChan WebMessage -> QSem -> Socket -> IO ThreadId
forkListener chan sem sock =
  forkLinkIO $ E.mask $ \restore -> forever $ do
    waitQSem sem
    (client,addr) <- restore (accept sock) `E.onException` signalQSem sem
    writeMsgChan chan $ NewClient client addr

-- | Reconfigure the web server synchronously with the given function. If the
-- server exits abnormally before reconfiguring itself, throw its exit signal
-- in the calling thread.
reconfigureWebServer :: (WebConfig -> WebConfig) -> WebServer -> IO ()
reconfigureWebServer reconf (WebServer send tid) =
  sendSyncMessage (send . Reconfigure reconf) tid

-- | Terminate the web server gracefully. The optional parameter specifies the
-- amount of time in microseconds to wait for the thread to terminate. If the
-- thread hasn't terminated by the timeout, an uncatchable exit signal will be
-- sent.
terminateWebServer :: Maybe Int -> WebServer -> IO ()
terminateWebServer mbWait (WebServer send tid) =
  terminateThread mbWait tid (send $ Terminate NormalExit)

-- | Read a request from a client, answer it, and close the connection. The
-- request head must arrive within the given time, in microseconds.
serveClient :: WebConfig -> Int -> Socket -> SockAddr -> IO ()
serveClient conf waitForHead client clientAddr = do
  raw <- fmap join . timeout waitForHead $ readRequestHead client
  response <- case raw >>= parseRequest of
    Nothing -> return $ errorResponse 400 "Bad Request" "malformed request"
    Just req
      | reqPath req == B.pack "/metrics" -> metricsResponse conf clientAddr req
      | otherwise -> do
          localAddr <- getSocketName client
          now <- getPOSIXTime
          ns <- readNetworkState
          let answer = handleRequest conf now ns clientAddr localAddr req
          if cacheable req then cachedResponse now ns req answer
                           else return answer
  sendAll client $ renderResponse response

--------------------------------------------------------------------------------
-- Caching the bulk lists

-- | Requests whose answers depend on nothing but the network state, the time
-- and the request itself: @\/exit-addresses@, and @\/torbulkexitlist@ with
-- or without parameters. Working one out takes a pass over every router, so
-- we keep it for a while rather than redo it for every client.
cacheable :: Request -> Bool
cacheable req =
  reqMethod req `elem` [B.pack "GET", B.pack "HEAD"] &&
  (reqPath req == B.pack "/torbulkexitlist" ||
   (reqPath req == B.pack "/exit-addresses" && null (reqQuery req)))

-- | How long, in seconds, we keep an answer from 'cacheable' while the
-- network state stays the same. (The answers change with time too: routers
-- stop being listed when their descriptors get old.)
bulkCacheTTL :: POSIXTime
bulkCacheTTL = 60

-- | The most answers we keep. @\/torbulkexitlist?ip=...&port=...@ makes one
-- per destination, so without a bound a client asking about ever new
-- destinations would fill memory.
bulkCacheSize :: Int
bulkCacheSize = 256

-- | The key we keep an answer under: the path and the query parameters.
cacheKey :: Request -> (ByteString, [(ByteString, ByteString)])
cacheKey req = (reqPath req, reqQuery req)

-- | The answers we keep, by 'cacheKey': the network state each was worked
-- out from, when, and the answer (to @GET@).
bulkCache
  :: IORef (M.Map (ByteString, [(ByteString, ByteString)])
                  (StableName NetworkState, POSIXTime, Response))
{-# NOINLINE bulkCache #-}
bulkCache = unsafePerformIO $ newIORef M.empty

-- | Answer a 'cacheable' request: from 'bulkCache' if it holds an answer
-- worked out from this network state less than 'bulkCacheTTL' ago, or else
-- with the given answer, which we keep.
cachedResponse :: POSIXTime -> NetworkState -> Request -> Response
               -> IO Response
cachedResponse now ns req answer = do
  name <- makeStableName $! ns
  cache <- readIORef bulkCache
  let isHead = reqMethod req == B.pack "HEAD"
      key = cacheKey req
      fresh (name', made, _) = name' == name && now - made < bulkCacheTTL &&
                               now >= made
  case M.lookup key cache of
    Just e@(_, _, resp) | fresh e -> return resp { respHead = isHead }
    _ -> do
      let resp = answer { respHead = False }
      _ <- E.evaluate (respBody resp)
      atomicModifyIORef' bulkCache $ \c ->
        let c' = M.filter fresh c
            -- Still full of fresh answers: drop one to make room.
            c'' | M.size c' >= bulkCacheSize = M.deleteMin c'
                | otherwise                  = c'
        in (M.insert key (name, now, resp) c'', ())
      return resp { respHead = isHead }

-- | Answer a request for @\/metrics@: Prometheus metrics, for the clients in
-- 'webMetricsAllowFrom' (judged by 'clientAddress', so a trusted reverse
-- proxy's clients are judged by their own address), and \"404 Not Found\"
-- for anyone else, as if there were no such thing.
metricsResponse :: WebConfig -> SockAddr -> Request -> IO Response
metricsResponse conf peer req
  | reqMethod req `notElem` [B.pack "GET", B.pack "HEAD"] =
      return (errorResponse 405 "Method Not Allowed"
                "only GET and HEAD are supported")
        { respHeaders = [ (B.pack "Allow", B.pack "GET, HEAD")
                        , contentType "application/json" ] }
  | maybe False (matchesAny (webMetricsAllowFrom conf)) . hostAddressOf $
      clientAddress (webTrustedProxies conf) peer req = do
        body <- webMetrics conf
        return $ Response 200 (B.pack "OK")
          [ contentType "text/plain; version=0.0.4; charset=utf-8"
          , (B.pack "Cache-Control", B.pack "no-store") ]
          body (reqMethod req == B.pack "HEAD")
  | otherwise = return $ errorResponse 404 "Not Found" "no such resource"

-- | How long, in microseconds, a client may take to send its request.
headTimeout :: Int
headTimeout = 3 * 10^(6 :: Int)

-- | How long a client may take to send its request when we're busy.
busyHeadTimeout :: Int
busyHeadTimeout = 10^(6 :: Int)

-- | Read the request line and headers, up to a limit.
readRequestHead :: Socket -> IO (Maybe ByteString)
readRequestHead sock = go B.empty
  where
    go acc
      | B.length acc > maxHeadLen = return Nothing
      | (front,rest) <- B.breakSubstring (B.pack "\r\n\r\n") acc
      , not (B.null rest) = return (Just front)
      | otherwise = do
          chunk <- recv sock 4096
          if B.null chunk
            then return Nothing
            else go (acc `B.append` chunk)
    maxHeadLen = 8192

--------------------------------------------------------------------------------
-- Requests and responses

-- | An HTTP request.
data Request = Request
  { reqMethod  :: !ByteString               -- ^ The method, e.g. @GET@.
  , reqPath    :: !ByteString               -- ^ The decoded path.
  , reqQuery   :: ![(ByteString, ByteString)] -- ^ Decoded query parameters.
    -- | Header fields, names in lower case, in order.
  , reqHeaders :: ![(ByteString, ByteString)]
  } deriving (Eq, Show)

-- | An HTTP response.
data Response = Response
  { respStatus  :: !Int
  , respReason  :: !ByteString
  , respHeaders :: ![(ByteString, ByteString)]
  , respBody    :: !ByteString
  , respHead    :: !Bool -- ^ Omit the body (a response to @HEAD@).
  } deriving (Eq, Show)

-- | Parse the head of an HTTP request: the request line and the header
-- fields. Header lines without a colon are ignored.
parseRequest :: ByteString -> Maybe Request
parseRequest raw = case B.words requestLine of
  [method, target, version]
    | B.pack "HTTP/1." `B.isPrefixOf` version
    , B.pack "/" `B.isPrefixOf` target -> do
        let (path,query) = B.break (== '?') target
        path' <- urlDecode False path
        params <- mapM param . filter (not . B.null) . B.split '&' $
                    B.drop 1 query
        return $ Request method path' params headers
  _ -> Nothing
  where
    requestLine : headerLines =
      map (B.takeWhile (/= '\r')) (B.lines raw) ++ [B.empty | B.null raw]
    headers = [ (B.map toLower name, trim (B.drop 1 value))
              | line <- headerLines
              , let (name, value) = B.break (== ':') line
              , not (B.null value), not (B.null name) ]
    trim = B.dropWhile isSpaceC . fst . B.spanEnd isSpaceC
    isSpaceC c = c == ' ' || c == '\t'
    param p = do
      let (k,v) = B.break (== '=') p
      k' <- urlDecode True k
      v' <- urlDecode True (B.drop 1 v)
      return (k', v')

-- | Decode percent-encoded octets; with the flag set, also decode @+@ as a
-- space (as in query strings).
urlDecode :: Bool -> ByteString -> Maybe ByteString
urlDecode plusIsSpace = fmap B.pack . go . B.unpack
  where
    go ('%':a:b:rest)
      | isHexDigit a && isHexDigit b =
          (chr (digitToInt a * 16 + digitToInt b) :) `fmap` go rest
    go ('%':_) = Nothing
    go ('+':rest) | plusIsSpace = (' ' :) `fmap` go rest
    go (c:rest) = (c :) `fmap` go rest
    go [] = Just []

-- | Serialise a response, closing the connection afterwards.
renderResponse :: Response -> ByteString
renderResponse r = B.concat $
  [ B.pack "HTTP/1.1 ", B.pack (show $ respStatus r), B.pack " "
  , respReason r, crlf ] ++
  concat [ [k, B.pack ": ", v, crlf] | (k,v) <- headers ] ++
  [ crlf ] ++
  [ respBody r | not (respHead r) ]
  where
    crlf = B.pack "\r\n"
    headers = respHeaders r ++
      [ (B.pack "Content-Length", B.pack . show . B.length $ respBody r)
      , (B.pack "Connection", B.pack "close")
      , (B.pack "Server", B.pack "TorDNSEL") ]

-- | A minimal JSON value.
data JSON
  = JString ByteString
  | JNumber Integer
  | JBool Bool
  | JNull
  | JArray [JSON]
  | JObject [(ByteString, JSON)]
  deriving (Eq, Show)

-- | Render a JSON value.
renderJSON :: JSON -> ByteString
renderJSON = B.concat . go
  where
    go (JString s) = [quote s]
    go (JNumber n) = [B.pack $ show n]
    go (JBool b)   = [B.pack $ if b then "true" else "false"]
    go JNull       = [B.pack "null"]
    go (JArray xs) = [B.pack "["] ++ commaSep (map go xs) ++ [B.pack "]"]
    go (JObject kvs) =
      [B.pack "{"] ++
      commaSep [quote k : B.pack ":" : go v | (k,v) <- kvs] ++
      [B.pack "}"]
    commaSep = concat . sepBy [B.pack ","]
    sepBy _ []     = []
    sepBy _ [x]    = [x]
    sepBy s (x:xs) = x : s : sepBy s xs
    quote s = B.concat [B.pack "\"", B.concatMap escapeChar s, B.pack "\""]
    escapeChar c
      | c == '"'  = B.pack "\\\""
      | c == '\\' = B.pack "\\\\"
      | c < ' ' || c == '\DEL' =
          B.pack $ "\\u00" ++ [hexDigit (fromEnum c `div` 16),
                               hexDigit (fromEnum c `mod` 16)]
      | otherwise = B.singleton c
    hexDigit n = "0123456789abcdef" !! n

-- | Answer a request given the current time and network state, the address
-- of the client and the local address of the connection.
handleRequest :: WebConfig -> POSIXTime -> NetworkState -> SockAddr -> SockAddr
              -> Request -> Response
handleRequest conf now ns peerAddr localAddr req
  | method `notElem` [B.pack "GET", B.pack "HEAD"] =
      (errorResponse 405 "Method Not Allowed" "only GET and HEAD are supported")
        { respHeaders = [ (B.pack "Allow", B.pack "GET, HEAD")
                        , contentType "application/json" ] }
  | otherwise = (route $ B.unpack path) { respHead = method == B.pack "HEAD" }
  where
    method = reqMethod req
    path = reqPath req
    clientAddr = clientAddress (webTrustedProxies conf) peerAddr req
    params = reqQuery req
    lists = webLists conf

    route "/" = textResponse 200 cacheLong helpText
    route "/api/v1/ip-port" = either badRequest id $ do
      qAddr <- addrParam "ip"
      dAddr <- addrParam "dest"
      port <- portParam "port"
      return . jsonResponse cacheLong $ JObject
        [ (B.pack "query", JString $ B.pack "ip-port")
        , (B.pack "ip", showAddr qAddr)
        , (B.pack "dest", showAddr dAddr)
        , (B.pack "port", JNumber $ toInteger port)
        , (B.pack "listed", JBool $ listed qAddr (DestAddrPort dAddr port)) ]
    route "/api/v1/list" = either badRequest id $ do
      qAddr <- addrParam "ip"
      name <- B.map toLower `fmap` textParam "list"
      case M.lookup name lists of
        Nothing -> Left (404, B.pack "Not Found", B.pack "no such list")
        Just pats -> return . jsonResponse cacheLong $ JObject
          [ (B.pack "query", JString $ B.pack "list")
          , (B.pack "ip", showAddr qAddr)
          , (B.pack "list", JString name)
          , (B.pack "listed", JBool $ listed qAddr (listDestination name pats)) ]
    route "/api/v1/lists" = jsonResponse cacheLong $ JObject
      [ (name, JArray [JString . B.pack $ showAddrPortPattern p | p <- pats])
      | (name,pats) <- M.toAscList lists ]
    route "/api/v1/me" = either badRequest id $ do
      qAddr <- addrParam "ip"
      port <- portParam "port"
      let isListed = maybe False (\a -> listed qAddr (DestAddrPort a port))
                           (ipv4Of clientAddr)
      return . jsonResponse noCache $ JObject
        [ (B.pack "query", JString $ B.pack "me")
        , (B.pack "ip", showAddr qAddr)
        , (B.pack "dest", maybe JNull showAddr (ipv4Of clientAddr))
        , (B.pack "port", JNumber $ toInteger port)
        , (B.pack "listed", JBool isListed) ]
    route "/api/v1/exit" = either badRequest id $ do
      qAddr <- addrParam "ip"
      let exits = [ d | d <- listedRoutersExitingFrom now ns qAddr
                      , descriptorAcceptsDestination anyDestination d ]
          fingerprint = JString . B.map toUpper . encodeBase16RouterID .
                          descRouterID
          -- Where the address comes from: the relay's descriptor, or only
          -- an exit test through it (which an exit can answer from an
          -- address not its own: see the man page).
          source d | descListenAddr d == qAddr = B.pack "descriptor"
                   | otherwise                 = B.pack "exit-test"
      return . jsonResponse cacheLong $ JObject
        [ (B.pack "query", JString $ B.pack "exit")
        , (B.pack "ip", showAddr qAddr)
        , (B.pack "listed", JBool $ qAddr == 0x7f000002 || not (null exits))
        , (B.pack "fingerprints", JArray (map fingerprint exits))
        , (B.pack "relays", JArray
             [ JObject [ (B.pack "fingerprint", fingerprint d)
                       , (B.pack "source", JString (source d)) ]
             | d <- exits ]) ]
    route "/api/ip" =
      let isTor = case (ipv4Of clientAddr, publicAddr) of
            (Just c, Just (a,p)) -> listed' c (DestAddrPort a p)
            _                    -> False
      in jsonResponse noCache $ JObject
           [ (B.pack "IsTor", JBool isTor)
           , (B.pack "IP", JString . B.pack $ showSockAddrHost clientAddr) ]
    route "/torbulkexitlist" = either badRequest id $ do
      dest <- case lookup (B.pack "ip") params of
        Nothing -> return anyDestination
        Just _ -> do
          dAddr <- addrParam "ip"
          port <- case lookup (B.pack "port") params of
            Nothing -> return 80
            Just _  -> portParam "port"
          return $ DestAddrPort dAddr port
      return . textResponse 200 cacheLong . B.unlines .
        map (B.pack . inet_htoa) $ exitAddressesTo now ns dest
    route "/exit-addresses" =
      textResponse 200 cacheLong . B.concat . map renderExitAddress .
        mapMaybe mkExitAddress . M.toList $ nsRouters ns
    route _ = errorResponse 404 "Not Found" "no such resource"

    listed a dest = a == 0x7f000002 || listed' a dest
    listed' a = isExitTo now ns a

    publicAddr = case webPublicAddress conf of
      Just ap -> Just ap
      Nothing -> case localAddr of
        SockAddrInet p a -> Just (ntohl a, fromIntegral p)
        _                -> Nothing

    textParam k = case lookup (B.pack k) params of
      Just v | not (B.null v) -> Right v
      _ -> Left (400, B.pack "Bad Request",
                 B.pack $ "missing parameter \"" ++ k ++ "\"")
    addrParam k = do
      v <- textParam k
      either (const $ Left (400, B.pack "Bad Request",
                            B.pack $ "parameter \"" ++ k ++ "\" must be an \
                                     \IPv4 address"))
             Right (inet_atoh v)
    portParam k = do
      v <- textParam k
      unless (B.all isDigit v && B.length v <= 5) $ portError k
      either (const $ portError k) Right (parsePort v)
    portError k = Left (400, B.pack "Bad Request",
                        B.pack $ "parameter \"" ++ k ++ "\" must be a port")

    badRequest (code,reason,msg) = errorResponse code (B.unpack reason)
                                                 (B.unpack msg)

    showAddr = JString . B.pack . inet_htoa

    cacheLong = B.pack "public, max-age=1800"
    noCache   = B.pack "no-store"

    helpText = B.unlines $ map B.pack
      [ "TorDNSEL: a Tor DNS-based exit list."
      , ""
      , "This server answers, over DNS and HTTP, the question \"which Tor exit"
      , "nodes will connect to me?\" (see doc/torel-design.md)."
      , ""
      , "  GET /api/v1/ip-port?ip=IP1&port=PORT&dest=IP2"
      , "      Is IP1 a Tor exit permitting connections to IP2:PORT?"
      , "  GET /api/v1/list?ip=IP&list=NAME"
      , "      Is IP a Tor exit permitting connections to a member of list NAME?"
      , "  GET /api/v1/lists"
      , "      The configured lists."
      , "  GET /api/v1/me?ip=IP&port=PORT"
      , "      Is IP a Tor exit permitting connections to PORT on your host?"
      , "  GET /api/v1/exit?ip=IP"
      , "      Is IP a Tor exit, and which relays exit from it?"
      , "  GET /api/ip"
      , "      Are you connecting from a Tor exit?"
      , "  GET /torbulkexitlist[?ip=IP[&port=PORT]]"
      , "      All Tor exit addresses (permitting connections to IP:PORT)."
      , "  GET /exit-addresses"
      , "      Results of active exit tests." ]

-- | The address of the client a request is from. That's the address of the
-- connection, unless it comes from a reverse proxy we trust: then it's the
-- last address in X-Forwarded-For that isn't one of those proxies (each proxy
-- appends the address it got the request from, and only the ones we trust
-- can be believed). If the header is missing or malformed, it's the proxy.
clientAddress :: [AddressPattern] -> SockAddr -> Request -> SockAddr
clientAddress trusted peer req
  | Just peerHost <- hostAddressOf peer, matchesAny trusted peerHost
  , not (null forwarded)
  = case mapM parseHost (reverse forwarded) of
      Nothing -> peer
      Just hosts -> case dropWhile (matchesAny trusted) hosts of
        h : _ -> toSockAddr h
        []    -> toSockAddr (last hosts)
  | otherwise = peer
  where
    forwarded = [ entry | (name, value) <- reqHeaders req
                        , name == B.pack "x-forwarded-for"
                        , entry <- map trim (B.split ',' value)
                        , not (B.null entry) ]
    trim = B.dropWhile (== ' ') . fst . B.spanEnd (== ' ')
    parseHost e
      | Right a <- inet_atoh e = Just (Host4 a)
      | Right a <- inet_atoh6 (unbracket e) = Just (Host6 a)
      | otherwise = Nothing
    unbracket e | B.pack "[" `B.isPrefixOf` e = B.takeWhile (/= ']') (B.drop 1 e)
                | otherwise = e
    toSockAddr (Host4 a) = SockAddrInet 0 (htonl a)
    toSockAddr (Host6 a) = SockAddrInet6 0 0 a 0

-- | The IPv4 address of a socket address, if it has one.
ipv4Of :: SockAddr -> Maybe HostAddress
ipv4Of (SockAddrInet _ a)                     = Just (ntohl a)
ipv4Of (SockAddrInet6 _ _ (0, 0, 0xffff, a) _) = Just a
ipv4Of _                                      = Nothing

-- | The host part of a socket address as text.
showSockAddrHost :: SockAddr -> String
showSockAddrHost addr = case ipv4Of addr of
  Just a  -> inet_htoa a
  Nothing -> case show addr of
    '[':rest -> takeWhile (/= ']') rest
    other    -> other

-- | A response with a content type, a cache policy and a body.
contentType :: String -> (ByteString, ByteString)
contentType t = (B.pack "Content-Type", B.pack t)

textResponse :: Int -> ByteString -> ByteString -> Response
textResponse code cache body = Response code (B.pack "OK")
  [ contentType "text/plain; charset=utf-8"
  , (B.pack "Cache-Control", cache) ] body False

jsonResponse :: ByteString -> JSON -> Response
jsonResponse cache json = Response 200 (B.pack "OK")
  [ contentType "application/json"
  , (B.pack "Cache-Control", cache)
  , (B.pack "Access-Control-Allow-Origin", B.pack "*") ]
  (renderJSON json `B.append` B.pack "\n") False

errorResponse :: Int -> String -> String -> Response
errorResponse code reason msg = Response code (B.pack reason)
  [ contentType "application/json"
  , (B.pack "Cache-Control", B.pack "no-store") ]
  (renderJSON (JObject [(B.pack "error", JString $ B.pack msg)])
     `B.append` B.pack "\n") False
