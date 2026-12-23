{-# OPTIONS_GHC -fno-warn-unused-imports #-}

-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.DNS.Internals
-- License     : Public domain (see LICENSE)
--
-- Maintainer  : tup.tuple@googlemail.com
-- Stability   : alpha
-- Portability : non-portable (imprecise exceptions, pattern guards)
--
-- /Internals/: should only be imported by the public module and tests.
--
-- Decoding and encoding the subset of DNS necessary for running a DNSBL
-- server.
--
-- See RFC 1035 and RFC 2308 for details.
--
-----------------------------------------------------------------------------

-- #not-home
module TorDNSEL.DNS.Internals (
  -- * I\/O
    runServer
  , runServerWith
  , recvMessageFrom
  , udpWorkers
  , udpQueueLength
  , sendMessageTo
  , recvFrom
  , sendTo

  -- ** TCP
  , serveTCPConnection
  , recvExactly
  , tcpFrame

  -- ** Message size
  , udpPayloadLimit
  , encodeResponse
  , truncateMessage

  -- * Serialization
  , Packet(..)
  , encodeMessage
  , decodeMessage
  , decodeQuery
  , maxNamePointers
  , maxQueryAdditional
  , maxTCPQueryLength
  , PutState(..)
  , initialPutState
  , PutMessage
  , runPutMessage
  , incrOffset
  , BinaryPacket(..)

  -- ** Name compression
  , Offset
  , TargetMap(..)
  , emptyTargetMap
  , compressName
  , compressNameStatefully

  -- * Data types
  , Message(..)
  , Question(..)
  , ResourceRecord(..)
  , DomainName(..)
  , Label(..)
  , RCode(..)
  , OpCode(..)
  , Type(..)
  , Class(..)

  -- * EDNS(0)
  , EDNS(..)
  , findEDNS
  , malformedOPT
  , ednsRecord
  , parseEDNSOptions
  , renderEDNSOptions

  -- ** Client subnet (RFC 7871)
  , ClientSubnet(..)
  , clientSubnetOption
  , parseClientSubnet
  , renderClientSubnet
  , clientSubnetIPv4
  , clientSubnetIPv6
  , ednsUDPSize
  , badVersRCode
  ) where

import Control.Concurrent
  (forkIOWithUnmask, killThread, myThreadId, threadDelay, throwTo)
import Control.Concurrent.STM
  (atomically, newTBQueueIO, readTBQueue, writeTBQueue, isFullTBQueue)
import qualified Control.Exception as E
import Control.Monad
  (when, unless, replicateM, liftM2, liftM3, forM, forever, join)
import qualified Control.Monad.State as S
import Control.Monad.Trans (lift)
import Control.DeepSeq
import Data.Bits ((.|.), (.&.), xor, shiftL, shiftR, testBit, setBit)
import qualified Data.List as List
import qualified Data.ByteString as B
import qualified Data.ByteString.Internal as B
import qualified Data.ByteString.Lazy as L
import Data.ByteString (ByteString)
import qualified Data.Map as M
import Data.Map (Map)
import Network.Socket
  (HostAddress, HostAddress6, Socket, SockAddr(..), sendBufTo, recvBufFrom)
import qualified Network.Socket.ByteString as NSB
import Foreign.ForeignPtr (withForeignPtr)
import Foreign.Ptr (plusPtr)
import System.Timeout (timeout)

import Data.Binary (Binary(..), Get, getWord8, putWord8, Word16, Word32)
import Data.Binary.Get
  ( Get, runGet, runGetOrFail, getWord16be, getByteString, bytesRead, lookAhead, skip
  , isEmpty )
import Data.Word (Word8)
import Data.Binary.Put (runPut, putWord16be, putByteString, PutM)

import TorDNSEL.Util

--------------------------------------------------------------------------------
-- I/O

-- | Run a DNS server using a bound UDP socket. Pass received messages to the
-- handler and send back responses returned by the handler. Responses that
-- don't fit in what the query allows ('udpPayloadLimit') are truncated, which
-- tells the client to ask again over TCP.
runServer
  :: Socket -> (Int -> Int -> IO ()) -> (SockAddr -> Message -> IO (Maybe Message))
  -> IO ()
runServer sock stats handler =
  runServerWith [sock] stats (\addr -> return . Just $ handler addr)

-- | 'runServer' on any number of bound UDP sockets (e.g. one IPv4 and one
-- IPv6), deciding as each datagram arrives, from its source alone, whether
-- to answer it at all, and with which handler. Answers go out of the socket
-- the query came in on.
--
-- One thread per socket receives datagrams and queues them; 'udpWorkers'
-- threads take
-- them from the queue, decode them, and answer them. A slow query holds up
-- one worker, not every query behind it. The receiving thread asks @admit@
-- about each datagram first, so that ones we'd drop anyway (e.g. from a
-- client over its rate limit) never take a place in the queue, where they'd
-- crowd out other clients' queries. When the queue is full (more than
-- 'udpQueueLength' datagrams waiting), datagrams are dropped, as the kernel
-- would drop them were we slower still. Dropped datagrams are counted as
-- received, with nothing sent. The workers are killed when this returns or
-- is interrupted.
runServerWith
  :: [Socket] -> (Int -> Int -> IO ())
  -> (SockAddr -> IO (Maybe (Message -> IO (Maybe Message))))
  -> IO ()
runServerWith [] _ _ = forever $ threadDelay maxBound
runServerWith (sock0:socks) stats admit = do
  queue <- newTBQueueIO (fromIntegral udpQueueLength)
  parent <- myThreadId
  -- bracket forks its threads with exceptions masked; unmask them, so that
  -- they can be killed at any time.
  let fork io = forkIOWithUnmask $ \unmask -> unmask io
      -- A socket we can't receive on any more ends the server, whichever
      -- socket it is, for the caller to deal with; otherwise the server
      -- would go on without answering there.
      receiveFor sock = receive queue sock `E.catch` \e ->
        case E.fromException e of
          Just E.ThreadKilled -> return ()
          _                   -> throwTo parent (e :: E.SomeException)
  E.bracket (replicateM udpWorkers . fork $ worker queue)
            (mapM_ killThread) $ \_ ->
    E.bracket (mapM (fork . receiveFor) socks) (mapM_ killThread) $ \_ ->
      receive queue sock0
  where
    receive queue sock = forever $ do
     (pkt,addr) <- NSB.recvFrom sock 4096
     -- Ignore datagrams from privileged ports: legitimate resolvers never
     -- use them, and answering them would let us be used in reflection
     -- attacks against services such as chargen or echo.
     handler <- case sourcePort addr of
       Just port | port >= 1024 -> admit addr `E.catch` \e ->
         case E.fromException e of
           Just (E.SomeAsyncException _) -> E.throwIO e
           Nothing                       -> return Nothing
       _ -> return Nothing
     queued <- case handler of
       Nothing -> return False
       Just h -> atomically $ do
         full <- isFullTBQueue queue
         unless full $ writeTBQueue queue (sock,pkt,addr,h)
         return (not full)
     unless queued $ stats (B.length pkt) 0
    worker queue = forever $ do
      (sock,pkt,addr,h) <- atomically $ readTBQueue queue
      outBytes <- answer sock h (decodeQuery $ Packet pkt) addr
      stats (B.length pkt) outBytes
    -- A failure answering one query mustn't take its worker with it (and
    -- leave the queue with fewer workers): count it as nothing sent.
    answer sock h msg addr = handleQuery sock h msg addr `E.catch` \e ->
      case E.fromException e of
        Just (E.SomeAsyncException _) -> E.throwIO e
        Nothing                       -> return 0
    handleQuery sock h (Just query) sockAddr = do
      response <- h query
      case response of
        Just r  -> sendMessageTo sock (udpPayloadLimit query) r sockAddr
        Nothing -> return 0
    handleQuery _ _ _ _ = return 0
    sourcePort (SockAddrInet port _)      = Just (fromIntegral port :: Int)
    sourcePort (SockAddrInet6 port _ _ _) = Just (fromIntegral port)
    sourcePort _                          = Nothing

-- | How many threads answer queries arriving over UDP (see 'runServer').
udpWorkers :: Int
udpWorkers = 4

-- | How many datagrams may wait to be answered (see 'runServer').
udpQueueLength :: Int
udpQueueLength = 1024

-- | Read a DNS message from a bound UDP socket. Return the source 'SockAddr',
-- the number of bytes read, and @'Just' msg@ if the message is a query we
-- could parse ('decodeQuery').
recvMessageFrom :: Socket -> IO (Maybe Message, Int, SockAddr)
recvMessageFrom sock = do
  -- EDNS(0) queries may be larger than 512 bytes.
  (pkt,sockAddr) <- recvFrom sock 4096
  return (decodeQuery $ Packet pkt, B.length pkt, sockAddr)

-- | Send a DNS message of at most @limit@ bytes to a 'SockAddr' with a UDP
-- socket (see 'encodeResponse'). Return the number of bytes sent.
sendMessageTo :: Socket -> Int -> Message -> SockAddr -> IO Int
sendMessageTo sock limit msg sockAddr =
  case encodeResponse limit msg of
    Just bs -> sendTo sock bs sockAddr >> return (B.length bs)
    Nothing -> return 0

-- | The largest UDP response we send to a query: 512 bytes, or the payload
-- size the client advertises with EDNS(0) up to our own ('ednsUDPSize')
-- (RFC 6891, section 6.2.5).
udpPayloadLimit :: Message -> Int
udpPayloadLimit query = case findEDNS query of
  Just e  -> fromIntegral . max 512 . min ednsUDPSize $ ednsPayloadSize e
  Nothing -> 512

-- | Encode a message in at most @limit@ bytes. A response that doesn't fit is
-- truncated ('truncateMessage'), as RFC 1035 and RFC 7766 prescribe, so that
-- the client retries over TCP. A query that doesn't fit is dropped.
encodeResponse :: Int -> Message -> Maybe ByteString
encodeResponse limit msg
  | B.length full <= limit                 = Just full
  | msgQR msg, B.length truncated <= limit = Just truncated
  | otherwise                              = Nothing
  where
    full      = unPacket $ encodeMessage msg
    truncated = unPacket . encodeMessage $ truncateMessage msg

-- | Set the TC bit and remove all records except the OPT pseudo-record.
truncateMessage :: Message -> Message
truncateMessage msg =
  msg { msgTC = True, msgAnswers = [], msgAuthority = []
      , msgAdditional = [ rr | rr@UnsupportedResourceRecord{rrType = TOPT}
                                 <- msgAdditional msg ] }

-- | Serve DNS queries arriving over an accepted TCP connection (RFC 7766):
-- each message is preceded by its length as a 16-bit big-endian integer, and
-- a client may send queries one after another. Answer them in order until the
-- client closes the connection, sends something that isn't a DNS query
-- ('decodeQuery') or is longer than 'maxTCPQueryLength', has
-- sent @maxQueries@ queries, or makes us wait longer than @idle@ microseconds
-- (asked anew for each wait, so that it can depend on how busy we are) for a
-- query or for sending a response. The statistics action and handler are as
-- for 'runServer'. Doesn't close the socket.
serveTCPConnection
  :: Socket -> SockAddr -> IO Int -> Int -> (Int -> Int -> IO ())
  -> (SockAddr -> Message -> IO (Maybe Message)) -> IO ()
serveTCPConnection sock addr idle maxQueries stats handler = loop maxQueries
  where
    loop 0 = return ()
    loop n = do
      mbLen <- recvTimeout 2
      whenJust mbLen $ \lenBytes -> do
        let len = fromIntegral (B.index lenBytes 0) `shiftL` 8 .|.
                  fromIntegral (B.index lenBytes 1)
        -- A longer message isn't a query we'd answer: close the connection
        -- rather than read it.
        mbPkt <- if len == 0 || len > maxTCPQueryLength
                   then return Nothing else recvTimeout len
        whenJust mbPkt $ \pkt ->
          whenJust (decodeQuery (Packet pkt)) $ \query -> do
            response <- handler addr query
            sent <- case response >>= encodeResponse 65535 of
              Just bs -> do
                -- A client that doesn't read its responses mustn't block us.
                t <- idle
                fmap (fmap (const (2 + B.length bs))) . timeout t $
                  NSB.sendAll sock (tcpFrame bs)
              Nothing -> return (Just 0)
            whenJust sent $ \out -> do
              stats (2 + len) out
              loop (n - 1 :: Int)
    recvTimeout k = do
      t <- idle
      fmap join . timeout t $ recvExactly sock k

-- | Read exactly @n@ bytes from a stream socket. Return 'Nothing' if the
-- connection is closed first.
recvExactly :: Socket -> Int -> IO (Maybe ByteString)
recvExactly sock n = go n []
  where
    go 0 acc = return . Just $! B.concat (reverse acc)
    go k acc = do
      bs <- NSB.recv sock k
      if B.null bs then return Nothing else go (k - B.length bs) (bs : acc)

-- | Prefix a message with its length, for DNS over TCP. The message must be
-- at most 65535 bytes long.
tcpFrame :: ByteString -> ByteString
tcpFrame bs = B.pack [fromIntegral (l `shiftR` 8), fromIntegral l] `B.append` bs
  where l = B.length bs

-- | A wrapper for using 'recvBufFrom' with 'ByteString's.
recvFrom :: Socket -> Int -> IO (ByteString, SockAddr)
recvFrom sock i = do
  (bs, sockAddr) <- B.createAndTrim' i $ \p -> do
    (l,addr) <- recvBufFrom sock p i
    return (0, l, addr)
  return (bs, sockAddr)

-- | A wrapper for using 'sendBufTo' with 'ByteString's.
sendTo :: Socket -> ByteString -> SockAddr -> IO Int
sendTo _    (B.PS _  _ 0) _        = return 0
sendTo sock (B.PS ps s l) sockAddr =
  withForeignPtr ps $ \p -> sendBufTo sock (p `plusPtr` s) l sockAddr

--------------------------------------------------------------------------------
-- Serialization

-- | An encoded DNS message.
newtype Packet = Packet { unPacket :: ByteString }
  deriving (Eq, Show)

-- | Encode a DNS message.
encodeMessage :: Message -> Packet
encodeMessage = Packet . B.concat . L.toChunks . runPutMessage . putPacket

-- | Decode a DNS message, returning @'Just' _@ if parsing succeeded. The
-- result is fully evaluated.
--
-- Decoding is total: since binary 0.7 'Get' is strict and reports every
-- failure (short input, bad lengths, bad pointers, ...) through 'fail', which
-- 'runGetOrFail' turns into 'Left', and the decoders below use no partial
-- functions. (The property tests check this on random input.) So there is no
-- need to catch exceptions, and this needn't be in 'IO'.
decodeMessage :: Packet -> Maybe Message
decodeMessage pkt =
  case runGetOrFail (getPacket pkt) (L.fromChunks [unPacket pkt]) of
    Left _          -> Nothing
    Right (_, _, m) -> Just $!! m

-- | Decode a message that arrived as a query: 'decodeMessage', but only for a
-- message whose header says it's a query (QR clear) asking one question, with
-- no answer or authority records and at most 'maxQueryAdditional' additional
-- records (an OPT record, and room for a TSIG). Anything else isn't a query
-- we can answer, and is dropped without reading its records, so that a
-- message crafted to be expensive to decode costs us nothing.
decodeQuery :: Packet -> Maybe Message
decodeQuery pkt@(Packet bs)
  | B.length bs < 12                 = Nothing
  | B.index bs 2 .&. 0x80 /= 0       = Nothing    -- QR: a response
  | count 4 /= 1                     = Nothing    -- QDCOUNT
  | count 6 /= 0 || count 8 /= 0     = Nothing    -- ANCOUNT, NSCOUNT
  | count 10 > maxQueryAdditional    = Nothing    -- ARCOUNT
  | otherwise                        = decodeMessage pkt
  where
    count i = fromIntegral (B.index bs i) `shiftL` 8 .|.
              (fromIntegral (B.index bs (i + 1)) :: Int)

-- | The most additional records a query may carry (see 'decodeQuery').
maxQueryAdditional :: Int
maxQueryAdditional = 2

-- | The longest query we read over TCP. Queries are small; the length prefix
-- allows 65535 bytes, but there's no reason to read (or decode) that much.
maxTCPQueryLength :: Int
maxTCPQueryLength = 4096

-- | A value representing the current name compression targets and current
-- offset (in bytes) into the datagram we're serializing.
data PutState = PutState
  { psTargets :: !TargetMap
  , psCurOff  :: !Offset }

-- | The initial state before we start writing a datagram.
initialPutState :: PutState
initialPutState = PutState emptyTargetMap 0

-- | The state\/writer monad we use to serialize messages.
type PutMessage = S.StateT PutState PutM ()

-- | Run an action in the serialization monad, returning a lazy 'ByteString'
-- containing the serialized datagram.
runPutMessage :: PutMessage -> L.ByteString
runPutMessage = runPut . flip S.evalStateT initialPutState

-- | Increment the current offset by @n@ bytes.
incrOffset :: Offset -> PutMessage
incrOffset n = S.modify $ \s -> s { psCurOff = psCurOff s + n }

-- | Binary serialization and deserialization of a packet. The entire packet is
-- available as context for deserialization, since compressed domain names
-- point back into it. (Passing it explicitly is simpler than a ReaderT over
-- 'Get', and costs nothing.)
class BinaryPacket a where
  getPacket :: Packet -> Get a
  putPacket :: a -> PutMessage

--------------------------------------------------------------------------------
-- Name compression

-- | A byte offset into a datagram.
type Offset = Int

-- | A tree of labels used as compression targets. The top level represents
-- top-level domain names, the second level second-level and so on. Making this
-- a newtype triggers a bug in GHC 6.6.
data TargetMap = TargetMap !(Map Label (Offset, TargetMap))
  deriving Show

-- | The empty target map.
emptyTargetMap :: TargetMap
emptyTargetMap = TargetMap M.empty

-- | Given the current offset into a datagram, compress a domain name. Return
-- the compressed name and the updated map of compression targets.
compressName :: Offset -> DomainName -> TargetMap -> (ByteString, TargetMap)
compressName initOff (DomainName labels) = compress Nothing (reverse labels)
  where
    compress off lls@(l:ls) targets
      | Just (off', subTargets) <- lookupZone l targets
      = let (compressedName, subTargets') = compress (Just off') ls subTargets
        in (compressedName, insertZone l (off', subTargets') targets)
      | otherwise
      = let offs = tail $ scanr (\(Label x) a -> a + 1 + B.length x) initOff lls
        in (encodeName (reverse lls) off, insertZones (lls `zip` offs) targets)
    compress off [] targets
      = (encodeOffset off, targets)

    insertZones ((l,off):ls) targets
      = insertZone l (off, insertZones ls emptyTargetMap) targets
    insertZones [] targets = targets

    encodeName ls off = B.concat . L.toChunks . runPut $
      mapM_ put ls >> putByteString (encodeOffset off)

    encodeOffset Nothing    = B.singleton 0
    encodeOffset (Just off) = B.pack . map fromIntegral $ [ptr `shiftR` 8, ptr]
      where ptr = off .|. 0xc000

    lookupZone k (TargetMap targets) = k `M.lookup` targets

    insertZone k v (TargetMap targets) = TargetMap (M.insert k v targets)

-- | Compress a domain name, updating the compression target and current
-- offset state. Return the compressed name.
compressNameStatefully :: DomainName -> S.StateT PutState PutM ByteString
compressNameStatefully name = do
  s <- S.get
  let (name', targets) = compressName (psCurOff s) name (psTargets s)
  S.put $ PutState targets (psCurOff s + B.length name')
  return name'

--------------------------------------------------------------------------------
-- Data types

-- | A DNS message containing the header, question, and possibly answers.
data Message = Message
  { -- | A message identifier set by the originator.
    msgID         :: !Word16,
    -- | Is this message a response?
    msgQR         :: !Bool,
    -- | The kind of query in this message.
    msgOpCode     :: !OpCode,
    -- | Is the name server an authority for this domain name?
    msgAA         :: !Bool,
    -- | Is this a truncated response?
    msgTC         :: !Bool,
    -- | Does the originator desire the query to be pursued recursively?
    msgRD         :: !Bool,
    -- | Does the name server support recursive queries?
    msgRA         :: !Bool,
    -- | Has the data in this response been verified by the name server?
    msgAD         :: !Bool,
    -- | Is non-verified data acceptable to the resolver sending this query?
    msgCD         :: !Bool,
    -- | Response code set by the name server.
    msgRCode      :: !RCode,
    -- | The first question set by the originator.
    msgQuestion   :: !Question,
    -- | Answers to the question set by the name server.
    msgAnswers    :: ![ResourceRecord],
    -- | Authority records set by the name server.
    msgAuthority  :: ![ResourceRecord],
    -- | Additional records set by the name server.
    msgAdditional :: ![ResourceRecord] }
  deriving (Eq, Show)

instance NFData Message where
  rnf !msg = msgQuestion   msg `deepseq`
             msgAnswers    msg `deepseq`
             msgAuthority  msg `deepseq`
             msgAdditional msg `deepseq` ()

instance BinaryPacket Message where
  getPacket pkt = do
    i <- get
    flags <- getWord16be
    let [qr,aa,tc,rd,ra,ad,cd] = map (testBit flags) [15,10,9,8,7,5,4]
        opCode = case flags `shiftR` 11 .&. 0xf of
          0 -> StandardQuery
          1 -> InverseQuery
          2 -> ServerStatusRequest
          _ -> UnknownOpCode (fromIntegral $ flags `shiftR` 11 .&. 0xf)
        rCode = case flags .&. 0xf of
          0 -> NoError
          1 -> FormatError
          2 -> ServerFailure
          3 -> NXDomain
          4 -> NotImplemented
          5 -> Refused
          _ -> UnknownRCode (fromIntegral $ flags .&. 0xf)
    qdCount <- getWord16be
    anCount <- getWord16be
    nsCount <- getWord16be
    arCount <- getWord16be
    questions <- replicateM (fromIntegral qdCount) (getPacket pkt)
    question <- case questions of
      q:_ -> return q
      []  -> fail "no question"
    answers    <- replicateM (fromIntegral anCount) (getPacket pkt)
    authority  <- replicateM (fromIntegral nsCount) (getPacket pkt)
    additional <- replicateM (fromIntegral arCount) (getPacket pkt)
    isEnd <- isEmpty
    () <- unless isEnd $
      fail "unexpected extra bytes after message"
    return $! Message i qr opCode aa tc rd ra ad cd rCode question answers
                      authority additional

  putPacket (Message ident qr opCode aa tc rd ra ad cd rCode question answers
                     authority additional) = do
    lift $ do
      put ident
      putWord16be $ flags (opCode' .|. rCode')
      putWord16be 1
      mapM_ (putWord16be . fromIntegral . length)
        [answers, authority, additional]
    incrOffset 12
    putPacket question
    mapM_ (mapM_ putPacket) [answers, authority, additional]
    where
      flags = List.foldl' (.) id [flip setBit bit | (flag,bit) <- bitFlags, flag]
      bitFlags = [qr,aa,tc,rd,ra,ad,cd] `zip` [15,10,9,8,7,5,4]
      opCode' = (`shiftL` 11) $ case opCode of
        StandardQuery       -> 0
        InverseQuery        -> 1
        ServerStatusRequest -> 2
        UnknownOpCode c     -> fromIntegral c .&. 0xf
      rCode' = case rCode of
        NoError        -> 0
        FormatError    -> 1
        ServerFailure  -> 2
        NXDomain       -> 3
        NotImplemented -> 4
        Refused        -> 5
        UnknownRCode c -> fromIntegral c .&. 0xf

-- | A question to the name server.
data Question = Question
  { -- | The domain name this question is about.
    qName  :: !DomainName,
    -- | The type of this question. We only support 'A' and *.
    qType  :: !Type,
    -- | The class of this question. We only support 'IN'.
    qClass :: !Class }
  deriving (Eq, Show)

instance NFData Question where
  rnf !q = rnf (qName q)

instance BinaryPacket Question where
  getPacket pkt = liftM3 Question (getPacket pkt) get get

  putPacket (Question name qsType qsClass) = do
    putPacket name
    lift $ do
      put qsType
      put qsClass
    incrOffset 4

-- | A resource record.
data ResourceRecord
  -- | A record containing an IPv4 address.
  = A
    { -- | The domain name to which this record pertains.
      rrName :: !DomainName,
      -- | A time interval, in seconds, that the answer may be cached.
      rrTTL  :: !Word32,
      -- | An IPv4 address.
      aAddr  :: !HostAddress }

  -- | An authoritative name server record.
  | NS
    { -- | The domain name to which this record pertains.
      rrName  :: !DomainName,
      -- | A time interval, in seconds, that the answer may be cached.
      rrTTL   :: !Word32,
      -- | The host that should be authoritative for this zone.
      nsDName :: !DomainName }

  -- | A start of zone of authority record.
  | SOA
    { -- | The domain name to which this record pertains.
      rrName     :: !DomainName,
      -- | A time interval, in seconds, that the answer may be cached.
      rrTTL      :: !Word32,
      -- | The name server that was the original source of data for this zone.
      soaMName   :: !DomainName,
      -- | A name specifying the email address of the person responsible for
      -- this zone.
      soaRName   :: !DomainName,
      -- | The version number of the original copy of this zone.
      soaSerial  :: !Word32,
      -- | The number of seconds before the zone should be refreshed.
      soaRefresh :: !Word32,
      -- | The number of seconds before a failed refresh should be retried.
      soaRetry   :: !Word32,
      -- | The number of seconds that can elapse before the zone is no longer
      -- authoritative.
      soaExpire  :: !Word32,
      -- | The default TTL of records that do not contain a TTL, and the TTL of
      -- negative responses.
      soaMinimum :: !Word32 }

  -- | A record containing one or more character strings.
  | TXT
    { -- | The domain name to which this record pertains.
      rrName     :: !DomainName,
      -- | A time interval, in seconds, that the answer may be cached.
      rrTTL      :: !Word32,
      -- | The character strings, each at most 255 bytes long.
      txtStrings :: ![ByteString] }

  -- | An unsupported record. The EDNS(0) OPT pseudo-record is represented
  -- this way too.
  | UnsupportedResourceRecord
    { -- | The domain name to which this record pertains.
      rrName  :: !DomainName,
      -- | A time interval, in seconds, that the answer may be cached.
      rrTTL   :: !Word32,
      -- | The 'Type' of this record.
      rrType  :: !Type,
      -- | The 'Class' of this record.
      rrClass :: !Class,
      -- | An opaque 'ByteString' containing the resource data.
      rrData  :: !ByteString }
  deriving (Eq, Show)

instance NFData ResourceRecord where
  rnf !rr = rrName rr `deepseq`
      case rr of
           A{}   -> aAddr rr `deepseq` ()
           NS{}  -> nsDName rr `deepseq` ()
           SOA{} -> soaMName rr `deepseq` soaRName rr `deepseq` ()
           TXT{} -> txtStrings rr `deepseq` ()
           _     -> ()

instance BinaryPacket ResourceRecord where
  getPacket pkt = do
    name   <- getPacket pkt
    rType  <- get
    rClass <- get
    ttl    <- get
    len    <- getWord16be
    begin  <- bytesRead
    rec <- case (rClass, rType) of
      (IN,TA)   -> A name ttl `fmap` get
      (IN,TTXT) -> TXT name ttl `fmap` getStrings (fromIntegral len)
      (IN,TNS)  -> NS name ttl `fmap` getPacket pkt
      (IN,TSOA) -> do
        mName <- getPacket pkt
        rName <- getPacket pkt
        serial  <- get
        refresh <- get
        retry   <- get
        expire  <- get
        minim   <- get
        return $! SOA name ttl mName rName serial refresh retry expire minim
      _         -> do
        rData <- getByteString $ fromIntegral len
        return $! UnsupportedResourceRecord name ttl rType rClass rData
    end <- bytesRead
    if end - begin == fromIntegral len
      then return rec
      else fail "incorrect rdata length"
    where
      getStrings :: Int -> Get [ByteString]
      getStrings 0 = return []
      getStrings n = do
        l <- getWord8
        when (fromIntegral l + 1 > n) $ fail "character string too long"
        str <- getByteString (fromIntegral l)
        (str :) `fmap` getStrings (n - 1 - fromIntegral l)

  putPacket (A name ttl addr) = do
    putPacket name
    lift $ put TA >> put IN >> put ttl >> putWord16be 4 >> put addr
    incrOffset 14

  putPacket (NS name ttl dName) = do
    putPacket name
    lift $ put TNS >> put IN >> put ttl
    incrOffset 10
    dName' <- compressNameStatefully dName
    lift $ do
      putWord16be . fromIntegral . B.length $ dName'
      putByteString dName'

  putPacket (SOA name ttl mName rName serial refresh retry expire minim) = do
    putPacket name
    lift $ put TSOA >> put IN >> put ttl
    incrOffset 10
    mName' <- compressNameStatefully mName
    rName' <- compressNameStatefully rName
    lift $ do
      putWord16be . fromIntegral $ B.length mName' + B.length rName' + 20
      mapM_ putByteString [mName', rName']
      mapM_ put [serial, refresh, retry, expire, minim]
    incrOffset 20

  putPacket (TXT name ttl strs) = do
    putPacket name
    lift $ do
      put TTXT >> put IN >> put ttl
      putWord16be . fromIntegral $ rdLen
      mapM_ (\s -> putWord8 (fromIntegral $ B.length s) >> putByteString s) strs'
    incrOffset (10 + rdLen)
    where
      strs' = map (B.take 255) strs
      rdLen = sum $ map ((+ 1) . B.length) strs'

  -- The wire format is NAME TYPE CLASS TTL RDLENGTH RDATA.
  putPacket (UnsupportedResourceRecord name ttl rType rClass rData) = do
    putPacket name
    lift $ do
      put rType >> put rClass >> put ttl
      putWord16be . fromIntegral . B.length $ rData
      putByteString rData
    incrOffset (10 + B.length rData)

-- | A domain name.
newtype DomainName = DomainName [Label]
  deriving (Eq, Show)

instance NFData DomainName where
  rnf (DomainName ls) = rnf ls

instance BinaryPacket DomainName where
  -- Read a DomainName as a sequence of 'Label's ending with either a null label
  -- or a pointer to a label in a prior domain name.
  --
  -- A pointer must point backwards, so following pointers always ends; but a
  -- name may still follow a long chain of pointers, and every record of a
  -- message may name the end of the same chain, so that decoding a message
  -- would take time quadratic in its size. Follow at most 'maxNamePointers'
  -- pointers in one name, and stop reading as soon as the name grows longer
  -- than 255 bytes, so that each name costs time bounded by a constant.
  getPacket (Packet pkt) =
    fmap DomainName . getLabels maxNamePointers 1 . fromIntegral =<< bytesRead
    where
      -- @getLabels hops len p@: @hops@ pointers may still be followed, the
      -- labels read so far take @len@ bytes (counting the final null label),
      -- and @p@ is where the name (or the part of it a pointer led to) began.
      getLabels :: Int -> Int -> Int -> Get [Label]
      getLabels hops len p = do
        l <- lookAhead getWord8
        case l of
          0                        -> skip 1 >> return []
          _ | l .&. 0xc0 == 0xc0 -> do
                ptr <- (fromIntegral . xor 0xc000) `fmap` getWord16be
                () <- unless (ptr < p && ptr >= 12) $
                  fail "invalid name pointer"
                () <- when (hops <= 0) $
                  fail "too many name pointers"
                let -- names can't overlap
                    prior = B.take (p - ptr) . B.drop ptr $ pkt
                case runGetOrFail (getLabels (hops - 1) len ptr)
                                  (L.fromChunks [prior]) of
                  Left (_, _, e)     -> fail e
                  Right (_, _, ls)   -> return ls
            | l > 63               -> fail "label too long"
            | len' > 255           -> fail "domain name too long"
            | otherwise            -> liftM2 (:) get (getLabels hops len' p)
            where len' = len + 1 + fromIntegral l

  -- Write a DomainName as a possibly null list of 'Label's terminated by
  -- either a null label or a pointer to a label from a prior domain name.
  putPacket = (lift . putByteString =<<) . compressNameStatefully

-- | The most compression pointers we follow while reading one domain name. A
-- name has at most 127 labels, so a well-formed one never needs more.
maxNamePointers :: Int
maxNamePointers = 127

-- | A 'DomainName' is represented as a sequence of labels.
newtype Label = Label { unLabel :: ByteString }
  deriving (Eq, Ord, Show)

instance NFData Label where
  rnf = rwhnf

instance Binary Label where
  get = do
    len <- getWord8
    Label `fmap` getByteString (fromIntegral len)

  put (Label label) = do
    putWord8 . fromIntegral . B.length $ label
    putByteString label

-- | A response code set by the name server.
data RCode
  = NoError        -- ^ No error condition.
  | FormatError    -- ^ The name server was unable to interpret the query.
  | ServerFailure  -- ^ The name server was unable to process this query due
                   -- to a problem with the name server.
  | NXDomain       -- ^ The domain name referenced in the query does not exist.
  | NotImplemented -- ^ The name server does not support the requested
                   -- kind of query.
  | Refused        -- ^ The name server refuses to perform the specified
                   -- operation for policy reasons.
  | UnknownRCode !Word8 -- ^ Any other response code.
  deriving (Eq, Show)

instance NFData RCode where
  rnf = rwhnf

-- | Specifies the kind of query in a message set by the originator.
data OpCode
  = StandardQuery       -- ^ A standard query. We only support this opcode.
  | InverseQuery        -- ^ An inverse query. (obsolete)
  | ServerStatusRequest -- ^ A server status request.
  | UnknownOpCode !Word8 -- ^ Any other opcode (e.g. NOTIFY or UPDATE).
  deriving (Eq, Show)

instance NFData OpCode where
  rnf = rwhnf

-- | The TYPE or QTYPE values that appear in resource records or questions,
-- respectively.
data Type
  = TA                      -- ^ An IPv4 host address.
  | TNS                     -- ^ An authoritative name server.
  | TSOA                    -- ^ A start of zone of authority.
  | TTXT                    -- ^ Text strings.
  | TOPT                    -- ^ The EDNS(0) OPT pseudo-record.
  | TAny                    -- ^ A request for all records.
  | UnsupportedType !Word16 -- ^ Any other type.
  deriving (Eq, Show)

instance NFData Type where
  rnf = rwhnf

instance Binary Type where
  get = do
    t <- get
    case t of
      1   -> return TA
      2   -> return TNS
      6   -> return TSOA
      16  -> return TTXT
      41  -> return TOPT
      255 -> return TAny
      _   -> return $ UnsupportedType t

  put TA                  = putWord16be 1
  put TNS                 = putWord16be 2
  put TSOA                = putWord16be 6
  put TTXT                = putWord16be 16
  put TOPT                = putWord16be 41
  put TAny                = putWord16be 255
  put (UnsupportedType t) = put t

-- | The CLASS or QCLASS values that appear in resource records or questions,
-- respectively.
data Class
  = IN                       -- ^ The Internet. We only support this class.
  | AnyClass                 -- ^ QCLASS * (255), a request for any class.
  | UnsupportedClass !Word16 -- ^ Any other class.
  deriving (Eq, Show)

instance NFData Class where
  rnf = rwhnf

instance Binary Class where
  get = do
    c <- get
    case c of
      1   -> return IN
      255 -> return AnyClass
      _   -> return $ UnsupportedClass c

  put IN                   = putWord16be 1
  put AnyClass             = putWord16be 255
  put (UnsupportedClass c) = put c

--------------------------------------------------------------------------------
-- EDNS(0)

-- | The EDNS(0) information carried by an OPT pseudo-record (RFC 6891).
data EDNS = EDNS
  { ednsPayloadSize :: !Word16 -- ^ The requestor's UDP payload size.
  , ednsExtRCode    :: !Word8  -- ^ Upper 8 bits of the extended RCODE.
  , ednsVersion     :: !Word8  -- ^ The EDNS version.
  , ednsDO          :: !Bool   -- ^ The DNSSEC OK bit.
    -- | The options, as (code, data), or 'Nothing' if they are malformed.
  , ednsOptions     :: !(Maybe [(Word16, ByteString)])
  } deriving (Eq, Show)

-- | Find the EDNS information in a message's additional section, if any.
-- | Does a message carry its OPT pseudo-record wrongly: more than one, or
-- one not owned by the root (RFC 6891, sections 6.1.1 and 6.1.2)? A query
-- that does gets a FORMERR.
malformedOPT :: Message -> Bool
malformedOPT msg = case [rrName rr | rr@UnsupportedResourceRecord{rrType = TOPT}
                                      <- msgAdditional msg] of
  []                 -> False
  [DomainName []]    -> False
  _                  -> True

findEDNS :: Message -> Maybe EDNS
findEDNS msg = case [rr | rr@UnsupportedResourceRecord{rrType = TOPT}
                            <- msgAdditional msg] of
  UnsupportedResourceRecord _ ttl _ cls rdata : _ ->
    Just $! EDNS (classValue cls) (fromIntegral $ ttl `shiftR` 24)
                 (fromIntegral $ ttl `shiftR` 16) (testBit ttl 15)
                 (parseEDNSOptions rdata)
  _ -> Nothing
  where
    classValue IN                   = 1
    classValue AnyClass             = 255
    classValue (UnsupportedClass c) = c

-- | Split the RDATA of an OPT record into options: each is a 16-bit code, a
-- 16-bit length and that many bytes of data.
parseEDNSOptions :: ByteString -> Maybe [(Word16, ByteString)]
parseEDNSOptions bs
  | B.null bs = Just []
  | B.length bs < 4 = Nothing
  | B.length rest < len = Nothing
  | otherwise = ((code, B.take len rest) :) `fmap` parseEDNSOptions (B.drop len rest)
  where
    code = word16 0
    len = fromIntegral (word16 2) :: Int
    rest = B.drop 4 bs
    word16 :: Int -> Word16
    word16 i = fromIntegral (B.index bs i) `shiftL` 8 .|.
               fromIntegral (B.index bs (i + 1))

-- | The RDATA of an OPT record carrying the given options.
renderEDNSOptions :: [(Word16, ByteString)] -> ByteString
renderEDNSOptions = B.concat . concatMap render
  where
    render (code, d) = [word16 code, word16 (fromIntegral $ B.length d), d]
    word16 :: Word16 -> ByteString
    word16 w = B.pack [fromIntegral (w `shiftR` 8), fromIntegral w]

-- | An OPT pseudo-record advertising our UDP payload size, carrying the given
-- extended RCODE bits and options and echoing the DO bit (RFC 3225).
ednsRecord :: Word8 -> Bool -> [(Word16, ByteString)] -> ResourceRecord
ednsRecord extRCode dnssecOK options =
  UnsupportedResourceRecord (DomainName []) ttl TOPT
                            (UnsupportedClass ednsUDPSize)
                            (renderEDNSOptions options)
  where
    ttl = (fromIntegral extRCode `shiftL` 24) .|.
          (if dnssecOK then 0x8000 else 0)

-- | The UDP payload size we advertise. 1232 bytes avoids IP fragmentation on
-- practically all paths (DNS Flag Day 2020).
ednsUDPSize :: Word16
ednsUDPSize = 1232

-- | The EDNS option code of the client subnet option.
clientSubnetOption :: Word16
clientSubnetOption = 8

-- | The client subnet option (RFC 7871): a resolver tells us the network of
-- the client it's asking for.
data ClientSubnet = ClientSubnet
  { csFamily       :: !Word16     -- ^ 1 for IPv4, 2 for IPv6.
  , csSourcePrefix :: !Word8      -- ^ How many leading bits of the address.
  , csScopePrefix  :: !Word8      -- ^ How many the answer depends on.
  , csAddress      :: !ByteString -- ^ The leading bytes of the address.
  } deriving (Eq, Show)

-- | Parse the data of a client subnet option. Return 'Nothing' for anything
-- RFC 7871 (section 7.1.1) says to answer with FORMERR: an unknown family, a
-- prefix longer than the address, an address of the wrong length or with
-- bits set beyond the prefix, or a non-zero scope in a query.
parseClientSubnet :: ByteString -> Maybe ClientSubnet
parseClientSubnet bs
  | B.length bs < 4 = Nothing
  | family `notElem` [1, 2] = Nothing
  | fromIntegral source > maxBits = Nothing
  | scope /= 0 = Nothing
  | B.length addr /= (fromIntegral source + 7) `div` 8 = Nothing
  | not (B.null addr), source `mod` 8 /= 0
  , B.last addr .&. (0xff `shiftR` fromIntegral (source `mod` 8)) /= 0
  = Nothing
  | otherwise = Just $! ClientSubnet family source scope addr
  where
    family = fromIntegral (B.index bs 0) `shiftL` 8 .|. fromIntegral (B.index bs 1)
    source = B.index bs 2
    scope = B.index bs 3
    addr = B.drop 4 bs
    maxBits = if family == 1 then 32 else 128 :: Int

-- | The data of a client subnet option.
renderClientSubnet :: ClientSubnet -> ByteString
renderClientSubnet (ClientSubnet family source scope addr) =
  B.concat [ B.pack [ fromIntegral (family `shiftR` 8), fromIntegral family
                    , source, scope ]
           , addr ]

-- | The IPv4 address of an IPv4 client subnet, with the bits beyond the
-- prefix zero.
clientSubnetIPv4 :: ClientSubnet -> Maybe HostAddress
clientSubnetIPv4 cs
  | csFamily cs == 1 =
      Just . List.foldl' (\a b -> a `shiftL` 8 .|. fromIntegral b) 0 . B.unpack .
        B.take 4 $ csAddress cs `B.append` B.replicate 4 0
  | otherwise = Nothing

-- | The IPv6 address of an IPv6 client subnet, with the bits beyond the
-- prefix zero.
clientSubnetIPv6 :: ClientSubnet -> Maybe HostAddress6
clientSubnetIPv6 cs
  | csFamily cs == 2 =
      let bytes = B.unpack . B.take 16 $ csAddress cs `B.append` B.replicate 16 0
          word = List.foldl' (\a b -> a `shiftL` 8 .|. fromIntegral b) 0
          w i = word (take 4 (drop (4 * i) bytes))
      in Just (w 0, w 1, w 2, w 3)
  | otherwise = Nothing

-- | The extended RCODE BADVERS (16), split into the 4 bits carried in the
-- header and the 8 bits carried in the OPT record.
badVersRCode :: (RCode, Word8)
badVersRCode = (NoError, 1)

