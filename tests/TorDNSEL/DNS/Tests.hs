-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.DNS.Tests
-- License     : Public domain (see LICENSE)
--
-- Maintainer  : tup.tuple@googlemail.com
-- Stability   : alpha
-- Portability : non-portable (imprecise exceptions)
--
-- DNS tests.
--
-----------------------------------------------------------------------------

-- #hide
module TorDNSEL.DNS.Tests (tests) where

import Data.Maybe (isJust)
import Control.Concurrent (forkIO, killThread, threadDelay)
import qualified Control.Exception as E
import Control.Monad (replicateM, forM_)
import Network.Socket
  ( Family(AF_INET), SocketType(Datagram), SockAddr(..), socket
  , bind, close, getSocketName, tupleToHostAddress )
import qualified Network.Socket.ByteString as NSB
import System.Timeout (timeout)
import qualified Data.ByteString as B
import qualified Data.ByteString.Internal as B (c2w)
import qualified Data.ByteString.Lazy as L
import Test.HUnit (Test(..), (@=?))

import Data.Binary.Get (runGet, skip)

import TorDNSEL.DNS.Internals

tests = TestList $ TestCase udpWorkersTest : TestCase udpAdmitTest
                 : TestCase udpSocketFailure : map TestCase (
  [ Just q @=? decodeMessage query
  , Just r @=? decodeMessage aResponse
  , Just r' @=? decodeMessage soaResponse
  , Just nsr @=? decodeMessage nsResponse
  , Nothing @=? decodeMessage cyclicPtrs
  , Nothing @=? decodeMessage cyclicPtrs'
  , query @=? encodeMessage q
  , aResponse @=? encodeMessage r
  , Just soaResponse @=? fmap encodeMessage (decodeMessage soaResponse)
  , Just nsResponse @=? fmap encodeMessage (decodeMessage nsResponse)
  , Just (Question name TA AnyClass) @=?
      fmap msgQuestion (decodeMessage anyClassQuery)
  , compNames' @=? compNames
  , decompNames' @=? decompNames
  -- Following a chain of compression pointers: within 'maxNamePointers'
  -- the name decodes; beyond it, the message is rejected.
  -- (The second record's name is a pointer to the chain's end: following it
  -- takes n + 1 pointers.)
  , Just name @=? fmap (rrName . (!! 1) . msgAnswers)
                       (decodeMessage (pointerChain (maxNamePointers - 1) 2))
  , Nothing @=? decodeMessage (pointerChain maxNamePointers 2)
  -- 'decodeQuery' takes queries only, and never reads their records.
  , Just q @=? decodeQuery query
  , Nothing @=? decodeQuery aResponse
  , Nothing @=? decodeQuery (pointerChain 100 50)
  , Nothing @=? decodeQuery (withCounts 2 0 0 0 query)
  , Nothing @=? decodeQuery (withCounts 1 0 0 3 query)
  , Nothing @=? decodeQuery (Packet (B.take 11 (unPacket query))) ])

-- | A response whose answer section starts with a record holding, as its data,
-- a chain of @n@ compression pointers each pointing to the one before (the
-- first to the question's name), followed by @m - 1@ records named by the
-- last pointer in the chain.
pointerChain :: Int -> Int -> Packet
pointerChain n m = Packet . B.pack . map fromIntegral $
  header ++ question ++ first ++ chain ++ concat (replicate (m - 1) rec)
  where
    w16 x = [x `div` 256, x `mod` 256]
    header = [0x8e, 0xba, 0x81, 0x80] ++ w16 1 ++ w16 m ++ w16 0 ++ w16 0
    question = [5] ++ map fromEnum "yahoo" ++ [3] ++ map fromEnum "com" ++ [0]
               ++ w16 1 ++ w16 1
    -- The first record: named "yahoo.com" by pointer, of an unsupported type,
    -- with the chain as its data.
    first = w16 (0xc000 + 12) ++ w16 99 ++ w16 1 ++ [0,0,0,0] ++ w16 (2 * n)
    chainStart = 12 + length question + length first
    chain = concat [ w16 (0xc000 + if i == 0 then 12 else chainStart + 2*(i-1))
                   | i <- [0 .. n - 1] ]
    rec = w16 (0xc000 + chainStart + 2 * (n - 1)) ++ w16 99 ++ w16 1
          ++ [0,0,0,0] ++ w16 0

-- | Overwrite the four section counts of a message's header.
withCounts :: Int -> Int -> Int -> Int -> Packet -> Packet
withCounts qd an ns ar (Packet bs) = Packet $ B.concat
  [ B.take 4 bs, B.pack (concatMap w16 [qd, an, ns, ar]), B.drop 12 bs ]
  where w16 x = map fromIntegral [x `div` 256, x `mod` 256]

q = Message 0x8eba False StandardQuery False False True False False False
      NoError (Question name TA IN) [] [] []

r = Message 0x8eba True StandardQuery False False True True False False
      NoError (Question name TA IN) [ A name 223 0xd86d7087
                                    , A name 223 0x425eea0d ] [] []

r' = Message 0x8eba True StandardQuery False False True True False False
       NXDomain (Question name' TA IN) []
       [ SOA (toName ["dnsbl","sorbs","net"]) 829
             (toName ["rbldns0","sorbs","net"])
             (toName ["dns","isux","com"]) 1180727520 7200 7200 604800 3600 ] []

nsr = Message 0x8eba True StandardQuery True False False False False False
        NoError (Question exitlist TA IN)
        [A exitlist 1800 0x7f000001] [NS exitlist 1800 exitlistNS] []
  where
    exitlist = toName ["exitlist","torproject","org"]
    exitlistNS = toName ["exitlist-ns","torproject","org"]

name = toName ["yahoo","com"]
name' = toName ["1","0","0","127","dnsbl","sorbs","net"]

decompNames = runGet (skip 12 >> replicateM 4 (getPacket (Packet compNames)))
                     (L.fromChunks [compNames])

decompNames' = [name1, name2, name3, name4]

compNames = B.replicate 12 0 `B.append` B.concat [b1,b2,b3,b4]
  where
    len = sum . map B.length
    (b1,t1) = compressName 12 name1 emptyTargetMap
    (b2,t2) = compressName (B.length b1) name2 t1
    (b3,t3) = compressName (len [b1,b2]) name3 t2
    (b4,_) = compressName (len [b1,b2,b3]) name4 t3

compNames' = B.pack . map B.c2w $
  "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\
  \\x03\x77\x77\x77\x05\x79\x61\x68\x6f\x6f\x03\x63\x6f\x6d\
  \\x00\x04\x6d\x61\x69\x6c\xc0\x10\x04\x6d\x61\x69\x6c\x06\
  \\x67\x6f\x6f\x67\x6c\x65\xc0\x16\xc0\x0c"

name1 = toName ["www","yahoo","com"]
name2 = toName ["mail","yahoo","com"]
name3 = toName ["mail","google","com"]
name4 = toName ["www","yahoo","com"]

toName = DomainName . map (Label . B.pack . map B.c2w)

query = toPacket $
  "\x8e\xba\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x05\x79\
  \\x61\x68\x6f\x6f\x03\x63\x6f\x6d\x00\x00\x01\x00\x01"

aResponse = toPacket $
  "\x8e\xba\x81\x80\x00\x01\x00\x02\x00\x00\x00\x00\x05\x79\
  \\x61\x68\x6f\x6f\x03\x63\x6f\x6d\x00\x00\x01\x00\x01\xc0\
  \\x0c\x00\x01\x00\x01\x00\x00\x00\xdf\x00\x04\xd8\x6d\x70\
  \\x87\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\xdf\x00\x04\x42\
  \\x5e\xea\x0d"

soaResponse = toPacket $
  "\x8e\xba\x81\x83\x00\x01\x00\x00\x00\x01\x00\x00\x01\x31\
  \\x01\x30\x01\x30\x03\x31\x32\x37\x05\x64\x6e\x73\x62\x6c\
  \\x05\x73\x6f\x72\x62\x73\x03\x6e\x65\x74\x00\x00\x01\x00\
  \\x01\xc0\x16\x00\x06\x00\x01\x00\x00\x03\x3d\x00\x2c\x07\
  \\x72\x62\x6c\x64\x6e\x73\x30\xc0\x1c\x03\x64\x6e\x73\x04\
  \\x69\x73\x75\x78\x03\x63\x6f\x6d\x00\x46\x60\x78\xe0\x00\
  \\x00\x1c\x20\x00\x00\x1c\x20\x00\x09\x3a\x80\x00\x00\x0e\
  \\x10"

nsResponse = toPacket $
  "\x8e\xba\x84\x00\x00\x01\x00\x01\x00\x01\x00\x00\x08\x65\
  \\x78\x69\x74\x6c\x69\x73\x74\x0a\x74\x6f\x72\x70\x72\x6f\
  \\x6a\x65\x63\x74\x03\x6f\x72\x67\x00\x00\x01\x00\x01\xc0\
  \\x0c\x00\x01\x00\x01\x00\x00\x07\x08\x00\x04\x7f\x00\x00\
  \\x01\xc0\x0c\x00\x02\x00\x01\x00\x00\x07\x08\x00\x0e\x0b\
  \\x65\x78\x69\x74\x6c\x69\x73\x74\x2d\x6e\x73\xc0\x15"

cyclicPtrs = toPacket $
  "\x8e\xba\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00\xc0\x12\
  \\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01"

cyclicPtrs' = toPacket $
  "\x8e\xba\x01\x00\x00\x02\x00\x00\x00\x00\x00\x00\x01\x61\
  \\xc0\x0c"

toPacket = Packet . B.pack . map B.c2w

-- | 'query' with QCLASS * (255) instead of IN.
anyClassQuery :: Packet
anyClassQuery = Packet $ B.init (unPacket query) `B.snoc` 255


-- | Datagrams the server won't admit (e.g. over the rate limit) aren't
-- answered, and don't hold up others.
udpAdmitTest :: IO ()
udpAdmitTest = do
  let lo = SockAddrInet 0 (tupleToHostAddress (127, 0, 0, 1))
      mk = do s <- socket AF_INET Datagram 0; bind s lo; return s
  server <- mk
  good <- mk
  bad <- mk
  addr <- getSocketName server
  badAddr <- getSocketName bad
  let admit src | src == badAddr = return Nothing
                | otherwise = return . Just $ \msg ->
                    return $ Just msg { msgQR = True }
      ask s = NSB.sendTo s (unPacket (encodeMessage q)) addr
  t <- forkIO $ runServerWith [server] (\_ _ -> return ()) admit
  forM_ [1 .. 50 :: Int] $ \_ -> ask bad
  _ <- ask good
  goodReply <- timeout 1000000 (NSB.recvFrom good 4096)
  badReply <- timeout 300000 (NSB.recvFrom bad 4096)
  killThread t
  mapM_ close [server, good, bad]
  (True, False) @=? (isJust goodReply, isJust badReply)

-- | A server that can't receive on one of its sockets ends, rather than go on
-- without answering there.
udpSocketFailure :: IO ()
udpSocketFailure = do
  let lo = SockAddrInet 0 (tupleToHostAddress (127, 0, 0, 1))
      mk = do s <- socket AF_INET Datagram 0; bind s lo; return s
  good <- mk
  broken <- mk
  close broken
  r <- timeout 2000000 . E.try $
         runServerWith [good, broken] (\_ _ -> return ()) (\_ -> return Nothing)
  close good
  case r of
    Just (Left (_ :: E.IOException)) -> return ()
    Just (Right ())                  -> fail "the server returned"
    Nothing                          -> fail "the server went on"

-- | A slow query, or one whose handler fails, doesn't hold up the others.
udpWorkersTest :: IO ()
udpWorkersTest = E.bracket open closeBoth $ \(server, client) -> do
  addr <- getSocketName server
  let handler _ msg = case qName (msgQuestion msg) of
        DomainName (Label l : _)
          | l == B.pack (map B.c2w "slow") -> threadDelay 3000000 >> answer msg
          | l == B.pack (map B.c2w "boom") -> E.throwIO (userError "boom")
        _ -> answer msg
      answer msg = return $ Just msg { msgQR = True }
      ask name = do
        let m = q { msgQuestion = Question (toName [name, "com"]) TA IN }
        NSB.sendTo client (unPacket (encodeMessage m)) addr
  t <- forkIO $ runServer server (\_ _ -> return ()) handler
  -- more slow queries than there are workers, less one
  forM_ [2 .. udpWorkers] $ \_ -> ask "slow"
  forM_ (replicate 3 "boom") ask
  _ <- ask "fast"
  reply <- timeout 1000000 (NSB.recvFrom client 4096)
  killThread t
  case reply >>= decodeMessage . Packet . fst of
    Just m  -> (True, toName ["fast", "com"]) @=? (msgQR m, qName (msgQuestion m))
    Nothing -> fail "the fast query wasn't answered within a second"
  where
    open = do
      let lo = SockAddrInet 0 (tupleToHostAddress (127, 0, 0, 1))
      server <- socket AF_INET Datagram 0
      bind server lo
      client <- socket AF_INET Datagram 0
      -- runServer ignores privileged source ports; an ephemeral one is fine
      bind client lo
      return (server, client)
    closeBoth (server, client) = close server >> close client
