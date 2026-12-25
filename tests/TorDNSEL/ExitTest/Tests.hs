{-# LANGUAGE OverloadedStrings #-}
-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.ExitTest.Tests
-- License     : Public domain (see LICENSE)
--
-- Tests for the exit test server.
--
-----------------------------------------------------------------------------

-- #hide
module TorDNSEL.ExitTest.Tests (tests) where

import Control.Concurrent (forkIO)
import Control.Concurrent.MVar (newEmptyMVar, putMVar, takeMVar)
import Control.Concurrent.QSemN (newQSemN, waitQSemN, signalQSemN)
import qualified Control.Exception as E
import qualified Data.ByteString.Char8 as B
import qualified Data.Map as M
import Data.Time.Clock.POSIX (posixSecondsToUTCTime)
import Network.Socket
  ( socketPair, Family(AF_UNIX), SocketType(Stream), socketToHandle, close
  , SockAddr(..) )
import qualified Network.Socket.ByteString as NSB
import System.IO (IOMode(ReadWriteMode))
import System.Timeout (timeout)
import Test.HUnit (Test(..), (@=?))

import TorDNSEL.AddressPattern (HostAddressAny(..), IPVersion(..))
import TorDNSEL.Directory.Internals
import qualified TorDNSEL.DistinctQueue as Q
import TorDNSEL.ExitTest.Initiator.Internals
import TorDNSEL.ExitTest.Request (Cookie(..))
import TorDNSEL.ExitTest.Server.Internals (changeHandlerLimit)
import TorDNSEL.Fixtures
import TorDNSEL.NetworkState.Types
import TorDNSEL.Socks.Internals
import TorDNSEL.Util (Port(..))

tests :: Test
tests = TestList [ TestCase lowerLimit, TestCase socksConnections
                 , TestCase scheduling ]

-- | Tests over IPv4 and IPv6 are scheduled independently: which routers
-- permit connections to us over each, and haven't been tested yet.
scheduling :: IO ()
scheduling = do
  let v4 = Host4 (ip "198.51.100.7")
      v6 = Host6 (0x20010db8, 0, 0, 1)
      conf dests = ExitTestInitiatorConfig
        { eticfGetNetworkState = return emptyNetworkState
        , eticfWithCookie = \_ _ _ _ io -> io (Cookie "")
        , eticfWithExitMapping = \_ _ _ io -> io ""
        , eticfConcClientLimit = 10
        , eticfSocksServer = SockAddrInet 9050 0
        , eticfTestDestinations = dests }
      both = conf [(v4, [Port 80, Port 443]), (v6, [Port 80, Port 443])]
      utc = posixSecondsToUTCTime
      policy6 = PortPolicy Accept [(Port 443, Port 443)]
      -- ridA exits to port 443 over IPv6, too; ridB doesn't, and is out of
      -- date but still running; ridC does to IPv6 only
      change f = M.adjust (\r -> r { rtrDescriptor = f `fmap` rtrDescriptor r })
      routers = change (withIPv6 [] policy6) ridA .
                change (withIPv6 [] policy6 . (\d -> d { descExitPolicy =
                          [Rule Reject 0 0 0 65535] })) ridC .
                M.adjust (\r -> r { rtrTestResults = Nothing }) ridA $
                nsRouters networkState
      schedule c = testsToSchedule c . M.assocs
  [(ridA, IPv4), (ridA, IPv6), (ridB, IPv4), (ridC, IPv6)]
    @=? schedule both routers
  [(ridA, IPv4), (ridB, IPv4)] @=? schedule (conf [(v4, [Port 80])]) routers
  [] @=? schedule (conf [(v6, [Port 80])]) routers
  -- a test over one doesn't count for the other
  let tested = M.adjust (\r -> r { rtrTestResults6 = Just $
                 TestResults (utc now) (M.singleton (1, 2, 3, 4) (utc now)) })
                 ridA routers
  [(ridA, IPv4), (ridB, IPv4), (ridC, IPv6)] @=? schedule both tested
  -- each runs against its own address, on the ports the policy permits
  let next c q = fmap (\(rid, host, ports, _, _) -> (rid, host, ports)) $
        testsToExecute c routers (foldr (\t q' -> snd (Q.enqueue t q')) Q.empty
                                        (reverse q))
  Just (ridA, v4, [Port 80, Port 443]) @=? next both [(ridA, IPv4)]
  Just (ridA, v6, [Port 443]) @=? next both [(ridB, IPv6), (ridA, IPv6)]
  -- tests queued before the address was taken out of the config
  Nothing @=? next (conf [(v4, [Port 80])]) [(ridA, IPv6)]


-- | Connecting through a SOCKS5 server, played by the other end of a socket
-- pair: what we send it, and what we make of its replies.
socksConnections :: IO ()
socksConnections = do
  let ask method reply = do
        (ours, theirs) <- socketPair AF_UNIX Stream 0
        done <- newEmptyMVar
        _ <- forkIO $ do
          hello <- NSB.recv theirs 3
          NSB.sendAll theirs method
          request <- NSB.recv theirs 100
          NSB.sendAll theirs reply
          close theirs
          putMVar done (hello, request)
        h <- socketToHandle ours ReadWriteMode
        r <- E.try . withSocksConnection h "t1.invalid" (Port 6667) $
               B.hGetContents h
        seen <- takeMVar done
        return (seen, either (\e -> Left (show (e :: SocksError))) Right r)
      sent = ("\5\1\0", "\5\1\0\3\10t1.invalid\26\11")
  -- an IPv4 address and an IPv6 one, then the connection itself
  (r1, r2) <- (,) <$> ask "\5\0" "\5\0\0\1\0\0\0\0\0\0data"
                  <*> ask "\5\0" ("\5\0\0\4" `B.append` B.replicate 18 '\1'
                                     `B.append` "more")
  (sent, Right "data") @=? r1
  (sent, Right "more") @=? r2
  -- refused by the exit's policy; cut short
  r3 <- ask "\5\0" "\5\2\0\1\0\0\0\0\0\0"
  (sent, Left "Socks error: Request not allowed (by the exit's policy)") @=? r3
  r4 <- ask "\5\0" "\5\0\0\1\0\0"
  (sent, Left "Socks protocol error") @=? r4

-- | Lowering the concurrent client limit by reconfiguring admits fewer
-- handlers, also while more than the new limit are running.
lowerLimit :: IO ()
lowerLimit = do
  let try1 sem = maybe False (const True) <$> timeout 100000 (waitQSemN sem 1)
  -- a limit of 4 lowered to 2: two more handlers, then none
  s1 <- newQSemN 4
  changeHandlerLimit s1 (-2)
  admitted <- mapM (const $ try1 s1) [1 .. 4 :: Int]
  [True, True, False, False] @=? admitted
  -- a limit of 2 with two running, lowered to 1: the first to finish
  -- doesn't make room; the second does
  s2 <- newQSemN 2
  waitQSemN s2 1 >> waitQSemN s2 1
  changeHandlerLimit s2 (-1)
  signalQSemN s2 1
  r1 <- try1 s2
  signalQSemN s2 1
  r2 <- try1 s2
  (False, True) @=? (r1, r2)
  -- raising it admits more
  s3 <- newQSemN 1
  waitQSemN s3 1
  changeHandlerLimit s3 1
  r3 <- try1 s3
  True @=? r3
