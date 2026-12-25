{-# LANGUAGE OverloadedStrings  #-}
-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.Web.Tests
-- License     : Public domain (see LICENSE)
--
-- Web interface tests.
--
-----------------------------------------------------------------------------

-- #hide
module TorDNSEL.Web.Tests (tests) where

import Control.Concurrent (threadDelay)
import qualified Control.Exception as E
import qualified Data.ByteString.Char8 as B
import Data.IORef (readIORef, newIORef, modifyIORef)
import qualified Data.Map as M
import Data.Time.Clock.POSIX (getPOSIXTime, posixSecondsToUTCTime)
import Network.Socket
  ( socket, Family(AF_INET), SocketType(Stream), SockAddr(..), bind, listen
  , connect, getSocketName, close, HostAddress6 )
import qualified Network.Socket.ByteString as NSB
import System.Timeout (timeout)
import Test.HUnit (Test(..), (@=?), (@?), (@?=))


import TorDNSEL.AddressPattern
import TorDNSEL.ConnLimit
import TorDNSEL.Directory.Internals
  (RouterID(..), Rule(..), RuleType(..), PortPolicy(..), mkDescriptor, withIPv6)
import TorDNSEL.ExitList
import TorDNSEL.NetworkState.Internals (newDescriptor, newExitAddress)
import TorDNSEL.Fixtures
import TorDNSEL.RateLimit (emptyRateLimiter)
import TorDNSEL.Util
import TorDNSEL.Statistics.Internals (Stats(..), renderMetrics)
import TorDNSEL.Web.Internals
import TorDNSEL.NetworkState.Types (NetworkState(..), emptyNetworkState)

tests :: Test
tests = TestList [ requests, json, TestCase endpoints, TestCase limits
                 , TestCase terminateAfterRequest, TestCase bulkCaching
                 , TestCase connLimits, TestCase trustedMeanwhile
                 , TestCase requestRates ]

-- | Each client network may make so many requests per second; more are
-- answered 429. Clients behind a trusted proxy are told apart, and neither
-- the proxy itself nor loopback clients are limited.
requestRates :: IO ()
requestRates = do
  listener <- socket AF_INET Stream 0
  bind listener (SockAddrInet 0 (htonl $ ip "127.0.0.1"))
  listen listener 32
  addr <- getSocketName listener
  limited <- newIORef (0 :: Int)
  let conf = WebConfig [listener] M.empty Nothing (return ())
               [Net4 (ip "127.0.0.1") 0xffffffff] [] (return "") 2
               (modifyIORef limited (+ 1))
  web <- startWebServer conf
  let ask xff = E.bracket (socket AF_INET Stream 0) close $ \c -> do
        connect c addr
        NSB.sendAll c $ B.concat ["GET /api/ip HTTP/1.1\r\n", xff, "\r\n"]
        reply <- NSB.recv c 4096
        return (B.take 3 (B.drop 9 reply))
      from a = ask (B.concat ["X-Forwarded-For: ", a, "\r\n"])
  -- (more than three tries, in case the machine is slow)
  first <- mapM from (concat (replicate 15 ["192.0.2.1", "192.0.2.99"]))
  other <- from "198.51.100.1"
  proxy <- mapM ask (replicate 4 "")
  terminateWebServer Nothing web
  (["200", "200"], True, "200") @=? (take 2 first, "429" `elem` first, other)
  replicate 4 "200" @=? proxy
  (length (filter (== "429") first) @=?) =<< readIORef limited
  -- a list for one destination counts as ten requests; a second later,
  -- there's room again; without a limit, there always is
  let req p = maybe (error "bad request") id $
                parseRequest (B.concat ["GET ", p, " HTTP/1.1"])
      costly = req "/torbulkexitlist?ip=1.2.3.4"
      client = SockAddrInet 4000 (htonl $ ip "192.0.2.1")
      admit rate t r l = admitRequest l conf { webRateLimit = rate } t client r
  l <- newIORef emptyRateLimiter
  now1 <- mapM (\r -> admit 11 1000 r l) [costly, req "/api/ip", req "/api/ip"]
  [True, True, False] @=? now1
  (True @=?) =<< admit 11 1001 costly l
  (replicate 5 True @=?) =<< mapM (\r -> admit 0 1001 r l) (replicate 5 costly)

-- | Connections are counted in nested client networks: a /24 and a /16 for
-- IPv4, a /56, a /48 and a /32 for IPv6.
connLimits :: IO ()
connLimits = do
  let v4 a = SockAddrInet 80 (htonl $ ip a)
      v6 a b = SockAddrInet6 80 0 (a, b, 0, 1) 0
      fill c addrs = foldl (\c' x -> c' >>= reserveConn 2 x) (Just c) addrs
  -- two from one /24, and no more
  let Just c1 = fill emptyConnCounts [v4 "192.0.2.1", v4 "192.0.2.2"]
  Nothing @=? (const () <$> reserveConn 2 (v4 "192.0.2.3") c1)
  -- the same /16 has room for eight in all
  let Just c2 = fill c1 [ v4 (show3 n) | n <- [3, 4, 5, 6, 7, 8 :: Int] ]
      show3 n = B.pack ("192.0." ++ show n ++ ".1")
  Nothing @=? (const () <$> reserveConn 2 (v4 "192.0.9.1") c2)
  Just () @=? (const () <$> reserveConn 2 (v4 "198.51.100.1") c2)
  -- counted by host, as for exit tests: a neighbour isn't affected, but a
  -- whole /24, /56, /48 or /32 has its bound
  let hosts = foldl (\(n, c) x -> maybe (n, c) ((,) (n + 1 :: Int)) $
                                    reserveConnIn (hostKeys x) 2 c)
                    (0, emptyConnCounts)
      a4 = [v4 (B.pack ("192.0.2." ++ show n)) | n <- [0 .. 255 :: Int]]
      times n = concatMap (replicate n)
      (h1, held) = hosts (replicate 10 (head a4))
  2 @=? h1
  Just () @=? (const () <$> reserveConnIn (hostKeys (a4 !! 1)) 2 held)
  0 @=? connCountsSize (iterate (releaseConnIn (hostKeys (head a4))) held !! 2)
  [64, 2, 8, 32, 128] @=? map (fst . hosts)
    [ times 3 a4
    , times 9 [v6 0x20010db8 0]                                -- a /64
    , times 9 [v6 0x20010db8 n | n <- [0 .. 255]]              -- a /56
    , times 3 [v6 0x20010db8 (n * 0x100) | n <- [0 .. 255]]    -- a /48
    , times 3 [v6 0x20010db8 (n * 0x10000) | n <- [0 .. 255]] ] -- a /32
  -- an IPv4-mapped address counts as IPv4
  Nothing @=? (const () <$>
    reserveConn 2 (SockAddrInet6 80 0 (0, 0, 0xffff, ip "192.0.2.9") 0) c1)
  -- IPv6: /56s in one /48 share four, /48s in one /32 share eight
  let Just c3 = fill emptyConnCounts
                  [v6 0x20010db8 0x00010000, v6 0x20010db8 0x00010100,
                   v6 0x20010db8 0x00010200, v6 0x20010db8 0x00010300]
  Nothing @=? (const () <$> reserveConn 2 (v6 0x20010db8 0x00010400) c3)
  Just () @=? (const () <$> reserveConn 2 (v6 0x20010db8 0x00020000) c3)
  -- releasing them all leaves nothing counted
  let c4 = foldr releaseConn c3
             [v6 0x20010db8 0x00010000, v6 0x20010db8 0x00010100,
              v6 0x20010db8 0x00010200, v6 0x20010db8 0x00010300]
  0 @=? connCountsSize c4

-- | The bulk lists are kept for a while, for as long as the network state
-- stays the same, each query apart; and only those are.
bulkCaching :: IO ()
bulkCaching = do
  let req path = maybe (error "bad request") id . parseRequest $
                   B.concat [B.pack "GET ", B.pack path, B.pack " HTTP/1.0"]
      bulk = req "/torbulkexitlist"
      answer body = Response 200 (B.pack "OK") [] (B.pack body) False
      ns1 = emptyNetworkState
      ns2 = emptyNetworkState { nsAddrs = M.singleton 1 mempty }
  True  @=? cacheable bulk
  True  @=? cacheable (req "/exit-addresses")
  True  @=? cacheable (req "/torbulkexitlist?ip=1.2.3.4&port=80")
  True  @=? cacheable (req "/exit-addresses?x=1")
  False @=? cacheable (req "/api/v1/exit?ip=1.2.3.4")
  r1 <- cachedResponse 1000 ns1 bulk (answer "first")
  -- the same state, soon after: the kept answer
  r2 <- cachedResponse 1010 ns1 bulk (answer "second")
  -- a new state: a new answer
  r3 <- cachedResponse 1020 ns2 bulk (answer "third")
  -- the same state, but too long after: a new answer
  r4 <- cachedResponse (1020 + bulkCacheTTL) ns2 bulk (answer "fourth")
  map (B.unpack . respBody) [r1, r2, r3, r4] @?=
    ["first", "first", "third", "fourth"]
  -- HEAD gets the kept answer without its body
  let headReq = maybe (error "bad request") id $
                  parseRequest (B.pack "HEAD /torbulkexitlist HTTP/1.0")
  r5 <- cachedResponse (1021 + bulkCacheTTL) ns2 headReq (answer "fifth")
  (B.pack "fourth", True) @=? (respBody r5, respHead r5)
  -- each query has its own answer
  let q1 = req "/torbulkexitlist?ip=1.2.3.4&port=80"
      q2 = req "/torbulkexitlist?ip=1.2.3.4&port=443"
  a1 <- cachedResponse 2000 ns2 q1 (answer "q1")
  a2 <- cachedResponse 2001 ns2 q2 (answer "q2")
  a3 <- cachedResponse 2002 ns2 q1 (answer "q1 again")
  map (B.unpack . respBody) [a1, a2, a3] @?= ["q1", "q2", "q1"]
  -- and there are no more than bulkCacheSize of them
  mapM_ (\p -> cachedResponse 2003 ns2
                 (req ("/torbulkexitlist?ip=1.2.3.4&port=" ++ show p))
                 (answer "x"))
        [1 .. bulkCacheSize + 10]
  n <- (length . filter (not . null . snd) . M.keys) `fmap` readIORef bulkCache
  bulkCacheSize @=? n
  -- however many there are, they don't push out the plain lists
  p1 <- cachedResponse 2000 ns2 bulk (answer "plain")
  mapM_ (\p -> cachedResponse 2004 ns2
                 (req ("/torbulkexitlist?ip=1.2.3.5&port=" ++ show p))
                 (answer "x"))
        [1 .. bulkCacheSize + 10]
  p2 <- cachedResponse 2005 ns2 bulk (answer "plain again")
  ["plain", "plain"] @=? map (B.unpack . respBody) [p1, p2]
  -- parameters that don't change the answer don't make it another one
  s1 <- cachedResponse 2005 ns2 (req "/exit-addresses?family=6") (answer "exits")
  s2 <- mapM (\p -> cachedResponse 2005 ns2 (req p) (answer "again"))
          [ "/exit-addresses?port=1&family=6", "/exit-addresses?family=6&ip=1.2.3.4"
          , "/exit-addresses?x=y&family=6&family=4" ]
  replicate 4 "exits" @=? map (B.unpack . respBody) (s1 : s2)
  s3 <- cachedResponse 2005 ns2 (req "/torbulkexitlist?port=81&ip=1.2.3.4&port=2")
                       (answer "x")
  s4 <- cachedResponse 2005 ns2 (req "/torbulkexitlist?ip=1.2.3.4&port=81&x=1")
                       (answer "y")
  ["x", "x"] @=? map (B.unpack . respBody) [s3, s4]
  -- errors aren't kept
  let badReq = req "/torbulkexitlist?ip=x"
      bad body = (answer body) { respStatus = 400 }
  e1 <- cachedResponse 2006 ns2 badReq (bad "bad")
  e2 <- cachedResponse 2007 ns2 badReq (bad "still bad")
  ["bad", "still bad"] @=? map (B.unpack . respBody) [e1, e2]

-- | One client can't take all the handlers, and must send its request
-- promptly.
limits :: IO ()
limits = do
  listener <- socket AF_INET Stream 0
  bind listener (SockAddrInet 0 (htonl $ ip "127.0.0.1"))
  listen listener 32
  addr <- getSocketName listener
  web <- startWebServer
           (WebConfig [listener] M.empty Nothing (return ()) [] [] (return "")
                      0 (return ()))
  let openFrom src = do
        c <- socket AF_INET Stream 0
        bind c (SockAddrInet 0 (htonl $ ip src))
        connect c addr
        return c
      open1 = openFrom "127.0.0.1"
      -- closed (or answered with an error before being closed) in time
      closedWithin us c = do
        r <- E.try (timeout us (NSB.recv c 1))
        return $ case r of
          Right (Just _)  -> True
          Right Nothing   -> False
          Left (_ :: E.IOException) -> True
  -- connections are counted by network: these eight come from two
  -- addresses in one /24 ...
  silent <- mapM openFrom (replicate 4 "127.0.0.1" ++ replicate 4 "127.0.0.2")
  threadDelay 100000
  -- ... so a ninth from a third address in it is closed at once
  ninth <- openFrom "127.0.0.3"
  closedWithin 1000000 ninth >>= (@? "ninth connection kept open")
  -- the silent ones are closed after the 3 s request timeout
  t0 <- getPOSIXTime
  closed <- mapM (closedWithin 5000000) silent
  t1 <- getPOSIXTime
  and closed @? "silent connections kept open"
  (t1 - t0 < 4) @? "silent connections closed too late"
  -- and then requests are served again
  c <- open1
  NSB.sendAll c "GET /api/v1/lists HTTP/1.0\r\n\r\n"
  r <- timeout 2000000 (NSB.recv c 100)
  fmap (B.isPrefixOf "HTTP/1.1 200") r @=? Just True
  mapM_ close (c : ninth : silent)
  terminateWebServer Nothing web

-- | A connection is uncounted if it was counted, even if its client has
-- become a trusted proxy (whose connections aren't counted) meanwhile.
trustedMeanwhile :: IO ()
trustedMeanwhile = do
  listener <- socket AF_INET Stream 0
  bind listener (SockAddrInet 0 (htonl $ ip "127.0.0.1"))
  listen listener 32
  addr <- getSocketName listener
  web <- startWebServer
           (WebConfig [listener] M.empty Nothing (return ()) [] [] (return "")
                      0 (return ()))
  let open1 = do c <- socket AF_INET Stream 0; connect c addr; return c
      trust ps = reconfigureWebServer (\c -> c { webTrustedProxies = ps }) web
  silent <- mapM (const open1) [1 .. 8 :: Int]
  threadDelay 100000
  trust [Net4 (ip "127.0.0.0") 0xff000000]
  mapM_ close silent
  threadDelay 300000
  trust []
  c <- open1
  NSB.sendAll c "GET /api/v1/lists HTTP/1.0\r\n\r\n"
  r <- E.try (timeout 2000000 (NSB.recv c 100))
  either (\(_ :: E.IOException) -> Nothing) (fmap (B.isPrefixOf "HTTP/1.1 200")) r
    @=? Just True
  close c
  terminateWebServer Nothing web

-- | The server terminates even when told to while a handler is finishing:
-- the handler's exit signal may arrive after the request to terminate.
terminateAfterRequest :: IO ()
terminateAfterRequest = mapM_ (const once) [1 .. 50 :: Int]
  where
    once = do
      listener <- socket AF_INET Stream 0
      bind listener (SockAddrInet 0 (htonl $ ip "127.0.0.1"))
      listen listener 8
      addr <- getSocketName listener
      web <- startWebServer
               (WebConfig [listener] M.empty Nothing (return ()) [] [] (return "")
                      0 (return ()))
      c <- socket AF_INET Stream 0
      connect c addr
      NSB.sendAll c "GET /api/v1/lists HTTP/1.0\r\n\r\n"
      _ <- timeout 2000000 (NSB.recv c 100)
      close c
      done <- timeout 5000000 (terminateWebServer Nothing web)
      close listener
      done @?= Just ()

requests :: Test
requests = TestList . map TestCase $
  [ Just (Request "GET" "/api/v1/ip-port"
                  [("ip","10.0.0.11"),("port","80"),("dest","1.2.3.4")]
                  [("host","example.com")])
      @=? parseRequest "GET /api/v1/ip-port?ip=10.0.0.11&port=80&dest=1.2.3.4 \
                       \HTTP/1.1\r\nHost: example.com"
  , Just (Request "HEAD" "/a b" [("x","1 2"),("y","")] [])
      @=? parseRequest "HEAD /a%20b?x=1+2&y= HTTP/1.0"
  -- header names are lower-cased and values trimmed; lines without a colon
  -- are ignored
  , Just [("x-forwarded-for","192.0.2.7, 10.0.0.1"),("a","b:c")]
      @=? fmap reqHeaders (parseRequest "GET / HTTP/1.1\r\n\
            \X-Forwarded-For:  192.0.2.7, 10.0.0.1 \r\nbogus\r\nA: b:c")
  , Nothing @=? parseRequest "GET /a%2 HTTP/1.1"
  , Nothing @=? parseRequest "GET http://example.com/ HTTP/1.1"
  , Nothing @=? parseRequest "garbage"
  -- address patterns, as for HTTPTrustedProxy
  , Just [ Net4 (ip "127.0.0.1") 0xffffffff, Net4 (ip "10.1.0.0") 0xffff0000
         , Net6 (0, 0, 0, 1) 128 ]
      @=? hush (parseAddressPatterns "127.0.0.1, 10.1.2.3/16 ::1")
  , Just [Net6 (0x20010db8, 0x00120000, 0, 0) 48]
      @=? hush (parseAddressPatterns "2001:db8:12:3456::1/48")
  , Nothing @=? hush (parseAddressPatterns "2001:db8::/129")
  , True @=? matchesAny [net6 (0x20010db8, 0, 0, 0) 32]
                        (Host6 (0x20010db8, 0xffff, 1, 2))
  , False @=? matchesAny [net6 (0x20010db8, 0, 0, 0) 32]
                         (Host6 (0x20010db9, 0, 0, 1))
  , True @=? matchesAny [net6 (0, 0, 0, 0) 0] (Host6 (1, 2, 3, 4))
  , Nothing @=? hush (parseAddressPatterns "10.0.0.0/33")
  , Nothing @=? hush (parseAddressPatterns "example.com")
  , Just "a+b c" @=? urlDecode False "a+b%20c"
  , Just "a b c" @=? urlDecode True "a+b%20c"
  ]

json :: Test
json = TestCase $
  "{\"a\":\"q\\\"\\\\\\u000a\",\"b\":[1,true,null]}" @=?
    renderJSON (JObject [ ("a", JString "q\"\\\n")
                        , ("b", JArray [JNumber 1, JBool True, JNull]) ])

endpoints :: IO ()
endpoints = do
  sock <- socket AF_INET Stream 0
  let conf = WebConfig [sock] lists Nothing (return ()) [] []
                       (return "tordnsel_up 1\n") 0 (return ())
      get' path client = handleRequest conf now networkState client local
        (maybe (error "bad request") id $ parseRequest $
           B.concat ["GET ", path, " HTTP/1.1"])
      local = SockAddrInet 80 (htonl $ ip "198.51.100.80")
      client = SockAddrInet 40000 (htonl $ ip "192.0.2.1")
      body = respBody
      status = respStatus

  -- query type 1
  let r1 = get' "/api/v1/ip-port?ip=10.0.0.11&port=80&dest=1.2.3.4" client
  (200, "{\"query\":\"ip-port\",\"ip\":\"10.0.0.11\",\"dest\":\"1.2.3.4\",\
        \\"port\":80,\"listed\":true}\n") @=? (status r1, body r1)
  "\"listed\":false" `B.isInfixOf`
    body (get' "/api/v1/ip-port?ip=10.0.0.11&port=25&dest=1.2.3.4" client)
    @? "port 25 is rejected"
  400 @=? status (get' "/api/v1/ip-port?ip=10.0.0.11&dest=1.2.3.4" client)
  400 @=? status (get' "/api/v1/ip-port?ip=x&port=80&dest=1.2.3.4" client)

  -- query type 2
  "\"listed\":true" `B.isInfixOf`
    body (get' "/api/v1/list?ip=10.0.0.13&list=ExampleNet" client)
    @? "list query"
  404 @=? status (get' "/api/v1/list?ip=10.0.0.13&list=nope" client)
  "{\"examplenet\":[\"198.51.100.0/24:6667\"]}\n" @=?
    body (get' "/api/v1/lists" client)

  -- "exit": is the address an exit at all, and which relays exit from it
  (200, "{\"query\":\"exit\",\"ip\":\"10.0.0.99\",\"listed\":true,\
        \\"fingerprints\":[\"6161616161616161616161616161616161616161\"],\
        \\"relays\":[{\"fingerprint\":\
        \\"6161616161616161616161616161616161616161\",\
        \\"source\":\"exit-test\"}]}\n")
    @=? (\r -> (status r, body r)) (get' "/api/v1/exit?ip=10.0.0.99" client)
  -- 10.0.0.11 is ridA's own address
  "\"source\":\"descriptor\"" `B.isInfixOf`
    body (get' "/api/v1/exit?ip=10.0.0.11" client)
    @? "exit query, the relay's own address"
  "\"listed\":false" `B.isInfixOf` body (get' "/api/v1/exit?ip=10.0.0.12" client)
    @? "exit query, router not running"
  400 @=? status (get' "/api/v1/exit?ip=10.0.0" client)

  -- query type 3: the destination is the HTTP client
  "\"listed\":false" `B.isInfixOf`
    body (get' "/api/v1/me?ip=10.0.0.13&port=443" client)
    @? "me query, client outside 198.51.100.0/24"
  "\"listed\":true" `B.isInfixOf`
    body (get' "/api/v1/me?ip=10.0.0.13&port=443"
               (SockAddrInet 40000 (htonl $ ip "198.51.100.9")))
    @? "me query, client inside 198.51.100.0/24"

  -- check.torproject.org compatible API: is the client a Tor exit able to
  -- reach this server?
  "{\"IsTor\":true,\"IP\":\"10.0.0.99\"}\n" @=?
    body (get' "/api/ip" (SockAddrInet 1234 (htonl $ ip "10.0.0.99")))
  "{\"IsTor\":false,\"IP\":\"192.0.2.1\"}\n" @=? body (get' "/api/ip" client)
  -- 10.0.0.13 only exits to 198.51.100.0/24, which includes our address
  "{\"IsTor\":true,\"IP\":\"10.0.0.13\"}\n" @=?
    body (get' "/api/ip" (SockAddrInet 1234 (htonl $ ip "10.0.0.13")))

  -- bulk lists
  "10.0.0.11\n10.0.0.99\n" @=?
    body (get' "/torbulkexitlist?ip=192.0.2.1&port=80" client)
  "10.0.0.11\n10.0.0.13\n10.0.0.99\n" @=? body (get' "/torbulkexitlist" client)
  "10.0.0.11\n10.0.0.13\n10.0.0.99\n" @=?
    body (get' "/torbulkexitlist?ip=198.51.100.1" client)
  "ExitNode 6161616161616161616161616161616161616161\n\
  \Published 2027-01-15 07:00:00\n\
  \LastStatus 2027-01-15 08:00:00\n\
  \ExitAddress 10.0.0.99 2027-01-15 07:50:00\n" @=?
    body (get' "/exit-addresses" client)

  -- IPv6: a relay advertising 2001:db8::14 and accepting IPv6 port 443
  let ridD = RtrId (B.replicate 20 'd')
      exit6 = withIPv6 [(0x20010db8, 0, 0, 0x14)]
                (PortPolicy Accept [(Port 443, Port 443)])
                (mkDescriptor (ip "10.0.0.14") (now - 3600) ridD
                              [Rule Reject 0 0 0 65535])
      ns6 = newDescriptor (posixSecondsToUTCTime now) networkState exit6
      get6 path c = handleRequest conf now ns6 c local
        (maybe (error "bad request") id $ parseRequest $
           B.concat ["GET ", path, " HTTP/1.1"])
      client6 = SockAddrInet6 40000 0 (0x20010db8, 0, 0, 0x99) 0
  (200, "{\"query\":\"exit\",\"ip\":\"2001:db8::14\",\"listed\":true,\
        \\"fingerprints\":[\"6464646464646464646464646464646464646464\"],\
        \\"relays\":[{\"fingerprint\":\
        \\"6464646464646464646464646464646464646464\",\
        \\"source\":\"descriptor\"}]}\n")
    @=? (\r -> (status r, body r)) (get6 "/api/v1/exit?ip=2001:db8::14" client)
  "\"listed\":true" `B.isInfixOf`
    body (get6 "/api/v1/ip-port?ip=2001:db8::14&port=443&dest=2001:db8::1" client)
    @? "IPv6 ip-port, accepted port"
  "\"listed\":false" `B.isInfixOf`
    body (get6 "/api/v1/ip-port?ip=2001:db8::14&port=80&dest=2001:db8::1" client)
    @? "IPv6 ip-port, other port"
  "\"listed\":false" `B.isInfixOf`
    body (get6 "/api/v1/ip-port?ip=2001:db8::14&port=443&dest=1.2.3.4" client)
    @? "an IPv6 exit address can't reach an IPv4 destination"
  "\"listed\":true" `B.isInfixOf`
    body (get6 "/api/v1/me?ip=2001:db8::14&port=443" client6)
    @? "IPv6 me query from an IPv6 client"
  "\"listed\":false" `B.isInfixOf`
    body (get6 "/api/v1/me?ip=2001:db8::14&port=443" client)
    @? "IPv6 me query from an IPv4 client"
  -- /api/ip from an IPv6 exit: only the port it reached us at matters
  let local6 = SockAddrInet6 443 0 (0x20010db8, 0, 0, 0x80) 0
      apiIp l c = handleRequest conf now ns6 c l
        (maybe (error "bad request") id $
           parseRequest "GET /api/ip HTTP/1.1")
      exitClient = SockAddrInet6 1234 0 (0x20010db8, 0, 0, 0x14) 0
  "{\"IsTor\":true,\"IP\":\"2001:db8::14\"}\n" @=? body (apiIp local6 exitClient)
  "{\"IsTor\":false,\"IP\":\"2001:db8::14\"}\n" @=?
    body (get6 "/api/ip" exitClient)
  "{\"IsTor\":false,\"IP\":\"2001:db8::99\"}\n" @=? body (get6 "/api/ip" client6)
  -- the bulk list stays IPv4 unless asked
  "10.0.0.11\n10.0.0.13\n10.0.0.99\n" @=? body (get6 "/torbulkexitlist" client)
  "2001:db8::14\n" @=? body (get6 "/torbulkexitlist?family=6" client)
  "10.0.0.11\n10.0.0.13\n10.0.0.99\n2001:db8::14\n" @=?
    body (get6 "/torbulkexitlist?family=any" client)
  "2001:db8::14\n" @=?
    body (get6 "/torbulkexitlist?ip=2001:db8::1&port=443" client)
  "" @=? body (get6 "/torbulkexitlist?ip=2001:db8::1&port=80" client)
  400 @=? status (get6 "/torbulkexitlist?family=5" client)
  -- an exit address found by a test over IPv6: /exit-addresses keeps to IPv4
  -- unless asked, too
  let tested6 = snd $ newExitAddress (posixSecondsToUTCTime (now - 60))
                  (posixSecondsToUTCTime (now - 3600))
                  (maybe (error "no router") id (M.lookup ridD (nsRouters ns6)))
                  ridD ((0x20010db8, 0, 0, 0x15) :: HostAddress6) ns6
      get6t path = body $ handleRequest conf now tested6 client local
        (maybe (error "bad request") id $
           parseRequest (B.concat ["GET ", path, " HTTP/1.1"]))
      entry6 = "ExitNode 6464646464646464646464646464646464646464\n\
               \Published 2027-01-15 07:00:00\n\
               \LastStatus 2027-01-15 08:00:00\n"
      result6 = "ExitAddress6 2001:db8::15 2027-01-15 07:59:00\n"
  body (get' "/exit-addresses" client) @=? get6t "/exit-addresses"
  body (get' "/exit-addresses" client) @=? get6t "/exit-addresses?family=4"
  B.concat [entry6, "Published6 2027-01-15 07:00:00\n", result6] @=?
    get6t "/exit-addresses?family=6"
  body (get' "/exit-addresses" client) `B.isPrefixOf`
    get6t "/exit-addresses?family=any" @? "IPv4 results with family=any"
  result6 `B.isSuffixOf` get6t "/exit-addresses?family=any"
    @? "IPv6 results with family=any"
  "\"source\":\"exit-test\"" `B.isInfixOf` get6t "/api/v1/exit?ip=2001:db8::15"
    @? "source of a tested address"
  "\"source\":\"descriptor\"" `B.isInfixOf` get6t "/api/v1/exit?ip=2001:db8::14"
    @? "source of an advertised address"
  "10.0.0.11\n10.0.0.13\n10.0.0.99\n" @=? get6t "/torbulkexitlist"
  "2001:db8::14\n2001:db8::15\n" @=? get6t "/torbulkexitlist?family=6"
  -- an IPv4-mapped address is the IPv4 address
  "\"ip\":\"10.0.0.11\"" `B.isInfixOf`
    body (get6 "/api/v1/exit?ip=::ffff:10.0.0.11" client)
    @? "IPv4-mapped address"
  400 @=? status (get6 "/api/v1/exit?ip=2001:db8::zz" client)

  -- misc
  404 @=? status (get' "/nope" client)
  let post = handleRequest conf now networkState client local
               (Request "POST" "/api/ip" [] [])
  (405, Just "GET, HEAD") @=? (status post, lookup "Allow" (respHeaders post))
  let headR = handleRequest conf now networkState client local
                (Request "HEAD" "/api/ip" [] [])
  True @=? respHead headR
  "HTTP/1.1 200 OK\r\n" `B.isPrefixOf` renderResponse headR @? "status line"
  "\r\n\r\n" `B.isSuffixOf` renderResponse headR @? "HEAD has no body"

  -- X-Forwarded-For is believed only from trusted proxies, read from the
  -- right, skipping trusted proxies
  let proxied = conf { webTrustedProxies =
                         [Net4 (ip "10.1.0.0") 0xffff0000, Net4 (ip "127.0.0.1") 0xffffffff] }
      viaProxy xff peer = respBody $ handleRequest proxied now networkState peer
        local (Request "GET" "/api/ip" [] [("x-forwarded-for", xff)])
      proxy = SockAddrInet 40000 (htonl $ ip "127.0.0.1")
      -- the value of "IP" in {"IsTor":...,"IP":"..."}
      ipOf' b = B.takeWhile (/= '"') . B.drop 6 . snd $
                  B.breakSubstring "\"IP\":\"" b
  "10.0.0.99" @=? ipOf' (viaProxy "1.1.1.1, 10.0.0.99, 10.1.2.3" proxy)
  "\"IsTor\":true" `B.isInfixOf` viaProxy "10.0.0.99" proxy
    @? "a Tor exit behind the proxy"
  -- from a client that isn't a trusted proxy, the header is ignored
  "192.0.2.1" @=? ipOf' (viaProxy "10.0.0.99" client)
  -- all trusted: the leftmost; malformed: the proxy itself
  "10.1.9.9" @=? ipOf' (viaProxy "10.1.9.9, 10.1.2.3" proxy)
  "127.0.0.1" @=? ipOf' (viaProxy "10.0.0.99, junk" proxy)
  "2001:db8::1" @=? ipOf' (viaProxy "[2001:db8::1]" proxy)

  -- what the client itself sent, to the left of the address the proxy
  -- added, doesn't matter, whatever it is
  "192.0.2.7" @=? ipOf' (viaProxy "junk, 192.0.2.7" proxy)
  "192.0.2.7" @=? ipOf' (viaProxy "127.0.0.1, , ::zz, 192.0.2.7, 10.1.2.3" proxy)
  -- with a port
  "192.0.2.7" @=? ipOf' (viaProxy "192.0.2.7:4711" proxy)
  "127.0.0.1" @=? ipOf' (viaProxy "192.0.2.7:x" proxy)
  -- nor does it get anyone the proxy's privileges: neither its metrics nor
  -- its freedom from the rate limit
  let asProxy = proxied { webMetricsAllowFrom = [Net4 (ip "127.0.0.1") 0xffffffff]
                        , webRateLimit = 1 }
      withXff p xff = Request "GET" p [] [("x-forwarded-for", xff)]
      metricsFor xff = status <$> metricsResponse asProxy proxy (withXff "/metrics" xff)
      twice xff = do
        l <- newIORef emptyRateLimiter
        mapM (\_ -> admitRequest l asProxy now proxy (withXff "/api/ip" xff))
             [1, 2 :: Int]
  ([404, 404, 404, 200] @=?) =<<
    mapM metricsFor ["junk, 192.0.2.7", "192.0.2.7", "junk", "127.0.0.1"]
  (replicate 3 [True, False] @=?) =<<
    mapM twice ["junk, 192.0.2.7", "192.0.2.7", "junk"]
  ([True, True] @=?) =<< twice "127.0.0.1"

  -- /metrics: only for the configured clients; for others it doesn't exist
  let metricsReq = Request "GET" "/metrics" [] []
      allowed = conf { webMetricsAllowFrom = [Net4 (ip "192.0.2.0") 0xffffff00] }
  m1 <- metricsResponse conf client metricsReq
  404 @=? status m1
  m2 <- metricsResponse allowed client metricsReq
  (200, "tordnsel_up 1\n") @=? (status m2, body m2)
  m3 <- metricsResponse allowed (SockAddrInet 40000 (htonl $ ip "198.51.100.9"))
                        metricsReq
  404 @=? status m3
  -- rendered from the statistics and the network state
  let text = renderMetrics "9.9" (Stats 10 20 3 4 5 6 7 8 9) 1700000000 now
                           networkState
      has l = (l `elem` B.lines text) @? ("missing: " ++ B.unpack l)
  mapM_ has
    [ "tordnsel_build_info{version=\"9.9\"} 1"
    , "tordnsel_start_time_seconds 1700000000"
    , "tordnsel_dns_received_bytes_total 10"
    , "tordnsel_dns_responses_total{result=\"positive\"} 4"
    , "tordnsel_dns_responses_total{result=\"rate_limited\"} 8"
    , "tordnsel_http_requests_total 7"
    , "tordnsel_http_rate_limited_total 9"
    -- ridB's descriptor is three days old
    , "tordnsel_relays{state=\"known\"} 3"
    , "tordnsel_relays{state=\"running\"} 2"
    , "tordnsel_running_exits 2"
    -- 10.0.0.11 and 10.0.0.99 (tested) for ridA, 10.0.0.13 for ridC
    , "tordnsel_exit_addresses{family=\"ipv4\"} 3"
    , "tordnsel_exit_addresses{family=\"ipv6\"} 0"
    , "tordnsel_ipv6_exits{consensus=\"same\"} 0"
    , "tordnsel_ipv6_exits{consensus=\"none\"} 0"
    , "tordnsel_tested_exit_addresses{family=\"ipv4\"} 1"
    , "tordnsel_tested_exit_addresses{family=\"ipv6\"} 0"
    , "tordnsel_complex_exit_policies 0"
    , "# TYPE tordnsel_dns_responses_total counter" ]
  -- one address per router in the fixture
  any ("tordnsel_max_relays_per_exit_address " `B.isPrefixOf`) (B.lines text)
    @? "missing: tordnsel_max_relays_per_exit_address"
  where
    lists = M.fromList
      [("examplenet", [AddrPortPattern (ip "198.51.100.0") 0xffffff00
                                       6667 6667])]
