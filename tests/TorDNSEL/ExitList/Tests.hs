{-# LANGUAGE OverloadedStrings  #-}
-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.ExitList.Tests
-- License     : Public domain (see LICENSE)
--
-- Tests for destination patterns, named lists and exit policy evaluation
-- over sets of destinations.
--
-----------------------------------------------------------------------------

-- #hide
module TorDNSEL.ExitList.Tests (tests) where

import qualified Data.ByteString.Char8 as B
import Data.Either (isLeft)
import qualified Data.Map as M
import Data.Maybe (isJust)
import qualified Data.Set as S
import Network.Socket (HostAddress, HostAddress6)
import Test.HUnit (Test(..), (@=?), (@?))

import TorDNSEL.AddressPattern (HostAddressAny(..))
import TorDNSEL.Directory.Internals
import TorDNSEL.Document
import TorDNSEL.ExitList
import TorDNSEL.NetworkState.Internals
  ( maxRoutersPerTestedAddress, roomAtAddress, forgetTestedAddresses
  , newDescriptor, newRouterStatus, expireOldInfo, newExitAddress
  , acceptTestedAddress, maxTestedAddresses )
import TorDNSEL.NetworkState.Types
import TorDNSEL.Fixtures (networkState, now, ridA)
import Data.Time.Clock.POSIX (posixSecondsToUTCTime)
import TorDNSEL.Util

tests :: Test
tests = TestList [ patterns, namedLists, someAccepted, boundedWork, listHits
                 , routersPerAddress, forgettingAddresses, runningFlag
                 , futureDescriptors, ipv6Exits, ipv6Tests ]

-- | Exit addresses found by tests over IPv6: listed in addition to the one
-- in the descriptor, whatever the consensus says of that, until they expire.
ipv6Tests :: Test
ipv6Tests = TestCase $ do
  let utc = posixSecondsToUTCTime
      ridD = RtrId (B.replicate 20 'd')
      own    = (0x20010db8, 0, 0, 0x60) :: HostAddress6
      tested = (0x20010db8, 0, 0, 0x99) :: HostAddress6
      new    = (0x20010db8, 0, 0, 0x61) :: HostAddress6
      exit6 = withIPv6 [own] (PortPolicy Accept [(Port 443, Port 443)])
                (mkDescriptor (ip "10.0.0.60") (now - 3600) ridD
                              [Rule Reject 0 0 0 65535])
      s1 = newDescriptor (utc now) networkState exit6
      router s = maybe (error "no router") id (M.lookup ridD (nsRouters s))
      seen a s = snd $ newExitAddress (utc (now - 60)) (utc (now - 3600))
                                      (router s) ridD a s
      s2 = seen tested s1
      listed s = exitAddressesTo6 now s DestAny6
      results = maybe [] (M.keys . tstAddresses) . rtrTestResults6 . router
      strict s = s { nsRequireConsensus6 = True }
  ([own, tested], [tested]) @=? (listed s2, results s2)
  (True, False) @=? ( isExitTo6 now s2 tested (DestPort6 (Port 443))
                    , isExitTo6 now s2 tested (DestPort6 (Port 80)) )
  [ridD] @=? exitFingerprints6 now s2 tested DestAny6
  -- the results over IPv4 and the IPv4 addresses are as they were
  (M.keys (nsAddrs s1), False) @=?
    (M.keys (nsAddrs s2), isJust (rtrTestResults (router s2)))
  -- the consensus lists no address for it: the tested one stays, and the
  -- descriptor's counts again once a test shows it
  [tested] @=? listed (strict s2)
  [own, tested] @=? listed (strict (seen own s2))
  -- the address moves: results from the old one go, others stay
  let s3 = newDescriptor (utc now) (seen own s2)
             exit6 { descPublished = now - 10, descOrAddrs6 = [new] }
  ([new, tested], [tested]) @=? (listed s3, results s3)
  -- a day later the test has expired, but not the descriptor's address,
  -- even if a test had shown it too
  let dayLater = utc (now + 86400)
      alive = newRouterStatus dayLater (seen own s2) (RS ridD dayLater True Nothing)
      s4 = expireOldInfo dayLater alive
  ([own], []) @=? (M.keys (nsAddrs6 s4), results s4)
  -- the operator excludes an address, IPv6 networks included
  let s5 = forgetTestedAddresses (== Host6 tested) s2
  ([own], []) @=? (listed s5, results s5)
  -- the caps are those for IPv4
  let nth n = (0x20010db8, 1, 0, n) :: HostAddress6
      many = foldr seen s1 (map nth [1 .. fromIntegral maxTestedAddresses])
  (True, False) @=? ( acceptTestedAddress (router many) (nth 1)
                    , acceptTestedAddress (router many) tested )


-- | Relays advertising an IPv6 address and accepting IPv6 connections are
-- listed at that address, for the ports their summary accepts.
ipv6Exits :: Test
ipv6Exits = TestCase $ do
  let utcNow = posixSecondsToUTCTime now
      ridD = RtrId (B.replicate 20 'd')
      ridE = RtrId (B.replicate 20 'e')
      a6 = (0x20010db8, 0, 0, 0x60)
      b6 = (0x20010db8, 0, 0, 0x61)
      c6 = (0x20010db8, 0, 0, 0x62)
      v4policy = [Rule Accept 0 0 0 65535]
      exit6 = withIPv6 [a6] (PortPolicy Accept [(Port 443, Port 443)])
                (mkDescriptor (ip "10.0.0.60") (now - 3600) ridD v4policy)
      -- advertises an IPv6 address but has no ipv6-policy: no IPv6 exit
      noExit6 = withIPv6 [b6] rejectAllPorts
                  (mkDescriptor (ip "10.0.0.61") (now - 3600) ridE v4policy)
      s1 = foldl (newDescriptor utcNow) networkState [exit6, noExit6]
  True  @=? isExitTo6 now s1 a6 (DestPort6 (Port 443))
  False @=? isExitTo6 now s1 a6 (DestPort6 (Port 80))
  True  @=? isExitTo6 now s1 a6 DestAny6
  False @=? isExitTo6 now s1 b6 DestAny6
  [ridD] @=? exitFingerprints6 now s1 a6 DestAny6
  [a6] @=? exitAddressesTo6 now s1 DestAny6
  [] @=? exitAddressesTo6 now s1 (DestPort6 (Port 25))
  -- a newer descriptor with another IPv6 address replaces the old one
  let moved = exit6 { descPublished = now - 60, descOrAddrs6 = [c6] }
      s2 = newDescriptor utcNow s1 moved
  ([c6], False) @=? (exitAddressesTo6 now s2 DestAny6,
                     M.member a6 (nsAddrs6 s2))
  -- an older one doesn't
  let older = exit6 { descPublished = now - 7200 }
  [a6] @=? exitAddressesTo6 now (newDescriptor utcNow s1 older) DestAny6
  -- routers that have been gone for a day are forgotten, addresses and all
  let later = posixSecondsToUTCTime (now + 2 * 86400)
  False @=? M.member c6 (nsAddrs6 (expireOldInfo later s2))
  -- with RequireConsensusIPv6, only if the consensus lists the same address
  let consensusSays a s = newRouterStatus utcNow s (RS ridD utcNow True a)
      strict s = s { nsRequireConsensus6 = True }
      verdict s = consensus6 =<< M.lookup ridD (nsRouters s)
      listing s = ( isExitTo6 now s a6 DestAny6, exitAddressesTo6 now s DestAny6
                  , exitFingerprints6 now s a6 DestAny6 )
      yes = (True, [a6], [ridD])
      no = (False, [], [])
  [(Just is, whenLax, whenStrict) | (_, is, whenLax, whenStrict) <- cases yes no a6 b6]
    @=? [ (verdict s, listing s, listing (strict s))
        | (a, _, _, _) <- cases yes no a6 b6, let s = consensusSays a s1 ]
  -- IPv4 is unaffected
  True @=? isExitTo now (strict (consensusSays Nothing s1)) (ip "10.0.0.60") DestAny
  where
    cases yes no a6 b6 = [ (Just a6, SameAddress6, yes, yes)
                         , (Just b6, OtherAddress6, yes, no)
                         , (Nothing, NoAddress6, yes, no) ]

-- | A descriptor published more than a day ahead of our clock is ignored: it
-- would otherwise count as running forever, and keep newer real ones out.
futureDescriptors :: Test
futureDescriptors = TestCase $ do
  let utcNow = posixSecondsToUTCTime now
      policy = [Rule Accept 0 0 0 65535]
      future = mkDescriptor (ip "10.0.0.50") (now + 3 * 86400) ridA policy
      soon   = mkDescriptor (ip "10.0.0.51") (now + 600) ridA policy
      s1 = newDescriptor utcNow networkState future
      s2 = newDescriptor utcNow networkState soon
  -- the future one changes nothing; one a few minutes ahead is taken
  False @=? M.member (ip "10.0.0.50") (nsAddrs s1)
  True  @=? M.member (ip "10.0.0.51") (nsAddrs s2)

patterns :: Test
patterns = TestList . map TestCase $
  [ Just [AddrPortPattern (ip "192.0.2.10") 0xffffffff 6667 6667]
      @=? hush (parseAddrPortPattern "192.0.2.10:6667")
  , Just [ AddrPortPattern (ip "198.51.100.0") 0xffffff00 6660 6669
         , AddrPortPattern (ip "198.51.100.0") 0xffffff00 7000 7000 ]
      @=? hush (parseAddrPortPattern "198.51.100.7/24:6660-6669,7000")
  , isErr (parseAddrPortPattern "10.0.0.0/7:80") @? "masks wider than /8"
  , isErr (parseAddrPortPattern "10.0.0.1:90-80") @? "reversed port range"
  , isErr (parseAddrPortPattern "10.0.0.1") @? "missing port"
  , isErr (parseAddrPortPattern "10.0.0.256:80") @? "bad address"
  , "198.51.100.0/24:6660-6669" @=?
      showAddrPortPattern (AddrPortPattern (ip "198.51.100.0") 0xffffff00
                                           6660 6669)
  ]

namedLists :: Test
namedLists = TestList . map TestCase $
  [ Just ("examplenet", [ AddrPortPattern (ip "192.0.2.10") 0xffffffff 6667 6667
                        , AddrPortPattern (ip "192.0.2.11") 0xffffffff 6697 6697 ])
      @=? hush (parseNamedList "ExampleNet 192.0.2.10:6667 192.0.2.11:6697")
  , isErr (parseNamedList "examplenet") @? "list without patterns"
  , isErr (parseNamedList "example.net 192.0.2.10:6667") @? "dots in names"
  , isErr (parseNamedList "-bad 192.0.2.10:6667") @? "leading hyphen"
  ]

someAccepted :: Test
someAccepted = TestList . map TestCase $
  -- an IRC network: two servers on 6667
  [ True  @=? accepts irc "accept *:*"
  , False @=? accepts irc "reject *:6667\naccept *:*"
  , True  @=? accepts irc "reject 192.0.2.10:*\naccept *:*"
  , False @=? accepts irc "reject 192.0.2.10:*\nreject 192.0.2.11:*\naccept *:*"
  , True  @=? accepts irc "reject 192.0.2.0/24:1-6666\naccept *:*"
  , False @=? accepts irc "accept *:80\naccept *:443\nreject *:*"
  -- Tor's default "no matching rule" behaviour is to accept
  , True  @=? accepts irc "reject 10.0.0.0/8:*"
  -- a range: accepted only if some address/port in it is
  , True  @=? accepts range "reject 198.51.100.0/25:*\naccept *:*"
  , False @=? accepts range "reject 198.51.100.0/24:6660-6669\naccept *:*"
  , True  @=? accepts range "reject 198.51.100.0/24:6660-6668\naccept *:*"
  , True  @=? accepts range
                "reject 198.51.100.0/24:6661-6669\naccept 198.51.100.200:6660"
  , False @=? accepts range
                "reject 198.51.100.0/24:6661-6669\nreject *:6660\naccept *:*"
  -- agrees with exitPolicyAccepts on single destinations
  , and [ policyAcceptsSome [AddrPortPattern a 0xffffffff p p] (policy pol)
            == exitPolicyAccepts a p (policy pol)
        | a <- map ip ["192.0.2.10", "198.51.100.200", "10.1.2.3"]
        , p <- [22, 25, 80, 443, 6667]
        , pol <- [ "reject *:25\naccept *:*"
                 , "accept 10.0.0.0/8:22-80\nreject *:*"
                 , "reject 198.51.100.0/24:*\naccept *:443\nreject *:*" ] ]
      @? "single destinations"
  ]
  where
    irc = [ AddrPortPattern (ip "192.0.2.10") 0xffffffff 6667 6667
          , AddrPortPattern (ip "192.0.2.11") 0xffffffff 6667 6667 ]
    range = [AddrPortPattern (ip "198.51.100.0") 0xffffff00 6660 6669]
    accepts pats = policyAcceptsSome pats . policy
    policy :: B.ByteString -> ExitPolicy
    policy = either (error . ($ "")) id . parseExitPolicy . parseDocument
           . B.lines

-- | A policy built to shatter the undecided space: rejecting single ports on
-- every address, then single addresses on every port, leaves a grid whose
-- pieces grow with the square of the number of rules. The answer is decided
-- only by the last rule, so without a bound this would take seconds; with it,
-- we give up early and count the relay as an exit.
boundedWork :: Test
boundedWork = TestList . map TestCase $
  [ True @=? policyAcceptsSome [AddrPortPattern 0 0 0 65535] grid
  , True @=? descExitsAnywhere (mkDescriptor 0 0 rid grid)
  -- a small grid stays within the bound and is answered exactly
  , False @=? policyAcceptsSome [AddrPortPattern 0 0 0 65535] (gridOf 10)
  , False @=? descExitsAnywhere (mkDescriptor 0 0 rid (gridOf 10))
  , True @=? descExitsAnywhere
               (mkDescriptor 0 0 rid [Rule Accept 0 0 80 80])
  , True @=? policyAcceptsDestination anyDestination grid
  -- a policy rejecting many networks and many separate ports, and accepting
  -- nothing, is answered exactly for a descriptor
  , False @=? descExitsAnywhere (mkDescriptor 0 0 rid manyRejects)
  ]
  where
    grid = gridOf 800
    gridOf :: Int -> ExitPolicy
    gridOf n =
      [ Rule Reject 0 0 (2 * fromIntegral k) (2 * fromIntegral k)
      | k <- [1 .. n `div` 2] ] ++
      [ Rule Reject (fromIntegral k * 4096) 0xffffffff 0 65535
      | k <- [1 .. n `div` 2] ] ++
      -- accepts only what's already rejected, then rejects the rest
      [ Rule Accept 0 0 2 2, Rule Reject 0 0 0 65535 ]
    manyRejects =
      [ Rule Reject (fromIntegral k * 0x01000000) 0xff000000 0 65535
      | k <- [1 .. 10 :: Int] ] ++
      [ Rule Reject 0 0 (2 * k) (2 * k) | k <- [1 .. 60] ] ++
      [ Rule Reject 0 0 0 65535 ]
    rid = either (error . ($ "")) id . decodeBase16RouterID $
            B.replicate 40 'A'

-- | Answers to list queries are worked out once per descriptor and kept with
-- it; a list (or a list's patterns) not worked out is answered when asked.
listHits :: Test
listHits = TestList . map TestCase $
  [ -- the kept answers are the ones worked out from the policy
    M.fromList [(listKey "web" web, True), (listKey "ssh" ssh, False)]
      @=? descListHits d
  , True  @=? descriptorAcceptsDestination (listDestination "web" web) d
  , False @=? descriptorAcceptsDestination (listDestination "ssh" ssh) d
  -- the kept answer is used, not worked out again: plant a wrong one
  , True @=? descriptorAcceptsDestination (listDestination "ssh" ssh)
               d { descListHits = M.insert (listKey "ssh" ssh) True
                                           (descListHits d) }
  -- a list of the same name with other patterns is worked out afresh
  , True @=? descriptorAcceptsDestination (listDestination "ssh" web) d
  , True @=? descriptorAcceptsDestination (listDestination "new" web) d
  -- a policy too complex to evaluate counts as accepting, and says so
  , (True, True) @=? (descExitsAnywhere g, descPolicyTooComplex g)
  , (False, False) @=? (descExitsAnywhere n, descPolicyTooComplex n) ]
  where
    web = [AddrPortPattern 0 0 80 80, AddrPortPattern 0 0 443 443]
    ssh = [AddrPortPattern 0 0 22 22]
    policy = [Rule Reject 0 0 22 22, Rule Accept 0 0 0 65535]
    d = withListHits (M.fromList [("web", web), ("ssh", ssh)])
                     (mkDescriptor 0 0 rid policy)
    g = mkDescriptor 0 0 rid $
          [ Rule Reject 0 0 (2 * k) (2 * k) | k <- [1 .. 200] ] ++
          [ Rule Reject (fromIntegral k * 4096) 0xffffffff 0 65535
          | k <- [1 .. 200 :: Int] ] ++ [Rule Reject 0 0 0 65535]
    n = mkDescriptor 0 0 rid [Rule Reject 0 0 0 65535]
    rid = either (error . ($ "")) id . decodeBase16RouterID $
            B.replicate 40 'A'

-- | Exit tests may show at most 'maxRoutersPerTestedAddress' routers exiting
-- from one address; a router already there is never refused.
routersPerAddress :: Test
routersPerAddress = TestList . map TestCase $
  [ True  @=? roomAtAddress (at (n - 1)) (ridN n) addr
  , False @=? roomAtAddress (at n) (ridN (n + 1)) addr
  , True  @=? roomAtAddress (at n) (ridN 1) addr
  , True  @=? roomAtAddress (at n) (ridN (n + 1)) (addr + 1) ]
  where
    n = maxRoutersPerTestedAddress
    addr = 0x0a000001
    at k = emptyNetworkState
             { nsAddrs = M.singleton addr (S.fromList (map ridN [1 .. k])) }
    ridN :: Int -> RouterID
    ridN i = either (error . ($ "")) id . decodeBase16RouterID . B.pack $
               replicate (40 - length h) '0' ++ h
      where h = show i

-- | Addresses an operator excludes are forgotten, but never a router's
-- descriptor address.
forgettingAddresses :: Test
forgettingAddresses = TestList . map TestCase $
  [ -- 10.0.0.99, seen only in a test through ridA, goes; ridA stays at its
    -- own 10.0.0.11, which a test never showed
    M.keys (nsAddrs gone) @=?
      [ip "10.0.0.11", ip "10.0.0.12", ip "10.0.0.13"]
  , False @=? isJust (rtrTestResults =<< M.lookup ridA (nsRouters gone))
    -- a test that also showed ridA at its descriptor address: the address
    -- stays mapped to ridA
  , Just (S.singleton ridA) @=?
      M.lookup (ip "10.0.0.11") (nsAddrs (forgetTestedAddresses
        (== Host4 (ip "10.0.0.11")) withOwn))
  , networkState `same` forgetTestedAddresses (const False) networkState ]
  where
    gone = forgetTestedAddresses (== Host4 (ip "10.0.0.99")) networkState
    withOwn = networkState { nsRouters = M.adjust
      (\r -> r { rtrTestResults = fmap (\t -> t { tstAddresses =
                   M.insert (ip "10.0.0.11") (posixSecondsToUTCTime (now - 60))
                            (tstAddresses t) })
                   (rtrTestResults r) }) ridA (nsRouters networkState) }
    same a b = (nsAddrs a, M.keys (nsRouters a)) @=? (nsAddrs b, M.keys (nsRouters b))

-- | With 'nsRequireRunning', a router is listed only if the consensus says
-- it's running; without, a recent descriptor is enough.
runningFlag :: Test
runningFlag = TestList . map TestCase $
  [ (True, True) @=? (exitFrom notRunning False, exitFrom running False)
  , (False, True) @=? (exitFrom notRunning True, exitFrom running True)
  , [] @=? exitFingerprints now (state notRunning True) (ip "10.0.0.11") DestAny
  -- ridA's addresses (its own and the tested one) go; ridC's stays
  , [ip "10.0.0.13"] @=? exitAddressesTo now (state notRunning True) DestAny
  , [ip "10.0.0.11", ip "10.0.0.13", ip "10.0.0.99"]
      @=? exitAddressesTo now (state notRunning False) DestAny ]
  where
    notRunning r = r { rtrIsRunning = False }
    running r = r { rtrIsRunning = True }
    state f req = networkState
      { nsRouters = M.adjust f ridA (nsRouters networkState)
      , nsRequireRunning = req }
    exitFrom f req = isExitTo now (state f req) (ip "10.0.0.11") DestAny

isErr :: Either ShowS a -> Bool
isErr = isLeft

ip :: B.ByteString -> HostAddress
ip = either (error . ($ "")) id . inet_atoh
