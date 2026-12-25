{-# LANGUAGE BangPatterns #-}
-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.RateLimit
-- License     : Public domain (see LICENSE)
--
-- Maintainer  : Masayuki Hatta <mhatta@mhatta.org>
-- Stability   : alpha
-- Portability : non-portable
--
-- Limits on how many requests per second one client may make, for the DNS
-- server over UDP and the web server.
--
-- A client is counted by its network, an IPv4 \/24 or an IPv6 \/56, as a
-- token bucket. An IPv6 client is counted in its \/48 and \/32 as well, which
-- are allowed a few times as much: anyone can have a \/48, and with it 256
-- \/56s, and a \/32 comes with being a provider. The factors are larger than
-- those for connections ("TorDNSEL.ConnLimit"), because behind one \/32 may
-- be all the resolvers of a large public DNS service. IPv4 clients aren't
-- counted in wider networks: an IPv4 \/16 has only 256 \/24s, usually
-- belonging to many different people.
--
-----------------------------------------------------------------------------

-- #hide
module TorDNSEL.RateLimit (
    RateDecision(..)
  , RateLimiter(..)
  , RateKey(..)
  , Bucket(..)
  , emptyRateLimiter
  , maxRateBuckets
  , rateLimit
  , rateLimitCost
  , rateLimitWith
  , rateKey
  , isLoopback
  ) where

import Data.Bits ((.&.))
import qualified Data.Map as M
import Data.Time.Clock.POSIX (POSIXTime)
import Data.Word (Word32)
import Network.Socket (SockAddr(..))

import TorDNSEL.Util (ntohl)

-- | What to do with a request from a client that may be over its rate limit.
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
    -- | Requests refused because we track too many networks already.
  , rlOverflow  :: !Int
    -- | Buckets for the wider networks ('overflowKey') of clients that came
    -- while 'rlBuckets' was full.
  , rlOverflowBuckets :: !(M.Map RateKey Bucket)
    -- | Buckets for the wider networks IPv6 clients are always counted in
    -- ('nestedKeys').
  , rlNestedBuckets :: !(M.Map RateKey Bucket) }

-- | A client network: an IPv4 /24 or an IPv6 /56. Rate limiting by network
-- rather than by address stops an attacker from spreading spoofed queries
-- over neighbouring addresses, as other response rate limiting schemes do.
-- 'Wide4' (a /16), 'Mid6' (a /48) and 'Wide6' (a /32) are wider networks.
data RateKey = Net4 !Word32 | Net6 !Word32 !Word32
             | Wide4 !Word32 | Mid6 !Word32 !Word32 | Wide6 !Word32
  deriving (Eq, Ord, Show)

-- | Tokens left, when they were last counted, and how many requests have been
-- refused since then.
data Bucket = Bucket !Double !POSIXTime !Int
  deriving Show

-- | No clients seen.
emptyRateLimiter :: RateLimiter
emptyRateLimiter = RateLimiter M.empty 0 0 M.empty M.empty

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

-- | The wider networks an IPv6 /56 is always counted in, widest first.
nestedKeys :: RateKey -> [RateKey]
nestedKeys (Net6 a b) = [Wide6 a, Mid6 a (b .&. 0xffff0000)]
nestedKeys _          = []

-- | How many times the rate a network in 'nestedKeys' is allowed.
nestedRateFactor :: RateKey -> Double
nestedRateFactor (Wide6 _)  = 16
nestedRateFactor (Mid6 _ _) = 4
nestedRateFactor _          = 1

-- | Given the number of requests per second allowed to each client network,
-- the current time and a request's source, decide what to do with the request.
--
-- Each network may send bursts of up to @rate@ requests and @rate@ requests
-- per second on average. Of the requests over the limit, every second one is
-- answered with a truncated response ('Slip') and the rest are dropped: a
-- spoofed flood is then reflected at a fraction of its own size, while real
-- clients still get through over TCP (cf. BIND's RRL "slip 2").
rateLimit :: Int -> POSIXTime -> SockAddr -> RateLimiter -> (RateDecision, RateLimiter)
rateLimit = rateLimitCost 1

-- | 'rateLimit' for a request that counts as the given number of them.
rateLimitCost :: Int -> Int -> POSIXTime -> SockAddr -> RateLimiter
              -> (RateDecision, RateLimiter)
rateLimitCost = rateLimitWith maxRateBuckets

-- | 'rateLimitCost' tracking at most the given number of networks.
rateLimitWith :: Int -> Int -> Int -> POSIXTime -> SockAddr -> RateLimiter
              -> (RateDecision, RateLimiter)
rateLimitWith maxBuckets cost rate now src rl
  -- A wider network of the client's is over its limit. The client's own
  -- network isn't tracked for this, so one provider's addresses can't fill
  -- rlBuckets.
  | (k, b) : _ <- filter (not . affords . snd) nested =
      let (d, b') = refuse b
      in (d, rl' { rlNestedBuckets = M.insert k b' (rlNestedBuckets rl') })
  -- a network we track, or room for one more
  | tracked key buckets maxBuckets =
      let (d, b) = charge (bucket rate' key buckets)
      in (d, spend d rl' { rlBuckets = M.insert key b buckets })
  -- full: count it in its wider network
  | tracked wkey wide (max 1 (maxBuckets `div` 4)) =
      let (d, b) = charge (bucket (rate' * overflowRateFactor) wkey wide)
      in (d, spend d rl' { rlOverflowBuckets = M.insert wkey b wide })
  | otherwise =
      ( if even (rlOverflow rl') then Slip else Drop
      , rl' { rlOverflow = rlOverflow rl' + 1 } )
  where
    rate' = fromIntegral rate :: Double
    -- a request can't cost more than a full bucket holds
    cost' = min rate' (fromIntegral cost)
    key = rateKey src
    wkey = overflowKey key
    buckets = rlBuckets rl'
    wide = rlOverflowBuckets rl'
    tracked k m limit = k `M.member` m || M.size m < limit
    -- When we can't track a wider network, the client's own still counts.
    nested = [ (k, bucket (rate' * nestedRateFactor k) k (rlNestedBuckets rl'))
             | k <- nestedKeys key
             , tracked k (rlNestedBuckets rl') maxBuckets ]
    -- What the client's own network was allowed counts in the wider ones.
    spend Allow r = r { rlNestedBuckets =
      foldl (\ !m (k, b) -> M.insert k (snd (charge b)) m)
            (rlNestedBuckets r) nested }
    spend _     r = r
    affords (Bucket tokens _ _) = tokens >= cost'
    charge b@(Bucket tokens t refused)
      | affords b = (Allow, Bucket (tokens - cost') t refused)
      | otherwise = refuse b
    refuse (Bucket tokens t refused) =
      (if even refused then Slip else Drop, Bucket tokens t (refused + 1))
    -- the network's bucket, filled up to now
    bucket r k m = refill r $ M.findWithDefault (Bucket r now 0) k m
    refill r (Bucket k t0 n) =
      Bucket (min r (k + r * realToFrac (now - t0))) now n
    -- Forget networks whose buckets are full again, at most once a second.
    rl' | now - rlLastPurge rl >= 1 = rl
            { rlBuckets = M.filter (not . full rate') (rlBuckets rl)
            , rlOverflowBuckets = M.filter
                (not . full (rate' * overflowRateFactor)) (rlOverflowBuckets rl)
            , rlNestedBuckets = M.filterWithKey
                (\k -> not . full (rate' * nestedRateFactor k))
                (rlNestedBuckets rl)
            , rlLastPurge = now }
        | otherwise = rl
    full r b = let Bucket k _ _ = refill r b in k >= r

-- | Requests over loopback can't be spoofed from outside the host (the kernel
-- drops such packets), and often come from a local resolver or web server serving
-- many clients: don't rate limit them.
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
