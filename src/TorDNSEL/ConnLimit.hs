{-# LANGUAGE BangPatterns #-}
-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.ConnLimit
-- License     : Public domain (see LICENSE)
--
-- Maintainer  : Masayuki Hatta <mhatta@mhatta.org>
-- Stability   : alpha
-- Portability : non-portable
--
-- Limits on how many connections one client may hold, for the web server
-- and the DNS server over TCP.
--
-- A client is counted in several networks at once, nested: a /24 and a /16
-- for IPv4; a /56, a /48 and a /32 for IPv6. Each larger network may hold a
-- few times as many connections as the smallest. Counting only the smallest
-- network would let anyone with a /48 of IPv6 (256 /56s, a common home
-- allocation) take every connection; counting only larger ones would let a
-- single client starve its neighbours.
--
-----------------------------------------------------------------------------

-- #hide
module TorDNSEL.ConnLimit (
    NetKey
  , netKeys
  , ConnCounts
  , emptyConnCounts
  , reserveConn
  , releaseConn
  , hostKeys
  , reserveConnIn
  , releaseConnIn
  , connCountsSize
  ) where

import Data.Bits ((.&.), shiftL)
import qualified Data.Map as M
import Data.Word (Word32)
import Network.Socket (SockAddr(..))

import TorDNSEL.Util (ntohl)

-- | A client network: its prefix length and the address bits that matter.
data NetKey
  = Key4 !Int !Word32
  | Key6 !Int !Word32 !Word32
  | KeyOther
  deriving (Eq, Ord, Show)

-- | The networks a client is counted in, smallest first, each with how many
-- times the base limit it may hold. An IPv4-mapped IPv6 address counts as
-- IPv4.
netKeys :: SockAddr -> [(NetKey, Int)]
netKeys (SockAddrInet _ a) = keys4 (ntohl a)
netKeys (SockAddrInet6 _ _ (0, 0, 0xffff, a) _) = keys4 a
netKeys (SockAddrInet6 _ _ (a, b, _, _) _) =
  [ (Key6 56 a (b .&. 0xffffff00), 1)
  , (Key6 48 a (b .&. 0xffff0000), 2)
  , (Key6 32 a 0, 4) ]
netKeys _ = [(KeyOther, 1)]

keys4 :: Word32 -> [(NetKey, Int)]
keys4 a = [(Key4 24 (a .&. mask 24), 1), (Key4 16 (a .&. mask 16), 4)]
  where mask n = (0xffffffff `shiftL` (32 - n)) :: Word32

-- | As 'netKeys', but starting from single hosts: an IPv4 address, or an IPv6
-- \/64, which is what one host can have at the least. For servers whose
-- clients' neighbours may be their enemies: networks wider than that get many
-- times what a host may hold, so that keeping one's neighbours out takes many
-- hosts, while there's still a bound on what one IPv6 provider's customer
-- can take.
hostKeys :: SockAddr -> [(NetKey, Int)]
hostKeys (SockAddrInet _ a) = hostKeys4 (ntohl a)
hostKeys (SockAddrInet6 _ _ (0, 0, 0xffff, a) _) = hostKeys4 a
hostKeys (SockAddrInet6 _ _ (a, b, _, _) _) =
  [ (Key6 64 a b, 1)
  , (Key6 56 a (b .&. 0xffffff00), 4)
  , (Key6 48 a (b .&. 0xffff0000), 16)
  , (Key6 32 a 0, 64) ]
hostKeys _ = [(KeyOther, 1)]

hostKeys4 :: Word32 -> [(NetKey, Int)]
hostKeys4 a = [(Key4 32 a, 1), (Key4 24 (a .&. 0xffffff00), 32)]

-- | How many connections each network holds.
newtype ConnCounts = ConnCounts (M.Map NetKey Int)

emptyConnCounts :: ConnCounts
emptyConnCounts = ConnCounts M.empty

-- | How many networks hold connections (for tests).
connCountsSize :: ConnCounts -> Int
connCountsSize (ConnCounts m) = M.size m

-- | Count a new connection from the client, if every network it's in has
-- room for one more, given the limit for its smallest network.
reserveConn :: Int -> SockAddr -> ConnCounts -> Maybe ConnCounts
reserveConn base addr = reserveConnIn (netKeys addr) base

-- | 'reserveConn' for a client in the given networks.
reserveConnIn :: [(NetKey, Int)] -> Int -> ConnCounts -> Maybe ConnCounts
reserveConnIn keys base (ConnCounts m)
  | all room keys = Just . ConnCounts $!
      foldl (\ !m' (k, _) -> M.insertWith (+) k 1 m') m keys
  | otherwise = Nothing
  where
    room (k, times) = M.findWithDefault 0 k m < base * times

-- | Stop counting a connection 'reserveConn' counted.
releaseConn :: SockAddr -> ConnCounts -> ConnCounts
releaseConn addr = releaseConnIn (netKeys addr)

-- | Stop counting a connection 'reserveConnIn' counted.
releaseConnIn :: [(NetKey, Int)] -> ConnCounts -> ConnCounts
releaseConnIn keys (ConnCounts m) =
  ConnCounts $! foldl (\ !m' (k, _) -> M.update dec k m') m keys
  where dec n | n <= 1    = Nothing
              | otherwise = Just (n - 1)
