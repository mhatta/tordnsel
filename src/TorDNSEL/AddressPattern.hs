-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.AddressPattern
-- License     : Public domain (see LICENSE)
--
-- Maintainer  : Masayuki Hatta <mhatta@mhatta.org>
-- Stability   : alpha
-- Portability : portable
--
-- Sets of client addresses given in the configuration, such as the reverse
-- proxies whose X-Forwarded-For headers we trust or the hosts allowed to
-- fetch metrics: IPv4 and IPv6 addresses or networks (@192.0.2.0\/24@,
-- @2001:db8::\/32@, @::1@).
--
-----------------------------------------------------------------------------

module TorDNSEL.AddressPattern (
    AddressPattern(..)
  , net6
  , parseAddressPatterns
  , matchesAny
  , maskAddress6
  , hostAddressOf
  , HostAddressAny(..)
  , showHostAddress
  , IPVersion(..)
  , ipVersion
  , toSockAddr
  ) where

import Control.Monad.Except (MonadError(throwError))
import Data.Bits ((.&.), complement, shiftL)
import qualified Data.ByteString.Char8 as B
import Data.ByteString (ByteString)
import Data.Char (isSpace)
import Data.Word (Word32)
import Network.Socket (HostAddress, HostAddress6, SockAddr(..))

import TorDNSEL.Util

-- | An IPv4 network (address and mask, the address already masked) or an
-- IPv6 network (address, already masked, and prefix length). A single
-- address is a network of 32 or 128 bits.
data AddressPattern
  = Net4 !HostAddress !HostAddress
  | Net6 !HostAddress6 !Int
  deriving (Eq, Show)

-- | The IPv6 network of the given prefix length holding the address.
net6 :: HostAddress6 -> Int -> AddressPattern
net6 a n = Net6 (maskAddress6 n a) n

-- | Keep the first @n@ bits of an IPv6 address, clearing the rest.
maskAddress6 :: Int -> HostAddress6 -> HostAddress6
maskAddress6 n (a, b, c, d) = (m 0 a, m 1 b, m 2 c, m 3 d)
  where
    m :: Int -> Word32 -> Word32
    m i w = let bits = max 0 (min 32 (n - 32 * i))
            in if bits == 0 then 0 else w .&. (complement 0 `shiftL` (32 - bits))

-- | The host part of a socket address, with IPv4-mapped IPv6 addresses
-- (as on a dual-stack socket) turned back into IPv4 ones.
data HostAddressAny = Host4 !HostAddress | Host6 !HostAddress6
  deriving (Eq, Ord, Show)

-- | The address as text.
showHostAddress :: HostAddressAny -> String
showHostAddress (Host4 a) = inet_htoa a
showHostAddress (Host6 a) = inet_htoa6 a

-- | The version of IP an address belongs to.
data IPVersion = IPv4 | IPv6
  deriving (Eq, Ord, Show)

ipVersion :: HostAddressAny -> IPVersion
ipVersion (Host4 _) = IPv4
ipVersion (Host6 _) = IPv6

-- | The socket address of a port at an address.
toSockAddr :: HostAddressAny -> Port -> SockAddr
toSockAddr (Host4 a) (Port p) = SockAddrInet (fromIntegral p) (htonl a)
toSockAddr (Host6 a) (Port p) = SockAddrInet6 (fromIntegral p) 0 a 0

-- | The host part of a socket address, if it has one ('HostAddressAny').
hostAddressOf :: SockAddr -> Maybe HostAddressAny
hostAddressOf (SockAddrInet _ a)                      = Just (Host4 (ntohl a))
hostAddressOf (SockAddrInet6 _ _ (0, 0, 0xffff, a) _) = Just (Host4 a)
hostAddressOf (SockAddrInet6 _ _ a _)                 = Just (Host6 a)
hostAddressOf _                                       = Nothing

-- | Does an address match one of the patterns?
matchesAny :: [AddressPattern] -> HostAddressAny -> Bool
matchesAny pats host = any match pats
  where
    match (Net4 net mask) | Host4 a <- host = a .&. mask == net
    match (Net6 net n)    | Host6 a <- host = maskAddress6 n a == net
    match _ = False

-- | Parse addresses and networks separated by spaces or commas. 'throwError'
-- in the monad if one is malformed.
parseAddressPatterns :: MonadError ShowS m => ByteString -> m [AddressPattern]
parseAddressPatterns = mapM parse1 . filter (not . B.null) .
                       B.splitWith (\c -> isSpace c || c == ',')
  where
    parse1 spec
      | B.elem ':' spec = case B.split '/' spec of
          [a] -> (`net6` 128) `fmap` inet_atoh6 a
          [a, bits]
            | Just (n, rest) <- B.readInt bits, B.null rest, n >= 0, n <= 128 ->
                (`net6` n) `fmap` inet_atoh6 a
          _ -> throwError $ cat "Malformed address or network " (esc 64 spec) '.'
      | otherwise = case B.split '/' spec of
          [a] -> do
            a' <- inet_atoh a
            return $! Net4 a' 0xffffffff
          [a, bits]
            | Just (n, rest) <- B.readInt bits, B.null rest, n >= 0, n <= 32 -> do
                a' <- inet_atoh a
                let mask | n == 0    = 0
                         | otherwise = complement 0 `shiftL` (32 - n)
                return $! Net4 (a' .&. mask) mask
          _ -> throwError $ cat "Malformed address or network " (esc 64 spec) '.'
