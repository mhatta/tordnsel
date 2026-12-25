-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.Socks.Internals
-- License     : Public domain (see LICENSE)
--
-- Maintainer  : tup.tuple@googlemail.com
-- Stability   : alpha
-- Portability : non-portable (dynamic exceptions, newtype deriving)
--
-- /Internals/: should only be imported by the public module and tests.
--
-- Making a TCP connection to a host name using the SOCKS5 protocol (RFC 1928).
--
-- Tor's SOCKS port accepts SOCKS4a as well, but refuses SOCKS4a requests for
-- a name that turns out to stand for an IPv6 address, which is how we test
-- exits over IPv6 (see 'TorDNSEL.NetworkState.Internals.withExitMapping').
--
-- See <https://spec.torproject.org/socks-extensions.html> for
-- details.
--
-----------------------------------------------------------------------------

-- #not-home
module TorDNSEL.Socks.Internals (
  -- * Connections
    withSocksConnection

  -- * Data types
  , Result(..)

  -- * Serialization
  , greeting
  , encodeRequest
  , decodeMethod
  , decodeReplyHead

  -- * Errors
  , SocksError(..)
  ) where

import qualified Control.Exception as E
import Control.Monad (unless)
import qualified Data.ByteString as W
import qualified Data.ByteString.Char8 as B
import Data.ByteString (ByteString)
import Data.Word (Word8)
import System.IO (Handle, BufferMode(NoBuffering), hClose, hSetBuffering)

import TorDNSEL.Util

--------------------------------------------------------------------------------
-- Connections

-- | Open a SOCKS connection to a host name and port. The handle will be closed
-- if an exception occurs during the given 'IO' action. Throw a 'SocksError' if
-- the connection request fails.
withSocksConnection :: Handle -> ByteString -> Port -> IO a -> IO a
withSocksConnection handle host port io = (`E.finally` hClose handle) $ do
  hSetBuffering handle NoBuffering
  request <- maybe (E.throwIO SocksProtocolError) return $
               encodeRequest host port
  B.hPut handle greeting
  methodChosen <- decodeMethod `fmap` B.hGet handle 2
  unless methodChosen $ E.throwIO SocksProtocolError
  B.hPut handle request
  r <- decodeReplyHead `fmap` B.hGet handle 5
  case r of
    Just (Granted, rest) -> do
      -- the rest of the address the proxy bound, which is of no use to us
      bound <- B.hGet handle rest
      unless (B.length bound == rest) $ E.throwIO SocksProtocolError
      io
    Just (result, _) -> E.throwIO (SocksError result)
    Nothing          -> E.throwIO SocksProtocolError

--------------------------------------------------------------------------------
-- Data types

-- | The outcome of a request (the \"REP\" field of the reply).
data Result
  = Granted            -- ^ Request granted
  | Failed             -- ^ General failure
  | NotAllowed         -- ^ Not allowed by the exit policy
  | NetworkUnreachable -- ^ Network unreachable
  | HostUnreachable    -- ^ Host unreachable
  | Refused            -- ^ Connection refused
  | TimedOut           -- ^ TTL expired; Tor's way of saying it timed out
  | Unsupported        -- ^ Command or address type not supported
  | OtherResult !Word8 -- ^ Anything else, including Tor's own extensions
  deriving Eq

instance Show Result where
  show Granted            = "Request granted"
  show Failed             = "Request rejected or failed"
  show NotAllowed         = "Request not allowed (by the exit's policy)"
  show NetworkUnreachable = "Network unreachable"
  show HostUnreachable    = "Host unreachable"
  show Refused            = "Connection refused"
  show TimedOut           = "Connection timed out"
  show Unsupported        = "Request not supported by the SOCKS server"
  show (OtherResult n)    = "Request failed (code " ++ show n ++ ")"

--------------------------------------------------------------------------------
-- Serialization

-- | The first message to the server: SOCKS version 5, and one authentication
-- method on offer, none.
greeting :: ByteString
greeting = W.pack [5, 1, 0]

-- | Did the server's answer to 'greeting' accept going without
-- authentication?
decodeMethod :: ByteString -> Bool
decodeMethod = (== W.pack [5, 0])

-- | Encode a request to connect to a host name and port. 'Nothing' if the name
-- is empty or longer than the protocol allows.
encodeRequest :: ByteString -> Port -> Maybe ByteString
encodeRequest host (Port port)
  | len < 1 || len > 255 = Nothing
  | otherwise = Just $ B.concat
      [ W.pack [5, 1, 0, 3, fromIntegral len], host
      , W.pack [fromIntegral (port `div` 256), fromIntegral (port `mod` 256)] ]
  where len = B.length host

-- | Decode the first five bytes of the server's reply: the outcome, and how
-- many bytes follow (the rest of an address, and a port).
decodeReplyHead :: ByteString -> Maybe (Result, Int)
decodeReplyHead bs = case W.unpack bs of
  [5, code, _, addrType, first] -> do
    rest <- case addrType of
      1 -> Just (3 + 2)                    -- an IPv4 address
      3 -> Just (fromIntegral first + 2)   -- a name, after its length
      4 -> Just (15 + 2)                   -- an IPv6 address
      -- we don't care if there's no connection to talk over anyway
      _ | code /= 0 -> Just 0
        | otherwise -> Nothing
    return (result code, rest)
  _ -> Nothing
  where
    result code = case code of
      0 -> Granted
      1 -> Failed
      2 -> NotAllowed
      3 -> NetworkUnreachable
      4 -> HostUnreachable
      5 -> Refused
      6 -> TimedOut
      7 -> Unsupported
      8 -> Unsupported
      n -> OtherResult n

--------------------------------------------------------------------------------
-- Errors

-- | A Socks error.
data SocksError
  = SocksError !Result -- ^ The request failed.
  | SocksProtocolError -- ^ The server's reply doesn't follow the protocol.

instance Show SocksError where
  showsPrec _ (SocksError result) = cat "Socks error: " result
  showsPrec _ SocksProtocolError  = cat "Socks protocol error"

instance E.Exception SocksError
