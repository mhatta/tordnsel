-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.Socks
-- License     : Public domain (see LICENSE)
--
-- Maintainer  : tup.tuple@googlemail.com
-- Stability   : alpha
-- Portability : non-portable (dynamic exceptions, newtype deriving)
--
-- Making a TCP connection to a host name using the SOCKS5 protocol.
--
-----------------------------------------------------------------------------

module TorDNSEL.Socks (
  -- * Connections
    withSocksConnection

  -- * Errors
  , SocksError(..)
  ) where

import TorDNSEL.Socks.Internals
