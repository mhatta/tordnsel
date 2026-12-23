-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.DNS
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

module TorDNSEL.DNS (
    -- * I\/O
    runServer
  , runServerWith
  , recvMessageFrom
  , sendMessageTo
  , serveTCPConnection
  , udpPayloadLimit
  , encodeResponse
  , truncateMessage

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
  , badVersRCode
  , ClientSubnet(..)
  , clientSubnetOption
  , parseClientSubnet
  , renderClientSubnet
  , clientSubnetIPv4
  , clientSubnetIPv6
  ) where

import TorDNSEL.DNS.Internals
