-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.NetworkState.Types
-- License     : Public domain (see LICENSE)
--
-- Maintainer  : tup.tuple@googlemail.com
-- Stability   : alpha
-- Portability : portable
--
-- Common network state types.
--
-----------------------------------------------------------------------------

module TorDNSEL.NetworkState.Types where

import Data.Map (Map)
import qualified Data.Map as M
import Data.Time (UTCTime)
import Data.Set (Set)
import Network.Socket (HostAddress, HostAddress6)

import TorDNSEL.Directory

-- | A Tor router.
data Router = Router
  { -- | This router's descriptor, if we have it yet.
    rtrDescriptor  :: !(Maybe Descriptor),
    -- | This router's exit test results, if one has been completed.
    rtrTestResults :: !(Maybe TestResults),
    -- | Whether we think this router is running.
    rtrIsRunning   :: !Bool,
    -- | The last time we received a router status entry for this router.
    rtrLastStatus  :: !UTCTime,
    -- | The IPv6 address the consensus lists for this router ('rsORAddr6').
    rtrConsensus6  :: !(Maybe HostAddress6) }

-- | The results of exit tests.
data TestResults = TestResults
  { -- | The descriptor's published time when the last exit test was initiated.
    tstPublished :: !UTCTime,
    -- | A map from exit address to when the address was last seen.
    tstAddresses :: !(Map HostAddress UTCTime) }

-- | Our current view of the Tor network.
data NetworkState = NetworkState
  { -- | A map from listen address to routers.
    nsAddrs   :: !(Map HostAddress (Set RouterID)),
    -- | All the routers we know about.
    nsRouters :: !(Map RouterID Router),
    -- | List a router only if the consensus says it's running
    -- ('rtrIsRunning'), as well as having a recent descriptor? (The
    -- @RequireRunningFlag@ option, kept here so that answering a query
    -- needs only the network state.)
    nsRequireRunning :: !Bool,
    -- | A map from IPv6 address to the routers accepting connections there
    -- (their descriptors' @or-address@ lines). Whether they exit to IPv6 is
    -- for the descriptor to say ('descExits6').
    nsAddrs6 :: !(Map HostAddress6 (Set RouterID)),
    -- | List the IPv6 address in a router's descriptor only if the consensus
    -- lists the same one ('rtrConsensus6')? (The @RequireConsensusIPv6@
    -- option.)
    nsRequireConsensus6 :: !Bool }

-- | The empty network state.
emptyNetworkState :: NetworkState
emptyNetworkState = NetworkState M.empty M.empty False M.empty False
