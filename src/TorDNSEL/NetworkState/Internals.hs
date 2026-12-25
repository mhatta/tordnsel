{-# OPTIONS_GHC -fno-warn-type-defaults #-}

-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.NetworkState.Internals
-- License     : Public domain (see LICENSE)
--
-- Maintainer  : tup.tuple@googlemail.com
-- Stability   : alpha
-- Portability : non-portable (concurrency, pattern guards, bang patterns)
--
-- /Internals/: should only be imported by the public module and tests.
--
-- Manages our current view of the Tor network, initiating test connections
-- through exit nodes when necessary and storing results of those tests in
-- the file system.
--
-----------------------------------------------------------------------------

-- #not-home
module TorDNSEL.NetworkState.Internals (
    NetworkStateManager(..)
  , networkStateMV
  , NetworkStateManagerConfig(..)
  , ExitTestConfig(..)
  , ManagerState(..)
  , ExitTestState(..)
  , startNetworkStateManager
  , reconfigureNetworkStateManager
  , terminateNetworkStateManager
  , handleMessage
  , withCookie
  , lookupRouters
  , modifyNetworkState
  , readNetworkState
  , modify'

  -- * Tor controller
  , startTorController
  , controlConnMV
  , withExitMapping
  , exitMappingName
  , exitMappingTarget

  -- * Exit tests
  , initExitTestServerConfig
  , initExitTestInitiatorConfig
  , initializeExitTests
  , terminateExitTests

  -- * Pure network state updates
  , mergeExitAddrsWithNetState
  , newExitAddress
  , acceptTestedAddress
  , takeCookie
  , maxTestedAddresses
  , maxRoutersPerTestedAddress
  , roomAtAddress
  , keepLatestAddresses
  , newDescriptor
  , publishedTooFarAhead
  , maxDescriptorSkew
  , newRouterStatus
  , newConsensus
  , expireOldInfo
  , forgetTestedAddresses
  , ignoredAddress
  , insertAddress
  , deleteAddress
  ) where

import Prelude hiding (log)
import Control.Arrow ((&&&))
import Control.Monad (forM_, liftM2, when)
import Control.Monad.Fix (fix)
import Control.Monad.State.Strict
  (StateT, runStateT, execStateT, get, gets, put, MonadIO, liftIO)
import Control.Concurrent (threadDelay)
import Control.Concurrent.Chan (newChan, readChan, writeChan)
import Control.Concurrent.MVar (MVar, newMVar, readMVar, swapMVar)
import qualified Control.Exception as E
import qualified Data.ByteString.Char8 as B
import Data.ByteString.Char8 (ByteString)
import qualified Data.List as L
import Data.Ord (comparing, Down(..))
import Data.Maybe
import qualified Data.Map as M
import Data.Map (Map)
import qualified Data.Set as S
import Data.Set (Set)
import Data.Time (UTCTime, getCurrentTime, diffUTCTime)
import Data.Time.Clock.POSIX
  (POSIXTime, posixSecondsToUTCTime, utcTimeToPOSIXSeconds)
import Network.Socket (SockAddr, Socket, socketToHandle)
import System.IO (Handle, IOMode(ReadWriteMode))
import System.IO.Unsafe (unsafePerformIO)
import System.Timeout (timeout)

import TorDNSEL.Control.Concurrent.Link
import TorDNSEL.Control.Concurrent.Util
import TorDNSEL.AddressPattern
  ( AddressPattern, HostAddressAny(..), IPVersion(..), ipVersion
  , matchesAny, showHostAddress )
import TorDNSEL.Directory
import TorDNSEL.ExitList (NamedLists, withListHits)
import TorDNSEL.ExitTest.Initiator
import TorDNSEL.ExitTest.Request
import TorDNSEL.ExitTest.Server
import TorDNSEL.Log
import TorDNSEL.NetworkState.Storage
import TorDNSEL.NetworkState.Types
import TorDNSEL.Random (randBytes)
import TorDNSEL.TorControl
import TorDNSEL.Util

-- | A handle to the network state manager thread.
data NetworkStateManager
  = NetworkStateManager (ManagerMessage -> IO ()) ThreadId

instance Thread NetworkStateManager where
  threadId (NetworkStateManager _ tid) = tid

-- | A mutable variable containing the current network state.
networkStateMV :: MVar NetworkState
{-# NOINLINE networkStateMV #-}
networkStateMV = unsafePerformIO $ newMVar emptyNetworkState

-- | The network state manager configuration.
data NetworkStateManagerConfig = NetworkStateManagerConfig
  { -- | Address to connect to the Tor controller interface.
    nsmcfTorControlAddr   :: !SockAddr,
    -- | The password used for Tor controller auth.
    nsmcfTorControlPasswd :: !(Maybe ByteString),
    -- | Where to store exit test results.
    nsmcfStateDir         :: !FilePath,
    -- | A handle to the random number device, for the nonce of SAFECOOKIE
    -- authentication.
    nsmcfRandom           :: !Handle,
    -- | The exit test configuration, if exit tests are enabled.
    nsmcfExitTestConfig   :: !(Maybe ExitTestConfig),
    -- | The operator's exit lists, whose answers we work out for every
    -- descriptor as it arrives ('withListHits').
    nsmcfExitLists        :: !NamedLists,
    -- | Addresses that exit tests may never show a router exiting from.
    nsmcfExitTestIgnore   :: ![AddressPattern],
    -- | List only routers the consensus says are running.
    nsmcfRequireRunning   :: !Bool,
    -- | List a descriptor's IPv6 address only if the consensus has it too.
    nsmcfRequireConsensus6 :: !Bool } deriving Eq

-- | The exit test configuration.
data ExitTestConfig = ExitTestConfig
  { -- | Addresses on which to listen for exit test connection and the
    -- associated listening sockets, when they are open.
    etcfListeners       :: !(Map SockAddr (Maybe Socket)),
    -- | The maximum number of exit tests to run concurrently.
    etcfConcClientLimit :: !Integer,
    -- | Get an arbitrary number of bytes from OpenSSL's PRNG.
    etcfGetRandBytes    :: !(Int -> IO ByteString),
    -- | Where Tor is listening for SOCKS connections.
    etcfTorSocksAddr    :: !SockAddr,
    -- | The IP addresses and ports to which we make exit test connections
    -- through Tor: at most one IPv4 and one IPv6 address.
    etcfTestDestinations :: ![(HostAddressAny, [Port])] }

instance Eq ExitTestConfig where
  x == y = all (\(===) -> x === y)
    [ eq etcfListeners, eq etcfConcClientLimit, eq etcfTorSocksAddr
    , eq etcfTestDestinations ]
    where
      eq :: Eq b => (a -> b) -> a -> a -> Bool
      eq = on (==)

-- | An internal type representing the current exit test manager state.
data ManagerState = ManagerState
  { networkState   :: !NetworkState
  , torControlConn :: !(Either (ThreadId, Int) Connection)
  , deadThreads    :: !(Set ThreadId)
  , exitTestState  :: !(Maybe ExitTestState) }

-- | An internal type representing the current exit test state.
data ExitTestState = ExitTestState
  { storageManager    :: !StorageManager
  , exitTestServer    :: !ExitTestServer
  , exitTestInitiator :: !ExitTestInitiator
  , cookies           :: !(Map Cookie (RouterID, UTCTime, IPVersion, Port)) }

-- | An internal type for messages sent to the network state manager.
data ManagerMessage
  = NewDescriptors [Descriptor] -- ^ New descriptors are available.
  | NewNetworkStatus [RouterStatus] -- ^ New router status entries are available
  -- | A new consensus listing every router that is currently in the network.
  | NewConsensus [RouterStatus]
  -- | Map a new cookie to an exit node identifier, descriptor published time,
  -- and the version of IP and port used in the test.
  | MapCookie Cookie RouterID UTCTime IPVersion Port
  | UnmapCookie Cookie -- ^ Remove a cookie to exit node identity mapping.
  -- | We've received a cookie from an incoming exit test connection.
  | NewExitAddress UTCTime Cookie HostAddressAny
  -- | Reconfigure the network state manager.
  | Reconfigure (NetworkStateManagerConfig -> NetworkStateManagerConfig) (IO ())
  | Terminate ExitReason -- ^ Terminate the network state manager gracefully.
  -- | An exit signal sent to the network state manager.
  | Exit ThreadId ExitReason

-- | Start the network state manager given an initial config, returning a handle
-- to it. Link the network state manager to the calling thread. If the network
-- state manager exits before completely starting, throw its exit signal in the
-- calling thread.
startNetworkStateManager :: NetworkStateManagerConfig -> IO NetworkStateManager
startNetworkStateManager initConf = do
  log Info "Starting network state manager."
  chan <- newChan
  tid <- startLink $ \signal -> do
    setTrapExit $ (writeChan chan .) . Exit
    net <- NetworkStateManager (writeChan chan) `fmap` myThreadId
    (controller,deadTid) <- startTorController net initConf Nothing
    let emptyState = ManagerState
                       emptyNetworkState
                         { nsRequireRunning = nsmcfRequireRunning initConf
                         , nsRequireConsensus6 = nsmcfRequireConsensus6 initConf }
                       controller (S.singleton deadTid) Nothing
    initState <- case nsmcfExitTestConfig initConf of
      -- Only fork exit test threads when the controller is running.
      Just testConf | Right conn <- controller ->
        execStateT (initializeExitTests net initConf testConf)
                   emptyState
          `E.onException` closeConnection conn
      _ -> return emptyState
    swapMVar networkStateMV $! networkState initState
    signal
    flip fix (initConf, initState) $ \loop (!conf,!s) -> do
      msg <- readChan chan
      runStateT (handleMessage net conf msg) s >>= loop

  return $ NetworkStateManager (writeChan chan) tid

-- | Reconfigure the network state mananger synchronously with the given
-- function. If the thread exits abnormally before reconfiguring itself, throw
-- its exit signal in the calling thread.
reconfigureNetworkStateManager
  :: (NetworkStateManagerConfig -> NetworkStateManagerConfig)
  -> NetworkStateManager -> IO ()
reconfigureNetworkStateManager reconf (NetworkStateManager send tid) =
  sendSyncMessage (send . Reconfigure reconf) tid

-- | Terminate the network state manager gracefully. The optional parameter
-- specifies the amount of time in microseconds to wait for the thread to
-- terminate. If the thread hasn't terminated by the timeout, an uncatchable
-- exit signal will be sent.
terminateNetworkStateManager :: Maybe Int -> NetworkStateManager -> IO ()
terminateNetworkStateManager mbWait (NetworkStateManager send tid) =
  terminateThread mbWait tid (send $ Terminate NormalExit)

-- | Process a 'ManagerMessage' and return the new config and state, given the
-- current config and state.
handleMessage
  :: NetworkStateManager -> NetworkStateManagerConfig -> ManagerMessage
  -> StateT ManagerState IO NetworkStateManagerConfig
handleMessage _net conf (NewDescriptors ds0) = do
  now <- liftIO getCurrentTime
  -- Work out the answers to list queries here, once per descriptor, rather
  -- than in the threads answering queries, every time.
  let ds = map (withListHits (nsmcfExitLists conf)) ds0
  forM_ ds $ \d -> do
    when (descPolicyTooComplex d) $
      log Warn "The exit policy of router " (descRouterID d) " is too complex \
               \to evaluate exactly; counting it as an exit."
    when (publishedTooFarAhead now d) $
      log Warn "Ignoring a descriptor for router " (descRouterID d)
               " published more than a day in the future."
  networkState' <- gets $ \s -> L.foldl' (newDescriptor now) (networkState s) ds
  modifyNetworkState networkState'
  mbTestState <- gets exitTestState
  whenJust mbTestState $ \testState ->
    liftIO $ notifyNewDirInfo (lookupRouters networkState' descRouterID ds)
                              (exitTestInitiator testState)
  return conf

handleMessage _net conf (NewNetworkStatus rss) = do
  now <- liftIO getCurrentTime
  networkState' <- gets $ \s -> expireOldInfo now $ L.foldl' (newRouterStatus now)
                                                           (networkState s) rss
  modifyNetworkState networkState'
  mbTestState <- gets exitTestState
  whenJust mbTestState $ \testState -> liftIO $ do
    notifyNewDirInfo (lookupRouters networkState' rsRouterID rss)
                     (exitTestInitiator testState)
    rebuildExitAddressStorage (nsRouters networkState')
                              (storageManager testState)
  return conf

handleMessage _net conf (NewConsensus rss) = do
  now <- liftIO getCurrentTime
  networkState' <- gets $ expireOldInfo now . newConsensus now rss . networkState
  modifyNetworkState networkState'
  mbTestState <- gets exitTestState
  whenJust mbTestState $ \testState -> liftIO $ do
    notifyNewDirInfo (lookupRouters networkState' rsRouterID rss)
                     (exitTestInitiator testState)
    rebuildExitAddressStorage (nsRouters networkState')
                              (storageManager testState)
  return conf

handleMessage _net conf (MapCookie cookie rid published version port) = do
  mbTestState <- gets exitTestState
  case mbTestState of
    Just testState -> modify' $ \s ->
      s { exitTestState = Just $! testState { cookies =
            M.insert cookie (rid, published, version, port) (cookies testState) } }
    Nothing -> log Debug "Ignoring request to map a cookie for router " rid
                         " since exit tests are disabled."
  return conf

handleMessage _net conf (UnmapCookie cookie) = do
  mbTestState <- gets exitTestState
  case mbTestState of
    Just testState -> modify' $ \s ->
      s { exitTestState = Just $! testState { cookies =
            M.delete cookie (cookies testState) } }
    Nothing -> log Debug "Ignoring request to unmap a cookie since exit tests \
                         \are disabled."
  return conf

handleMessage _net conf (NewExitAddress tested cookie address) = do
  mbTestState <- gets exitTestState
  case mbTestState of
    Nothing -> log Info "Ignoring exit test request from " (showHostAddress address)
                        " since exit tests are disabled."
    Just testState ->
      case takeCookie cookie (cookies testState) of
        (Nothing, _) -> log Info "Received unrecognized (or already used) \
                                 \cookie from " (showHostAddress address)
                                 "; discarding."
        (Just (rid,published,version,port), cookies') -> do
          modify' $ \s -> s { exitTestState = Just $! testState
                                                 { cookies = cookies' } }
          ns <- gets networkState
          let mbRouter = M.lookup rid (nsRouters ns)
          case mbRouter of
            -- Connections to our IPv6 address only come from IPv6 addresses,
            -- and likewise for IPv4: someone passed the cookie on.
            _ | version /= ipVersion address ->
              log Info "Exit test through router " rid " port " port
                       " over " (show version) " accepted from "
                       (showHostAddress address) "; ignoring it."
            Nothing -> log Info "Received cookie for unrecognized router " rid
                                "; discarding."
            Just _
             | ignoredAddress conf address ->
              log Info "Exit test through router " rid " port " port
                       " accepted from " (showHostAddress address) ", which \
                       \ExitTestIgnoreAddress excludes; ignoring it."
            Just router -> case address of
              Host4 a -> record testState rid published port ns router a
              Host6 a -> record testState rid published port ns router a
  return conf
  where
    record :: ExitIP a => ExitTestState -> RouterID -> UTCTime -> Port
           -> NetworkState -> Router -> a -> StateT ManagerState IO ()
    record testState rid published port ns router a
             | not (acceptTestedAddress router a) =
              log Info "Exit test through router " rid " port " port
                       " accepted from " (showHostAddress address) ", but the router \
                       \already has " maxTestedAddresses " tested exit \
                       \addresses; ignoring this one."
             | not (roomAtAddress ns rid a) =
              log Warn "Exit test through router " rid " port " port
                       " accepted from " (showHostAddress address) ", but "
                       maxRoutersPerTestedAddress " routers already exit \
                       \from that address; ignoring this one."
             | otherwise = do
              log Info "Exit test through router " rid " port " port
                      " accepted from " (showHostAddress address) '.'
              (router',networkState') <- gets $ newExitAddress tested published
                                               router rid a . networkState
              modifyNetworkState networkState'

              when ((M.member a . tstAddresses) `fmap`
                    testResults router == Just False) $
                -- If we haven't seen this address before, test through this
                -- router again in case the router is rotating exit addresses.
                liftIO $ scheduleNextExitTest rid (ipVersion address)
                                              (exitTestInitiator testState)

              liftIO $ storeNewExitAddress rid router' (nsRouters networkState')
                                           (storageManager testState)

handleMessage net conf (Reconfigure reconf signal)
  | conf == newConf = liftIO signal >> return newConf
  | otherwise = do
      log Notice "Reconfiguring network state manager."
      when (nsmcfTorControlAddr conf /= nsmcfTorControlAddr newConf) $ do
        controlConn <- gets torControlConn
        deadTid1 <- case controlConn of
          Left (tid,_) -> return tid
          Right conn -> do
            log Notice "Closing Tor controller connection."
            liftIO $ forgetConnection >> closeConnection conn
            return $ threadId conn
        (controller,deadTid2) <- startTorController net newConf Nothing
        modify' $ \s ->
          s { torControlConn = controller
            , deadThreads = S.insert deadTid2 . S.insert deadTid1 $
                              deadThreads s }
      s <- get
      case exitTestState s of
        Nothing
          | Just testConf <- nsmcfExitTestConfig newConf
          , Right _ <- torControlConn s ->
              initializeExitTests net newConf testConf >>=
               liftIO . notifyNewDirInfo (M.assocs . nsRouters $ networkState s)
          | otherwise -> return ()
        Just testState
          | Just testConf <- nsmcfExitTestConfig newConf
          , Right _ <- torControlConn s -> liftIO $ do
              flip reconfigureExitTestInitiator (exitTestInitiator testState) $
                \c -> c { eticfConcClientLimit = etcfConcClientLimit testConf
                        , eticfSocksServer = etcfTorSocksAddr testConf
                        , eticfTestDestinations = etcfTestDestinations testConf }
              flip reconfigureExitTestServer (exitTestServer testState) $ \c ->
                c { etscfConcClientLimit = etcfConcClientLimit testConf
                  , etscfListenAddrs = M.keysSet $ etcfListeners testConf }
              reconfigureStorageManager
                (\c -> c { stcfStateDir = nsmcfStateDir newConf })
                (storageManager testState)
              -- there may be routers to test at a new address
              when (fmap etcfTestDestinations (nsmcfExitTestConfig conf) /=
                    Just (etcfTestDestinations testConf)) $
                notifyNewDirInfo (M.assocs . nsRouters $ networkState s)
                                 (exitTestInitiator testState)
          | otherwise -> terminateExitTests testState
      when (nsmcfExitTestIgnore conf /= nsmcfExitTestIgnore newConf) $ do
        ns <- gets networkState
        let ns' = forgetTestedAddresses (ignoredAddress newConf) ns
        when (testedAddresses ns' /= testedAddresses ns) $ do
          log Notice "Forgetting exit test results from addresses \
                     \ExitTestIgnoreAddress now excludes."
          modifyNetworkState ns'
          whenJust (exitTestState s) $ \testState ->
            liftIO $ rebuildExitAddressStorage (nsRouters ns')
                                               (storageManager testState)
      when (nsmcfRequireRunning conf /= nsmcfRequireRunning newConf) $ do
        ns <- gets networkState
        modifyNetworkState ns { nsRequireRunning = nsmcfRequireRunning newConf }
      when (nsmcfRequireConsensus6 conf /= nsmcfRequireConsensus6 newConf) $ do
        ns <- gets networkState
        modifyNetworkState ns
          { nsRequireConsensus6 = nsmcfRequireConsensus6 newConf }
      when (nsmcfExitLists conf /= nsmcfExitLists newConf) $ do
        log Info "Exit lists changed; working out their answers again."
        let rehit r = r { rtrDescriptor = withListHits (nsmcfExitLists newConf)
                                            `fmap` rtrDescriptor r }
        ns <- gets networkState
        let routers' = M.map rehit (nsRouters ns)
        M.foldl' (\() r -> rtrDescriptor r `seq` ()) () routers' `seq`
          modifyNetworkState ns { nsRouters = routers' }
      liftIO signal
      return newConf
  where newConf = reconf conf

handleMessage _net _conf (Terminate reason) = do
  log Info "Terminating network state manager."
  s <- get
  either (const $ return ())
         (\c -> liftIO $ forgetConnection >> closeConnection c)
         (torControlConn s)
  whenJust (exitTestState s) $ \testState -> do
    terminateExitTests testState
    return ()
  liftIO $ exit reason

handleMessage net conf (Exit tid reason) = get >>= handleExit where
  handleExit s
    | Left (timer,delay) <- torControlConn s, tid == timer = do
        (controller,deadTid) <- startTorController net conf (Just delay)
        put $! s { torControlConn = controller
                 , deadThreads = S.insert deadTid (deadThreads s) }
        case controller of
          Right _ | Just testConf <- nsmcfExitTestConfig conf ->
            initializeExitTests net conf testConf >>=
             liftIO . notifyNewDirInfo (M.assocs . nsRouters . networkState $ s)
          _ -> return ()
        return conf
    | Right conn <- torControlConn s, tid == threadId conn = do
        log Warn "The Tor controller thread exited unexpectedly: "
                 (show reason) "; restarting."
        (controller,deadTid) <- startTorController net conf Nothing
        put $! s { torControlConn = controller
                 , deadThreads = S.insert deadTid (deadThreads s) }
        case controller of
          Left _ | Just testState <- exitTestState s ->
            terminateExitTests testState
          _ -> return ()
        return conf
    | tid `S.member` deadThreads s = do
        put $! s { deadThreads = S.delete tid (deadThreads s) }
        return conf
    | otherwise
    = case liftM2 (,) (nsmcfExitTestConfig conf) (exitTestState s) of
        Just (testConf,testState)
          | tid == toTid storageManager -> do
              log Warn "The storage manager thread exited unexpectedly: "
                      (show reason) "; restarting."
              storage <- liftIO . startStorageManager . StorageConfig $
                           nsmcfStateDir conf
              liftIO $ rebuildExitAddressStorage (nsRouters $ networkState s)
                                                 storage
              putTestState testState { storageManager = storage }
              return conf
          | tid == toTid exitTestServer -> do
              log Warn "The exit test server thread exited unexpectedly: "
                       (show reason) "; restarting."
              server <- liftIO $ startExitTestServer
                                   (M.assocs $ etcfListeners testConf)
                                   (initExitTestServerConfig net testConf)
              putTestState testState { exitTestServer = server }
              return conf
          | tid == toTid exitTestInitiator -> do
              log Warn "The exit test initiator thread exited unexpectedly: "
                       (show reason) "; restarting."
              initiator <- liftIO $ startExitTestInitiator
                                      (initExitTestInitiatorConfig net testConf)
              putTestState testState { exitTestInitiator = initiator }
              return conf
          where
            toTid f = threadId $ f testState
            putTestState x = put $! s { exitTestState = Just $! x}
        _ | isAbnormal reason -> liftIO $ exit reason
          | otherwise -> return conf

-- | Register a mapping from cookie to router identifier, descriptor published
-- time, version of IP and port, passing the cookie to the given 'IO' action. The cookie is
-- guaranteed to be released when the action terminates.
withCookie :: NetworkStateManager -> (Int -> IO ByteString) -> RouterID
           -> UTCTime -> IPVersion -> Port -> (Cookie -> IO a) -> IO a
withCookie (NetworkStateManager send _) getRandBytes rid published version port =
  E.bracket addNewCookie (send . UnmapCookie) where
    addNewCookie = do
      cookie <- newCookie getRandBytes
      send $ MapCookie cookie rid published version port
      return cookie

-- | Lookup a list of routers in the network state.
lookupRouters :: NetworkState -> (a -> RouterID) -> [a] -> [(RouterID, Router)]
lookupRouters ns f =
  mapMaybe $ \x -> let rid = f x in (,) rid `fmap` M.lookup rid (nsRouters ns)

-- | Replace the current network state with a new network state.
modifyNetworkState :: NetworkState -> StateT ManagerState IO ()
modifyNetworkState ns = do
  liftIO $ swapMVar networkStateMV $! ns
  modify' $ \s -> s { networkState = ns }

-- | Read the current network state.
readNetworkState :: IO NetworkState
readNetworkState = readMVar networkStateMV

--------------------------------------------------------------------------------
-- Tor controller

-- | The current Tor controller connection, if one is open. Exit test clients
-- use it to install address mappings.
controlConnMV :: MVar (Maybe Connection)
{-# NOINLINE controlConnMV #-}
controlConnMV = unsafePerformIO $ newMVar Nothing

-- | Stop handing out the current controller connection.
forgetConnection :: IO ()
forgetConnection = () <$ swapMVar controlConnMV Nothing

-- | The hostname we ask Tor's SOCKS port for when testing through an exit
-- node, derived from the test's cookie so that it's unique per test.
exitMappingName :: Cookie -> ByteString
exitMappingName cookie =
  B.concat [ B.pack "t", B.take 20 . encodeBase16 $ unCookie cookie
           , B.pack ".tordnsel-test.invalid" ]

-- | Make an exit test connection go through a particular exit node.
--
-- Tor refuses @.exit@ hostnames received on its SOCKS port, but still honours
-- a @.exit@ target installed through the controller with MAPADDRESS. So we
-- map a unique hostname to @testAddr.FINGERPRINT.exit@, pass that hostname to
-- the action (which connects to it through the SOCKS port), and remove the
-- mapping afterwards. Throw a 'TorControlError' if no controller connection is
-- available or Tor refuses the mapping.
--
-- For an IPv6 address, the target is @[testAddr].FINGERPRINT.exit@. Tor takes
-- the brackets and colons in it for a mistake, both when we add the mapping
-- and when it uses it, unless @AllowNonRFC953Hostnames@ is on; so turn that on
-- for as long as we're connected. (It would otherwise keep Tor's clients from
-- asking exits to resolve names with such characters.) Setting it each time
-- keeps us going if Tor has reloaded its configuration meanwhile.
withExitMapping :: HostAddressAny -> RouterID -> Cookie -> (ByteString -> IO a)
                -> IO a
withExitMapping testAddr rid cookie io = do
  mbConn <- readMVar controlConnMV
  conn <- maybe (E.throwIO ConnectionClosed) return mbConn
  when (ipVersion testAddr == IPv6) $
    setConfWithRollback allowNonRFC953Hostnames (Just True) conn
  E.bracket_ (mapAddress [(name, target)] conn)
             (unmapAddress [name] conn
                `E.catch` \(_ :: TorControlError) -> return ())
             (io name)
  where
    name = exitMappingName cookie
    target = exitMappingTarget testAddr rid

-- | The address to map 'exitMappingName' to.
exitMappingTarget :: HostAddressAny -> RouterID -> ByteString
exitMappingTarget testAddr rid =
  B.concat [ B.pack host, B.pack ".", encodeBase16RouterID rid, B.pack ".exit" ]
  where host = case testAddr of
          Host4 _ -> showHostAddress testAddr
          Host6 _ -> "[" ++ showHostAddress testAddr ++ "]"

-- | Attempt to start the Tor controller, given a delay in seconds to wait
-- before trying again if starting it fails. If starting the controller fails,
-- return the 'ThreadId' of a timer thread counting down until the next attempt
-- to start the controller. Also return the next delay period, subject to an
-- exponential backoff. If starting the controller succeeds, return its
-- 'ThreadId'.
startTorController
  :: MonadIO m => NetworkStateManager -> NetworkStateManagerConfig -> Maybe Int
  -> m (Either (ThreadId, Int) Connection, ThreadId)
startTorController net conf mbDelay = liftIO $ do
  log Info "Starting Tor controller."
  (r,tid) <- tryForkLinkIO $ do
    bracketOnError' (connectStreamSocket $ nsmcfTorControlAddr conf)
                    closeSocket $ \sock -> do
      -- Whatever answers on the control port may not be Tor and may never
      -- finish the handshake; don't let it hold us up.
      bracketOnError'
        ( timeout handshakeTimeout
            ( socketToHandle sock ReadWriteMode >>=
                \h -> openConnection h (nsmcfTorControlPasswd conf)
                                     (randBytes (nsmcfRandom conf)) )
          >>= maybe (E.throwIO $ userError
                       "The Tor control port handshake timed out.") return )
        closeConnection $ \conn -> do
          setConfWithRollback fetchUselessDescriptors (Just True) conn
          when (torVersion (protocolInfo conn) >= TorVersion 0 2 0 13 B.empty) $
            setConfWithRollback fetchDirInfoEarly (Just True) conn

          -- NS events only carry entries that changed, and since Tor 0.4.8
          -- unchanged relays may never reappear in them. NEWCONSENSUS events
          -- list every router, so use those to keep our view complete.
          let newCons = newConsensusEvent $ \errors ns -> do
                logTorControlErrors "NEWCONSENSUS" errors
                updateConsensus net ns
              newDesc = flip newDescriptorsEvent conn $ \errors ds -> do
                logTorControlErrors "NEWDESC" errors
                updateDescriptors net ds
          registerEventHandlers [newCons, newDesc] conn

          getNetworkStatus conn >>= logParseErrors >>= updateConsensus net
          getAllDescriptors conn >>= logParseErrors >>= updateDescriptors net

          swapMVar controlConnMV (Just conn)
          return conn
  case r of
    Left reason -> do
      log Warn "Initializing Tor controller connection failed: "
                (show reason)
                "; I'll try again in " delay " seconds."
      timerTid <- forkLinkIO $ threadDelay (delay * 10^6)
      return (Left (timerTid, nextDelay), tid)
    Right conn -> do
      log Info "Successfully initialized Tor controller connection."
      return (Right conn, tid)
  where
    logTorControlErrors :: (CatArg a) => String -> [a] -> IO ()
    logTorControlErrors event = mapM_ (log Warn "Error in " event " event: ")

    logParseErrors :: (CatArg b) => ([a], [b]) -> IO [a]
    logParseErrors (xs,errors) = mapM_ (log Warn) errors >> return xs

    updateDescriptors (NetworkStateManager send _) = send . NewDescriptors
    updateConsensus (NetworkStateManager send _) = send . NewConsensus
    nextDelay | delay' < maxDelay = delay'
              | otherwise          = maxDelay
    delay' = delay * backoffFactor
    delay = fromMaybe minDelay mbDelay
    backoffFactor = 2
    minDelay = 3
    -- Tor is restarted now and then (on upgrades, say); reconnecting to a
    -- local Tor is cheap, so don't wait long to try again.
    maxDelay = 60
    handshakeTimeout = 30 * 10^(6 :: Int)

--------------------------------------------------------------------------------
-- Exit tests

-- | The initial exit test server config.
initExitTestServerConfig
  :: NetworkStateManager -> ExitTestConfig -> ExitTestServerConfig
initExitTestServerConfig net conf = ExitTestServerConfig
  { etscfNotifyNewExitAddress = updateExitAddress net
  , etscfConcClientLimit = etcfConcClientLimit conf
  , etscfListenAddrs = M.keysSet $ etcfListeners conf }
  where
    updateExitAddress (NetworkStateManager send _) tested cookie address =
      send $ NewExitAddress tested cookie address

-- | The initial exit test initiator config.
initExitTestInitiatorConfig
  :: NetworkStateManager -> ExitTestConfig -> ExitTestInitiatorConfig
initExitTestInitiatorConfig net conf = ExitTestInitiatorConfig
  { eticfGetNetworkState = readNetworkState
  , eticfWithCookie = withCookie net (etcfGetRandBytes conf)
  , eticfWithExitMapping = withExitMapping
  , eticfConcClientLimit = etcfConcClientLimit conf
  , eticfSocksServer = etcfTorSocksAddr conf
  , eticfTestDestinations = etcfTestDestinations conf }

-- | Enable exit testing by starting the storage manager, merging exit addresses
-- from the store into the current network state, starting the exit test server,
-- and starting the exit test initiator.
initializeExitTests
  :: NetworkStateManager -> NetworkStateManagerConfig -> ExitTestConfig
  -> StateT ManagerState IO ExitTestInitiator
initializeExitTests net nsmConf conf = do
  let stateDir = nsmcfStateDir nsmConf
  log Info "Initializing exit tests."
  storage <- liftIO . startStorageManager $ StorageConfig stateDir
  exitAddrs <- liftIO $ readExitAddressesFromStorage storage
  now <- liftIO getCurrentTime
  modify' $ \s -> s { networkState = forgetTestedAddresses (ignoredAddress nsmConf) .
                       expireOldInfo now .
                       mergeExitAddrsWithNetState exitAddrs . networkState $ s }
  routers <- gets (nsRouters . networkState)
  liftIO $ rebuildExitAddressStorage routers storage
  testServer <- liftIO $ startExitTestServer (M.assocs $ etcfListeners conf)
                                             (initExitTestServerConfig net conf)
  testInitiator <- liftIO . startExitTestInitiator $
                     initExitTestInitiatorConfig net conf
  let newTestState = ExitTestState storage testServer testInitiator M.empty
  modify' $ \s -> s { exitTestState = Just $! newTestState }
  return testInitiator

-- | Terminate all the threads enabling and supporting exit tests.
terminateExitTests :: ExitTestState -> StateT ManagerState IO ()
terminateExitTests testState = do
  log Info "Halting exit tests."
  liftIO $ do
    terminateExitTestInitiator Nothing $ exitTestInitiator testState
    terminateExitTestServer Nothing $ exitTestServer testState
    terminateStorageManager Nothing $ storageManager testState
  modify' $ \s ->
    s { exitTestState = Nothing
      , deadThreads = L.foldl' (flip S.insert) (deadThreads s)
                             [ threadId $ exitTestInitiator testState
                             , threadId $ exitTestServer testState
                             , threadId $ storageManager testState ] }

--------------------------------------------------------------------------------
-- Pure network state updates

-- | Merge a list of exit addresses from the store with the network state.
mergeExitAddrsWithNetState :: [ExitAddress] -> NetworkState -> NetworkState
mergeExitAddrsWithNetState = flip $ L.foldl' mergeAddr where
  mergeAddr ns ea = merge (eaResults ea) . merge (eaResults6 ea) $ ns
    where merge results = maybe id (mergeTestResults ea) results

-- | Merge a router's stored exit test results over IPv4 or IPv6 with the
-- network state.
mergeTestResults
  :: ExitIP a => ExitAddress -> TestResults a -> NetworkState -> NetworkState
mergeTestResults ea (TestResults pub exits) ns =
  setRoutersAt addrs' ns { nsRouters = M.insert rid router' (nsRouters ns) }
  where
    rid = eaRouterID ea
    old = M.lookup rid (nsRouters ns)
    oldTests = old >>= testResults
    oldExits = maybe M.empty tstAddresses oldTests
    -- The file may hold more addresses than we'd accept now (written by a
    -- version without the limit, say): keep the most recently seen.
    exits' = keepLatestAddresses maxTestedAddresses
               (M.unionWith max oldExits exits)
    dropped = M.keys (oldExits `M.difference` exits')
    own = maybe [] descriptorAddresses (rtrDescriptor =<< old)
    addrs' = flip (L.foldl' (\as a -> insertAddress a rid as)) (M.keys exits') $
             L.foldl' (\as a -> deleteAddress a rid as) (routersAt ns)
                      (filter (`notElem` own) dropped)
    tests' = TestResults (maybe pub (max pub . tstPublished) oldTests) exits'
    router' = setTestResults (Just $! tests') $ flip fromMaybe old $
                newRouter { rtrLastStatus = eaLastStatus ea }

-- | Keep the @n@ addresses seen most recently.
keepLatestAddresses :: Ord a => Int -> Map a UTCTime -> Map a UTCTime
keepLatestAddresses n m
  | M.size m <= n = m
  | otherwise     = M.fromList . take n . L.sortBy (comparing (Down . snd)) $
                      M.toList m

-- | Look up a cookie and forget it. A cookie is good for one connection: it
-- travels in the clear through the exit, so the exit could otherwise send it
-- again from other addresses (open proxies, shared NAT or VPN egress, ...) and
-- have them all listed as its exit addresses.
takeCookie :: Cookie -> Map Cookie a -> (Maybe a, Map Cookie a)
takeCookie = M.updateLookupWithKey (\_ _ -> Nothing)

-- | The most exit addresses we record for a router from exit tests (on top of
-- the address in its descriptor) until older ones expire. A legitimate exit
-- rarely exits from more than a few; the limit bounds what a malicious one can
-- make us list.
maxTestedAddresses :: Int
maxTestedAddresses = 16

-- | Should we record @addr@ as an exit address of this router? Yes if we
-- already have it or have room for it.
acceptTestedAddress :: ExitIP a => Router -> a -> Bool
acceptTestedAddress router addr = case testResults router of
  Nothing -> True
  Just test -> addr `M.member` tstAddresses test ||
               M.size (tstAddresses test) < maxTestedAddresses

-- | The most routers we let exit tests show exiting from one address. A
-- router already listed at the address (say, because its descriptor
-- advertises it) is never refused.
--
-- An exit test's address is wherever its cookie comes from, so an exit
-- could hand the cookie to another host to deliver. Without a limit, the
-- operator of many relays could have all of them exit from one address,
-- making it look like a busy exit, and every query about it the work of
-- all of them.
maxRoutersPerTestedAddress :: Int
maxRoutersPerTestedAddress = 32

-- | Is there room for this router at this address, as an exit address found
-- by a test? Yes if it's already there, or fewer than
-- 'maxRoutersPerTestedAddress' routers are.
roomAtAddress :: ExitIP a => NetworkState -> RouterID -> a -> Bool
roomAtAddress ns rid addr = case M.lookup addr (routersAt ns) of
  Nothing   -> True
  Just rids -> rid `S.member` rids || S.size rids < maxRoutersPerTestedAddress

-- | Update the network state with the results of an exit test. Return the
-- updated router information.
newExitAddress
  :: ExitIP a => UTCTime -> UTCTime -> Router -> RouterID -> a -> NetworkState
  -> (Router, NetworkState)
newExitAddress tested published r rid addr s
  | Just test <- testResults r
  = results $ TestResults (tstPublished test `max` published)
                          (M.insert addr tested $ tstAddresses test)
  | otherwise = results $ TestResults published (M.singleton addr tested)
  where
    results test = (id &&& s') $ setTestResults (Just $! test) r
    s' !r' = setRoutersAt (insertAddress addr rid (routersAt s))
                           s { nsRouters = M.insert rid r' (nsRouters s) }

-- | Update the network state with a new router descriptor.
newDescriptor :: UTCTime -> NetworkState -> Descriptor -> NetworkState
newDescriptor now s !newD
  -- A descriptor from the future would count as running forever, and, being
  -- the newest, keep the router's real descriptors out. Tor shouldn't hand
  -- us one, but we don't depend on it.
  | publishedTooFarAhead now newD = s
  -- the descriptor we already have is newer than this one
  | Just oldD <- oldDesc, descPublished oldD > descPublished newD = s
  | otherwise = s { nsAddrs   = moveRouter (nsAddrs s)
                  , nsAddrs6  = moveRouter (nsAddrs6 s)
                  , nsRouters = alter' (Just . update) rid (nsRouters s) }
  where
    rid = descRouterID newD
    oldDesc = rtrDescriptor =<< M.lookup rid (nsRouters s)
    -- the addresses in the descriptor we had that aren't in this one
    left :: ExitIP a => [a]
    left = filter (`notElem` descriptorAddresses newD) $
             maybe [] descriptorAddresses oldDesc
    moveRouter :: ExitIP a => Map a (Set RouterID) -> Map a (Set RouterID)
    moveRouter m =
      L.foldl' (\m' a -> insertAddress a rid m')
               (L.foldl' (\m' a -> deleteAddress a rid m') m left)
               (descriptorAddresses newD)
    update mbRouter =
      let r = fromMaybe newRouter { rtrLastStatus = now } mbRouter
      in r { rtrDescriptor   = Just newD
           , rtrTestResults  = forgetLeft =<< rtrTestResults r
           , rtrTestResults6 = forgetLeft =<< rtrTestResults6 r }
    -- Test results from an address the router has left are out of date.
    forgetLeft :: ExitIP a => TestResults a -> Maybe (TestResults a)
    forgetLeft test
      | null gone     = Just test
      | M.null addrs' = Nothing
      | otherwise     = Just $! test { tstAddresses = addrs' }
      where gone = left
            addrs' = L.foldl' (flip M.delete) (tstAddresses test) gone

-- | A router we know nothing about.
newRouter :: Router
newRouter = Router
  { rtrDescriptor   = Nothing
  , rtrTestResults  = Nothing
  , rtrIsRunning    = False
  , rtrLastStatus   = posixSecondsToUTCTime 0
  , rtrConsensus6   = Nothing
  , rtrTestResults6 = Nothing }

-- | How far ahead of our clock, in seconds, a descriptor's published time may
-- be (clocks differ).
maxDescriptorSkew :: POSIXTime
maxDescriptorSkew = 24 * 60 * 60

-- | Was the descriptor published more than 'maxDescriptorSkew' from now?
publishedTooFarAhead :: UTCTime -> Descriptor -> Bool
publishedTooFarAhead now d =
  descPublished d > utcTimeToPOSIXSeconds now + maxDescriptorSkew

-- | Update the network state with a complete consensus: every listed router is
-- refreshed and routers absent from it are no longer considered running.
newConsensus :: UTCTime -> [RouterStatus] -> NetworkState -> NetworkState
newConsensus now rss s = L.foldl' (newRouterStatus now) s' rss
  where
    listed = S.fromList $ map rsRouterID rss
    s' = s { nsRouters = M.mapWithKey markAbsent (nsRouters s) }
    markAbsent rid r
      | rid `S.member` listed = r
      | otherwise             = r { rtrIsRunning = False }

-- | Update the network state with a new router status entry.
newRouterStatus :: UTCTime -> NetworkState -> RouterStatus -> NetworkState
newRouterStatus now s rs =
  s { nsRouters = alter' (Just . updateRouter . fromMaybe newRouter)
                         (rsRouterID rs) (nsRouters s) }
  where
    updateRouter r = r { rtrIsRunning = rsIsRunning rs, rtrLastStatus = now
                       , rtrConsensus6 = rsORAddr6 rs }

-- | Discard routers whose last status update was received more than
-- @maxRouterAge@ seconds ago and exit test results older than @maxExitTestAge@.
expireOldInfo :: UTCTime -> NetworkState -> NetworkState
expireOldInfo now s =
  forgetTests (const isTestOld) s
    { nsAddrs   = L.foldl' deleteAddrs (nsAddrs s) (M.toList oldRouters)
    , nsAddrs6  = L.foldl' deleteAddrs (nsAddrs6 s) (M.toList oldRouters)
    , nsRouters = routers' }
  where
    (oldRouters,routers') = M.partition isRouterOld (nsRouters s)
    isRouterOld r = now `diffUTCTime` rtrLastStatus r > maxRouterAge
    isTestOld tested = now `diffUTCTime` tested > maxExitTestAge
    deleteAddrs :: ExitIP a => Map a (Set RouterID) -> (RouterID, Router)
                -> Map a (Set RouterID)
    deleteAddrs addrs (rid,r) = L.foldl' (\as a -> deleteAddress a rid as) addrs $
      maybe [] descriptorAddresses (rtrDescriptor r) ++
      maybe [] (M.keys . tstAddresses) (testResults r)
    maxRouterAge = 24 * 60 * 60
    maxExitTestAge = 24 * 60 * 60

-- | Is this an address exit tests may not show a router exiting from
-- (@ExitTestIgnoreAddress@)?
ignoredAddress :: NetworkStateManagerConfig -> HostAddressAny -> Bool
ignoredAddress conf = matchesAny (nsmcfExitTestIgnore conf)

-- | Forget the addresses exit tests showed routers exiting from that match
-- the predicate. A router's descriptor address stays, even if it matches.
forgetTestedAddresses :: (HostAddressAny -> Bool) -> NetworkState -> NetworkState
forgetTestedAddresses forget = forgetTests (const . forget)

-- | 'forgetTestedAddresses', given each address and when it was last seen.
forgetTests :: (HostAddressAny -> UTCTime -> Bool) -> NetworkState -> NetworkState
forgetTests forget s =
  s { nsAddrs = addrs', nsAddrs6 = addrs6', nsRouters = routers'' }
  where
    (addrs', routers')    = M.mapAccumWithKey update (nsAddrs s) (nsRouters s)
    (addrs6', routers'')  = M.mapAccumWithKey update (nsAddrs6 s) routers'
    update :: ExitIP a => Map a (Set RouterID) -> RouterID -> Router
           -> (Map a (Set RouterID), Router)
    update addrs rid r = case testResults r of
      Just test | not (M.null gone) ->
          (addrs'', setTestResults test' r)
        where
          (gone, kept) = M.partitionWithKey (forget . toHostAddress)
                                            (tstAddresses test)
          test' | M.null kept = Nothing
                | otherwise   = Just $! test { tstAddresses = kept }
          own = maybe [] descriptorAddresses (rtrDescriptor r)
          addrs'' = L.foldl' (\as a -> deleteAddress a rid as) addrs
                      (filter (`notElem` own) (M.keys gone))
      _ -> (addrs, r)

-- | How many addresses exit tests have shown routers exiting from.
testedAddresses :: NetworkState -> Int
testedAddresses ns = sum [ size (rtrTestResults r) + size (rtrTestResults6 r)
                         | r <- M.elems (nsRouters ns) ]
  where
    size :: Maybe (TestResults a) -> Int
    size = maybe 0 (M.size . tstAddresses)

-- | Add a new router associated with an address to the address map.
insertAddress :: Ord a => a -> RouterID -> Map a (Set RouterID)
              -> Map a (Set RouterID)
insertAddress addr !rid =
  alter' (Just . maybe (S.singleton rid) (S.insert rid)) addr

-- | Remove a router associated with an address from the address map.
deleteAddress :: Ord a => a -> RouterID -> Map a (Set RouterID)
              -> Map a (Set RouterID)
deleteAddress addr rid = update' deleteRouterID addr
  where
    deleteRouterID set
      | S.null set' = Nothing
      | otherwise   = Just set'
      where set' = S.delete rid set

--------------------------------------------------------------------------------
