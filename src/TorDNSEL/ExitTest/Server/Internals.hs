{-# OPTIONS_GHC -fno-warn-type-defaults #-}

-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.ExitTest.Server.Internals
-- License     : Public domain (see LICENSE)
--
-- Maintainer  : tup.tuple@googlemail.com
-- Stability   : alpha
-- Portability : non-portable (concurrency, extended exceptions, pattern guards,
--                             bang patterns, GHC primitives)
--
-- /Internals/: should only be imported by the public module and tests.
--
-- A thread that accepts test connections we have initiated through exit nodes
-- to determine the IP addresses exit nodes make connections through.
--
-----------------------------------------------------------------------------

-- #not-home
module TorDNSEL.ExitTest.Server.Internals where

import Prelude hiding (log)
import Control.Concurrent.QSemN (QSemN, newQSemN, waitQSemN, signalQSemN)
import qualified Control.Exception as E
import Control.Monad (when, forM, foldM, forever)
import Control.Monad.Fix (fix)
import Control.Monad.Trans (lift)
import qualified Data.ByteString.Char8 as B
import qualified Data.Foldable as F
import qualified Data.Map as M
import Data.Map (Map)
import Data.Maybe
import qualified Data.Set as S
import Data.Set (Set)
import Data.Time (UTCTime, getCurrentTime)
import Network.Socket
  (Socket, SockAddr, accept, getSocketName, socketToHandle)
import System.IO (hClose, IOMode(ReadWriteMode))
import System.IO.Error (isEOFError)
import System.Timeout

import TorDNSEL.AddressPattern
  (HostAddressAny, hostAddressOf, showHostAddress)
import TorDNSEL.ConnLimit
import TorDNSEL.Control.Concurrent.Link
import TorDNSEL.Control.Concurrent.Util
import TorDNSEL.ExitTest.Request
import TorDNSEL.Log
import TorDNSEL.Util

-- | A handle to the exit test server thread.
data ExitTestServer = ExitTestServer (ServerMessage -> IO ()) ThreadId

instance Thread ExitTestServer where
  threadId (ExitTestServer _ tid) = tid

-- | The exit test server configuration.
data ExitTestServerConfig = ExitTestServerConfig
  { -- | Notify the network state manager of a received exit test request.
    etscfNotifyNewExitAddress :: !(UTCTime -> Cookie -> HostAddressAny ->
                                   IO ()),
    -- | The maximum number of exit test clients to serve concurrently.
    etscfConcClientLimit      :: !Integer,
    -- | The addresses on which the server should listen for connections.
    etscfListenAddrs          :: !(Set SockAddr) }

instance Eq ExitTestServerConfig where
  x == y = etscfConcClientLimit x == etscfConcClientLimit y &&
           etscfListenAddrs x     == etscfListenAddrs y

-- | An internal type representing the current exit test server state.
data ServerState = ServerState
  { serverChan      :: !(MsgChan ServerMessage)
  , handlerSem      :: !QSemN
  , handlers        :: !(Map ThreadId SockAddr)
    -- | How many handlers are serving each client network.
  , perClient       :: !ConnCounts
  , listenerThreads :: !(Map ThreadId Listener)
  , deadListeners   :: !(Set ThreadId) }

-- | An exit test listener.
data Listener = Listener
  { listenAddr  :: !SockAddr    -- ^ The address to which the listener is bound.
  , listenSock  :: !Socket      -- ^ The listening socket.
  , socketOwner :: !SocketOwner -- ^ The listening socket's owner thread.
  }

-- | The thread responsible for a given listening socket. If a socket is owned
-- by the supervisor, we won't attempt to 'closeSocket' it. The idea is to prevent
-- unnecessarily closing a socket that requires root privileges to open.
data SocketOwner
  = SupervisorOwned -- ^ Owned by the supervisor thread.
  | ExitTestServerOwned -- ^ Owned by the exit test server thread.
  deriving Eq

-- | An internal type for messages sent to the exit test server.
data ServerMessage
  = NewClient Socket SockAddr -- ^ A new client accepted by a listener.
  -- | Reconfigure the exit test server.
  | Reconfigure (ExitTestServerConfig -> ExitTestServerConfig) (IO ())
  | Terminate ExitReason -- ^ Terminate the exit test server gracefully.
  | Exit ThreadId ExitReason -- ^ An exit signal sent to the exit test server.

-- | Start the exit test server thread, given an initial config and a list of
-- listeners, returning a handle to the thread. If the exit test server exits
-- abnormally before initializing itself, throw its exit signal in the calling
-- thread. Link the exit test server thread to the calling thread. If the exit
-- test server exits before completely starting, throw its exit signal in the
-- calling thread.
startExitTestServer
  :: [(SockAddr, Maybe Socket)] -> ExitTestServerConfig -> IO ExitTestServer
startExitTestServer socks initConf = do
  log Info "Starting exit test server."
  chan <- newMsgChan
  tid <- startLink $ \signal -> do
    setTrapExit $ (writeMsgChan chan .) . Exit
    sem <- newQSemN . fromIntegral . etscfConcClientLimit $ initConf
    listeners <- fmap catMaybes . forM socks $ \(addr,mbSock) -> runMaybeT $ do
      sock <- reopenSocketIfClosed addr mbSock
      let owner | mbSock == Just sock = SupervisorOwned
                | otherwise           = ExitTestServerOwned
      tid <- lift $ startListenerThread ((writeMsgChan chan .) . NewClient) sem
                                        owner sock addr
      return (tid, Listener addr sock owner)
    signal

    let initConf' = initConf { etscfListenAddrs =
                                 S.fromList $ map (listenAddr . snd) listeners }
        initState = ServerState chan sem M.empty emptyConnCounts (M.fromList listeners)
                                S.empty
    fix (\loop (!conf,!s) -> readMsgChan chan >>= handleMessage conf s >>= loop)
        (initConf', initState)

  return $ ExitTestServer (writeMsgChan chan) tid

-- | How many exit test connections one host, an IPv4 address or an IPv6 \/64,
-- may have open at once; the networks around it may have many times as many
-- ('hostKeys'), so that nobody can easily stop the tests of an exit in the
-- same data centre. A host may run several exits, each tested on several ports
-- at once.
maxTestClientsPerHost :: Int
maxTestClientsPerHost = 16

-- | Start a listener thread, returning its 'ThreadId'.
startListenerThread :: (Socket -> SockAddr -> IO ()) -> QSemN -> SocketOwner
                    -> Socket -> SockAddr -> IO ThreadId
startListenerThread notifyServerNewClient sem owner listener addr =
  forkLinkIO $ E.mask $ \restore -> finallyCloseSocket . forever $ do
    waitQSemN sem 1
    (client,peer) <- restore (accept listener)
      `E.catch` \(e :: E.SomeException) -> signalQSemN sem 1 >> E.throwIO e
    log Debug "Accepted exit test client from " peer '.'
    notifyServerNewClient client peer
  where
    finallyCloseSocket = case owner of
      ExitTestServerOwned -> flip E.finally $ do
        log Notice "Closing exit test listener on " addr '.'
        closeSocket listener
      SupervisorOwned -> id

-- | Given an optional listening socket, return it if it's open. Otherwise,
-- attempt to reopen it, returning the new socket if successful.
reopenSocketIfClosed :: SockAddr -> Maybe Socket -> MaybeT IO Socket
reopenSocketIfClosed addr mbSock = MaybeT $ do
  isOpen <- isListeningSocketOpen mbSock
  if isOpen
    then return mbSock
    else do
      whenJust mbSock closeSocket
      log Notice "Opening exit test listener on " addr '.'
      r <- E.try $ bindListeningTCPSocket addr
      case r of
        Left (e :: E.IOException ) -> do
          log Warn "Opening exit test listener on " addr " failed: " e "; \
                   \skipping listener."
          return Nothing
        Right sock -> do
          log Info "Opened exit test listener on " addr '.'
          return $ Just sock
  where
    isListeningSocketOpen Nothing = return False
    isListeningSocketOpen (Just sock) =
      (True <$ getSocketName sock)
        `E.catch` \(_ :: E.SomeException) -> return False

-- | Process a 'ServerMessage' and return the new config and state, given the
-- current config and state.
handleMessage :: ExitTestServerConfig -> ServerState -> ServerMessage
              -> IO (ExitTestServerConfig, ServerState)
handleMessage conf s (NewClient sock peer) =
  case (hostAddressOf peer, reserveConnIn (hostKeys peer) maxTestClientsPerHost
                                            (perClient s)) of
    -- Our listeners are IP sockets, so this shouldn't happen; if it does,
    -- don't let it leak the client's socket and its handler slot.
    (Nothing, _) -> do
      log Warn "Bug: An exit test client connected from " peer "; closing it."
      dropClient
    -- Anyone can connect here. One host may not take all the handlers,
    -- which would stop our exit tests (the exits connecting to us).
    (_, Nothing) -> do
      log Debug "Exit test client " peer " has too many connections; closing."
      dropClient
    (Just addr, Just perClient') -> do
      tid <- handleClient addr
      return (conf, s { handlers = M.insert tid peer (handlers s)
                      , perClient = perClient' })
  where
  dropClient = do
    closeSocket sock `E.finally` signalQSemN (handlerSem s) 1
    return (conf, s)
  handleClient addr =
   forkLinkIO . (`E.finally` signalQSemN (handlerSem s) 1) .
    E.bracket (socketToHandle sock ReadWriteMode) hClose $ \client -> do
      -- Anyone can connect here: whatever goes wrong with a request (short of
      -- an asynchronous exception) concerns that request only.
      r <- timeout readTimeout . E.tryJust syncExceptions $ do
        r <- getRequest client
        case r of
          Just cookie -> do
            now <- getCurrentTime
            etscfNotifyNewExitAddress conf now cookie addr
            B.hPut client $ B.pack "HTTP/1.0 204 No Content\r\n\
                                   \Connection: close\r\n\r\n"
          _ -> do
            log Debug "Received invalid HTTP request from " (showHostAddress addr)
                      "; discarding."
            B.hPut client $ B.pack "HTTP/1.0 400 Bad Request\r\n\
                                   \Connection: close\r\n\r\n"
      case r of
        Just (Left e) -> do
          let msg | Just e' <- E.fromException e, isEOFError e'
                  = "Connection closed by other side"
                  | otherwise = show e
          log Debug "Error reading HTTP request from " (showHostAddress addr) ": "
                    msg
        Nothing -> log Debug "Reading HTTP request from " (showHostAddress addr)
                             " timed out."
        _ -> return ()
  -- An exit sends its test request as soon as it has connected.
  readTimeout = 15 * 10^6

handleMessage conf s (Reconfigure reconf signal) = do
  when (conf /= newConf) $
    log Notice "Reconfiguring exit test server."
  changeHandlerLimit (handlerSem s) (fromIntegral limitDiff)
  if etscfListenAddrs conf == etscfListenAddrs newConf
    then signal >> return (newConf, s)
    else do
      deadListeners' <- foldM killListener (deadListeners s)
                              (M.keys closeListeners)
      listeners' <- (M.union unchangedListeners . M.fromList . catMaybes)
                      `fmap` mapM openListener (S.elems open)
      signal
      return ( newConf { etscfListenAddrs = S.fromList . map listenAddr .
                                              M.elems $ listeners' }
             , s { listenerThreads = listeners'
                 , deadListeners = deadListeners' } )
  where
    killListener dead tid = do
      terminateThread Nothing tid (killThread tid)
      return $! S.insert tid dead
    openListener addr = runMaybeT $ do
      sock <- reopenSocketIfClosed addr Nothing
      tid <- lift $ startListenerThread
                      ((writeMsgChan (serverChan s) .) . NewClient) (handlerSem s)
                      ExitTestServerOwned sock addr
      return (tid, Listener addr sock ExitTestServerOwned)
    (closeListeners,unchangedListeners) =
      M.partition ((`S.member` close) . listenAddr) (listenerThreads s)
    (close,open) = S.partition (`S.member` etscfListenAddrs conf) changed
    changed = S.difference
      (etscfListenAddrs conf `S.union` etscfListenAddrs newConf)
      (etscfListenAddrs conf `S.intersection` etscfListenAddrs newConf)
    limitDiff = etscfConcClientLimit newConf - etscfConcClientLimit conf
    newConf = reconf conf

handleMessage _conf s (Terminate reason) = do
  log Info "Terminating exit test server."
  mapM_ (\tid -> terminateThread Nothing tid (killThread tid))
        (M.keys $ listenerThreads s)
  F.mapM_ (\tid -> terminateThread Nothing tid (killThread tid))
          (M.keys $ handlers s)
  msgs <- drainMsgChan $ serverChan s
  sequence_ [closeSocket client | NewClient client _ <- msgs]
  exit reason

handleMessage conf s (Exit tid reason)
  | Just addr <- M.lookup tid (handlers s) = do
    case reason of
        AbnormalExit _ -> log Warn "Bug: An exit test client handler exited \
                                   \abnormally: " reason
        NormalExit     -> return ()
    return (conf, s { handlers = M.delete tid (handlers s)
                    , perClient = releaseConnIn (hostKeys addr) (perClient s) })
  | tid `S.member` deadListeners s =
    return (conf, s { deadListeners = S.delete tid (deadListeners s) })
  | Just (Listener addr sock owner) <- tid `M.lookup` listenerThreads s = do

    log Warn "An exit test listener thread for " addr " exited unexpectedly: "
              reason "; restarting."
    mbSock <- runMaybeT $ reopenSocketIfClosed addr (Just sock)
    case mbSock of
      -- The socket couldn't be reopened, so drop the listener.
      Nothing ->
        return ( conf { etscfListenAddrs =
                          S.delete addr (etscfListenAddrs conf) }
                , s { listenerThreads = M.delete tid (listenerThreads s) } )
      Just sock' -> do
        -- If the socket was reopened, we own it now.
        let owner' | sock /= sock' = ExitTestServerOwned
                    | otherwise     = owner
            listener' = Listener addr sock' owner'
        tid' <- startListenerThread ((writeMsgChan (serverChan s) .) . NewClient)
                                    (handlerSem s) owner' sock' addr
        listener' `seq` return
          (conf, s { listenerThreads = M.insert tid' listener' .
                                       M.delete tid $ listenerThreads s })
  | isAbnormal reason = exit reason
  | otherwise = return (conf, s)

-- | Reconfigure the exit test server synchronously with the given function. If
-- the server exits abnormally before reconfiguring itself, throw its exit
-- signal in the calling thread.
reconfigureExitTestServer
  :: (ExitTestServerConfig -> ExitTestServerConfig) -> ExitTestServer -> IO ()
reconfigureExitTestServer reconf (ExitTestServer send tid) =
  sendSyncMessage (send . Reconfigure reconf) tid

-- | Terminate the exit test server gracefully. The optional parameter specifies
-- the amount of time in microseconds to wait for the thread to terminate. If
-- the thread hasn't terminated by the timeout, an uncatchable exit signal will
-- be sent.
terminateExitTestServer :: Maybe Int -> ExitTestServer -> IO ()
terminateExitTestServer mbWait (ExitTestServer send tid) =
  terminateThread mbWait tid (send $ Terminate NormalExit)

-- | Raise or lower the number of handlers the semaphore admits by the given
-- amount. Lowering it below the number of handlers running admits no new
-- one until enough of them have finished: base's 'QSemN' counts a negative
-- 'signalQSemN' that way (tested in "TorDNSEL.ExitTest.Tests", since it's
-- not documented).
changeHandlerLimit :: QSemN -> Int -> IO ()
changeHandlerLimit sem diff = when (diff /= 0) $ signalQSemN sem diff
