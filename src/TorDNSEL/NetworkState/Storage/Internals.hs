
-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.NetworkState.Storage.Internals
-- License     : Public domain (see LICENSE)
--
-- Maintainer  : tup.tuple@googlemail.com
-- Stability   : alpha
-- Portability : non-portable (concurrency, pattern guards, GHC primitives)
--
-- /Internals/: should only be imported by the public module and tests.
--
-- Implements a thread that manages the storage of exit test results in the
-- file system.
--
-----------------------------------------------------------------------------

-- #not-home
module TorDNSEL.NetworkState.Storage.Internals where

import Prelude hiding (log)
import Control.Arrow (second)
import Control.Concurrent.Chan (newChan, readChan, writeChan)
import qualified Control.Exception as E
import Control.Monad (liftM, liftM2, mplus, when, forM)
import Control.Monad.Except (MonadError(throwError))
import Control.Monad.Fix (fix)
import qualified Data.ByteString.Char8 as B
import qualified Data.ByteString.Lazy.Char8 as L
import Data.Char (toUpper, isSpace)
import Data.List (sortBy)
import Data.Map (Map)
import qualified Data.Map as M
import Data.Maybe (mapMaybe, catMaybes)
import Data.Time (UTCTime)
import Network.Socket (HostAddress, HostAddress6)
import System.Directory (renameFile)
import System.IO
  (Handle, openFile, hFlush, hClose, IOMode(AppendMode, WriteMode))
import System.Posix.IO (handleToFd, closeFd)
import System.Posix.Unistd (fileSynchronise)
import System.IO.Error (isDoesNotExistError)
import System.Posix.Files (getFileStatus, fileSize)

import TorDNSEL.Control.Concurrent.Link
import TorDNSEL.Control.Concurrent.Util
import TorDNSEL.Directory
import TorDNSEL.Document
import TorDNSEL.Log
import TorDNSEL.NetworkState.Types
import TorDNSEL.Util

storePath, tempStorePath, journalPath :: FilePath
storePath = "/exit-addresses" -- ^ Path to our exit addresses store.
 -- | Path to a new exit addresses store while writing to it.
tempStorePath = "/exit-addresses.tmp"
journalPath = "/exit-addresses.new" -- ^ Path to the exit addresses journal.

-- | The storage manager configuration.
data StorageConfig = StorageConfig
  { stcfStateDir :: FilePath -- ^ The path to our state directory.
  } deriving Show

-- | An internal type for messages sent to the storage manager.
data StorageMessage
  = ReadExitAddresses ([ExitAddress] -> IO ())
  | RebuildExitAddressStorage (Map RouterID Router)
  | StoreNewExitAddress ExitAddress (Map RouterID Router)
  | Reconfigure (StorageConfig -> StorageConfig) (IO ())
  | Terminate ExitReason

-- | A handle to the storage manager thread.
data StorageManager = StorageManager (StorageMessage -> IO ()) ThreadId

instance Thread StorageManager where
  threadId (StorageManager _ tid) = tid

-- | An internal type containing the storage manager state.
data StorageManagerState = StorageManagerState
  { storageConf :: StorageConfig
  , exitAddrLen, journalLen :: !Integer }

-- | Start the storage manager with an initial 'StorageConfig', returning a
-- handle to it. If the storage manager exits before completely starting, throw
-- its exit signal in the calling thread. Link the storage manager to the
-- calling thread.
startStorageManager :: StorageConfig -> IO StorageManager
startStorageManager initConf = do
  log Info "Starting storage manager."
  initState <- liftM2 (StorageManagerState initConf)
    (getFileSize (stcfStateDir initConf ++ storePath))
    (getFileSize (stcfStateDir initConf ++ journalPath))
  when (exitAddrLen initState == 0) $
    writeFile (stcfStateDir initConf ++ storePath) ""

  storageChan <- newChan
  let runStorageManager io = startLink $ \initSig -> fix io (initState, initSig)
  storageTid <- runStorageManager $ \reset (state,signal) -> do
    let openJournal =
          openFile (stcfStateDir (storageConf state) ++ journalPath) AppendMode
    (reset =<<) . E.bracket openJournal hClose $ \journalHandle -> do
      signal
      flip fix state $ \loop s -> do
        message <- readChan storageChan
        case message of
          ReadExitAddresses respond -> do
            hClose journalHandle
            (readExitAddresses . stcfStateDir . storageConf) s >>= respond
            return (s, nullSignal)

          RebuildExitAddressStorage routers ->
            rebuildExitAddresses journalHandle routers s

          StoreNewExitAddress addr routers -> do
            len <- appendExitAddressToJournal journalHandle addr
            if isJournalTooLarge (exitAddrLen s) (journalLen s + len)
              then rebuildExitAddresses journalHandle routers s
              else loop s { journalLen = journalLen s + len }

          Reconfigure reconf newSignal
            | stcfStateDir newConf /= stcfStateDir (storageConf s) -> do
                log Notice "Reconfiguring storage manager."
                mapM_ (\fp -> renameFile (stcfStateDir (storageConf s) ++ fp)
                                         (stcfStateDir newConf ++ fp))
                      [storePath, journalPath]
                newSignal
                loop s { storageConf = newConf }
            | otherwise -> newSignal >> loop s { storageConf = newConf }
            where newConf = reconf (storageConf s)

          Terminate reason -> do
            log Info "Terminating storage manager."
            exit reason

  return $ StorageManager (writeChan storageChan) storageTid
  where
    rebuildExitAddresses journalHandle routers s = do
      hClose journalHandle
      addrLen <- replaceExitAddresses (stcfStateDir $ storageConf s) routers
      return (s { exitAddrLen = addrLen, journalLen = 0 }, nullSignal)

    getFileSize fp =
      E.catch
        ((fromIntegral . fileSize) `fmap` getFileStatus fp)
        (\e -> if isDoesNotExistError e then return 0 else E.throwIO e)

    nullSignal = return ()

-- | Read all the exit address entries from our state directory. If the storage
-- manager exits before returning the entries, throw its exit signal or
-- 'NonexistentThread' in the calling thread.
readExitAddressesFromStorage :: StorageManager -> IO [ExitAddress]
readExitAddressesFromStorage (StorageManager tellStorageManager tid) =
  call (tellStorageManager . ReadExitAddresses) tid

-- | Asynchronously rebuild the exit address store using the given network
-- information.
rebuildExitAddressStorage :: Map RouterID Router -> StorageManager -> IO ()
rebuildExitAddressStorage routers (StorageManager tellStorageManager _) =
  tellStorageManager $ RebuildExitAddressStorage routers

-- | Asynchronously add an exit address entry with new information to the
-- journal, using the given network information to rebuild the store if
-- necessary.
storeNewExitAddress
  :: RouterID -> Router -> Map RouterID Router -> StorageManager -> IO ()
storeNewExitAddress rid rtr routers (StorageManager tellStorageManager _) =
  whenJust (mkExitAddress (rid, rtr)) $ \addr ->
    tellStorageManager $ StoreNewExitAddress addr routers

-- | Reconfigure the storage manager synchronously with the given function. If
-- the server exits abnormally before reconfiguring itself, throw its exit
-- signal in the calling thread.
reconfigureStorageManager
  :: (StorageConfig -> StorageConfig) -> StorageManager -> IO ()
reconfigureStorageManager reconf (StorageManager tellStorageManager tid)
  = sendSyncMessage (tellStorageManager . Reconfigure reconf) tid

-- | Terminate the storage manager gracefully. The optional parameter specifies
-- the amount of time in microseconds to wait for the thread to terminate. If
-- the thread hasn't terminated by the timeout, an uncatchable exit signal will
-- be sent.
terminateStorageManager :: Maybe Int -> StorageManager -> IO ()
terminateStorageManager mbWait (StorageManager tellStorageManager tid) =
  terminateThread mbWait tid (tellStorageManager $ Terminate NormalExit)

-- | An exit address entry stored in our state directory. The design here is the
-- same as Tor uses for storing router descriptors.
data ExitAddress = ExitAddress
  { -- | The identity of the exit node we tested through.
    eaRouterID   :: !RouterID,
    -- | The current descriptor published time when the test was initiated. We
    -- don't perform another test until a newer descriptor arrives.
    eaPublished  :: !UTCTime,
    -- | When we last received a network status update for this router. This
    -- helps us decide when to discard a router.
    eaLastStatus :: !UTCTime,
    -- | A map from exit address to when the address was last seen.
    eaAddresses  :: !(Map HostAddress UTCTime),
    -- | The results of exit tests over IPv6. Without any over IPv4,
    -- 'eaPublished' is from these.
    eaResults6   :: !(Maybe (TestResults HostAddress6))
  } deriving Eq

-- | The results of exit tests over IPv4, if there are any.
eaResults :: ExitAddress -> Maybe (TestResults HostAddress)
eaResults x | M.null (eaAddresses x) = Nothing
            | otherwise = Just $! TestResults (eaPublished x) (eaAddresses x)

instance Show ExitAddress where
  showsPrec _ = cat . renderExitAddress

-- | Exit test results are represented using the same document meta-format Tor
-- uses for router descriptors and network status documents.
--
-- IPv6 addresses come under keywords of their own, which versions before 0.7
-- don't know and skip.
renderExitAddress :: ExitAddress -> B.ByteString
renderExitAddress x = B.unlines $
  [ B.pack "ExitNode " `B.append` renderID (eaRouterID x)
  , B.pack "Published " `B.append` renderTime (eaPublished x)
  , B.pack "LastStatus " `B.append` renderTime (eaLastStatus x) ] ++
  tests (B.pack "ExitAddress") inet_htoa (eaAddresses x) ++
  maybe [] (\t -> B.pack "Published6 " `B.append` renderTime (tstPublished t) :
                  tests (B.pack "ExitAddress6") inet_htoa6 (tstAddresses t))
           (eaResults6 x)
  where
    renderID = B.map toUpper . encodeBase16RouterID
    tests :: B.ByteString -> (a -> String) -> Map a UTCTime -> [B.ByteString]
    tests keyword showAddr addrs =
      [ B.unwords [keyword, B.pack (showAddr addr), renderTime time]
      | (addr,time) <- sortBy (compare `on` snd) (M.assocs addrs) ]
    renderTime = B.pack . take 19 . show

-- | An entry with only its results over IPv4: what 'renderExitAddress' gave
-- before there were any over IPv6, and what programs reading
-- @\/exit-addresses@ expect.
onlyIPv4 :: ExitAddress -> Maybe ExitAddress
onlyIPv4 x | M.null (eaAddresses x) = Nothing
           | otherwise              = Just x { eaResults6 = Nothing }

-- | An entry with only its results over IPv6.
onlyIPv6 :: ExitAddress -> Maybe ExitAddress
onlyIPv6 x = do
  results <- eaResults6 x
  return x { eaPublished = tstPublished results, eaAddresses = M.empty }

-- | Parse a single exit address entry. Return the result or 'throwError' in the
-- monad if parsing fails.
parseExitAddress :: MonadError ShowS m => Document -> m ExitAddress
parseExitAddress items =
  prependError ("Failed parsing exit address entry: " ++) $ do
    rid        <- decodeBase16RouterID =<< findArg (B.pack "ExitNode") items
    published  <- parseUTCTime         =<< findArg (B.pack "Published") items
    lastStatus <- parseUTCTime         =<< findArg (B.pack "LastStatus") items
    addrs <- parseAddrs (B.pack "ExitAddress") inet_atoh
    addrs6 <- parseAddrs (B.pack "ExitAddress6") inet_atoh6
    results6 <- if M.null addrs6 then return Nothing else do
      published6 <- parseUTCTime =<< findArg (B.pack "Published6") items
      return . Just $! TestResults published6 addrs6
    return $! ExitAddress rid published lastStatus addrs results6
  where
    parseAddrs keyword parseAddr =
      M.fromList `liftM` mapM (parseTest parseAddr)
                              (filter ((keyword ==) . iKey) items)
    parseTest parseAddr Item { iArg = Just line } =
      let (addr,testTime) = B.dropWhile isSpace `second` B.break isSpace line
      in prependError ("Failed parsing exit address item: " ++)
                      (liftM2 (,) (parseAddr addr) (parseUTCTime testTime))
    parseTest _ _ = throwError ("Failed parsing exit address item." ++)

-- | On startup, read the exit test results from the state directory. Return the
-- results in ascending order of their fingerprints.
readExitAddresses :: FilePath -> IO [ExitAddress]
readExitAddresses stateDir =
  M.elems `fmap` liftM2 (M.unionWith merge)
                        (M.fromListWith merge `fmap` parseFile journalPath)
                        (M.fromListWith merge `fmap` parseFile storePath)
  where
    merge new old = new { eaAddresses = (M.union `on` eaAddresses) new old
                        , eaResults6 = mergeResults (eaResults6 new)
                                                    (eaResults6 old) }
    mergeResults (Just new) (Just old) = Just $! new
      { tstAddresses = (M.union `on` tstAddresses) new old }
    mergeResults new old = maybe old Just new
    parseFile fp = do
      let path = stateDir ++ fp
      file <- E.catch
        (B.readFile path)
        (\e -> if isDoesNotExistError e then return B.empty else E.throwIO e)
      addrs <- forM (parseSubDocs (B.pack "ExitNode") parseExitAddress .
                       parseDocument . B.lines $ file) $ \exitAddr -> do
        case exitAddr of
          Left e     -> log Warn e >> return Nothing
          Right addr -> return $ Just (eaRouterID addr, addr)
      return $ catMaybes addrs

-- | On startup, and when the journal becomes too large, replace the
-- exit-addresses file with our most current test results and clear the journal.
-- Return the new exit-addresses file's size in bytes.
replaceExitAddresses :: FilePath -> Map RouterID Router -> IO Integer
replaceExitAddresses stateDir routers = do
  -- Make sure the new file is on disk before it replaces the old one, or a
  -- crash could leave us with an empty file and no test results.
  h <- openFile (stateDir ++ tempStorePath) WriteMode
  (L.hPut h (L.fromChunks $ addrs routers) >> handleToFd h) `E.onException` hClose h
    >>= \fd -> fileSynchronise fd `E.finally` closeFd fd
  renameFile (stateDir ++ tempStorePath) (stateDir ++ storePath)
  writeFile (stateDir ++ journalPath) ""
  (toInteger . fileSize) `fmap` getFileStatus (stateDir ++ storePath)
  where addrs = mapMaybe (fmap renderExitAddress . mkExitAddress) . M.toList

-- | Return an exit address entry if we have enough information to create one.
mkExitAddress :: (RouterID, Router) -> Maybe ExitAddress
mkExitAddress (rid,r) = do
  let results = rtrTestResults r
      results6 = rtrTestResults6 r
  published <- (tstPublished `fmap` results) `mplus`
               (tstPublished `fmap` results6)
  return $! ExitAddress rid published (rtrLastStatus r)
                        (maybe M.empty tstAddresses results) results6

-- | Add an exit address entry to the journal. Return the entry's length in
-- bytes.
appendExitAddressToJournal :: Handle -> ExitAddress -> IO Integer
appendExitAddressToJournal journal addr = do
  B.hPut journal bs
  hFlush journal
  return $! toInteger . B.length $ bs
  where bs = renderExitAddress addr

-- | Is the exit address journal large enough that it should be cleared?
isJournalTooLarge :: Integer -> Integer -> Bool
isJournalTooLarge addrSize journalSize
  | addrSize > 65536 = journalSize > addrSize
  | otherwise        = journalSize > 65536
