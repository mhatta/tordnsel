-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.Config.Internals
-- License     : Public domain (see LICENSE)
--
-- Maintainer  : tup.tuple@googlemail.com
-- Stability   : alpha
-- Portability : non-portable (concurrency, extended exceptions,
--                             pattern guards, bang patterns, GHC primitives)
--
-- /Internals/: should only be imported by the public module and tests.
--
-- Parsing configuration options passed on the command line and present in
-- config files.
--
-----------------------------------------------------------------------------

-- #not-home
module TorDNSEL.Config.Internals (
    Config(..)
  , TestConfig(..)
  , testListenSockAddrs
  , ConfigValue(..)
  , parseConfigFile
  , parseConfigArgs
  , knownConfigItems
  , makeConfig
  , multiValuedConfigItems
  , maxListenAddresses
  , staticConfigOptionsChanged
  , copyStaticConfigOptions
  , toItem

  -- * Reconfigure server
  , ReconfigServer(..)
  , State(..)
  , ReconfigMessage(..)
  , reconfigSocketPath
  , connectToReconfigSocket
  , bindReconfigSocket
  , startReconfigServer
  , handleMessage
  , forkListener
  , terminateReconfigServer
  ) where

import Prelude hiding (log)
import Control.Arrow ((***), second)
import Control.Concurrent.MVar
import qualified Control.Exception as E
import Control.Monad (forM_, liftM, liftM2, ap, forever, join, when)
import Control.Monad.Except (MonadError(..))
import Control.Monad.Fix (fix)
import System.Timeout (timeout)
import Data.Char (isSpace, toLower)
import Data.Maybe (catMaybes)
import qualified Data.ByteString.Char8 as B
import Data.ByteString (ByteString)
import qualified Data.List as L
import qualified Data.Map as M
import Data.Map (Map)
import qualified Data.Set as S
import Data.Set (Set)
import Network.Socket
  ( Socket, HostAddress, SockAddr(SockAddrInet, SockAddrInet6, SockAddrUnix)
  , Family(AF_UNIX)
  , SocketType(Stream), socket, connect, accept, socketToHandle )
import System.IO (IOMode(ReadWriteMode), hClose)
import System.Posix.Files (setOwnerAndGroup)
import System.Posix.Types (UserID)

import TorDNSEL.AddressPattern
import TorDNSEL.Control.Concurrent.Link
import TorDNSEL.Control.Concurrent.Util
import TorDNSEL.DNS
import TorDNSEL.ExitList
import TorDNSEL.Log
import TorDNSEL.Util

-- | Configuration options.
data Config = Config
  { cfStateDirectory      :: FilePath -- ^ Where to store exit test results.
  , cfRuntimeDirectory    :: FilePath -- ^ Where to place Unix domain sockets.
    -- | Addresses to bind the DNS listeners (UDP and TCP) to: at least one,
    -- at most 'maxListenAddresses'.
  , cfDNSListenAddress    :: [SockAddr]
    -- | Address to connect to the Tor controller interface.
  , cfTorControlAddress   :: SockAddr
    -- | Address Tor is listening on for SOCKS connections, through which we
    -- make exit tests.
  , cfTorSocksAddress     :: SockAddr
  , cfZoneOfAuthority     :: DomainName -- ^ DNS zone we're authoritative for.
  , cfDomainName          :: DomainName -- ^ Name for our own NS record.
  , cfSOARName            :: DomainName -- ^ RNAME we return in our SOA record.
  , cfRunAsDaemon         :: Bool -- ^ Should we daemonize on startup?
  , cfLogConfig           :: LogConfig -- ^ Minimum log severity and log target.
  , cfConfigFile          :: Maybe FilePath -- ^ Config file location.
  , cfTestConfig          :: Maybe TestConfig -- ^ Exit test config.
    -- | A record to return for our zone of authority.
  , cfAddress             :: Maybe HostAddress
    -- | The password used for Tor controller auth.
  , cfTorControlPassword  :: Maybe ByteString
  , cfUser                :: Maybe String -- ^ User name to run under.
  , cfGroup               :: Maybe String -- ^ Group name to run under.
  , cfChangeRootDirectory :: Maybe FilePath -- ^ Directory to chroot to.
  , cfPIDFile             :: Maybe FilePath -- ^ Where to record our PID.
    -- | Named destination lists for \"list\" queries (query type 2).
  , cfExitLists           :: NamedLists
    -- | Addresses to bind the web interface's HTTP listeners to (none: the
    -- web interface is disabled), at most 'maxListenAddresses'.
  , cfHTTPListenAddress   :: [SockAddr]
    -- | The public address and port at which clients reach the web
    -- interface, if it differs from the listening address (e.g. behind NAT).
  , cfHTTPPublicAddress   :: Maybe (HostAddress, Port)
    -- | Responses per second allowed over UDP to each client network, or 0
    -- for no limit.
  , cfDNSRateLimit        :: Int
    -- | Reverse proxies whose X-Forwarded-For headers we believe.
  , cfHTTPTrustedProxies  :: [AddressPattern]
    -- | Use the EDNS client subnet option for \"me\" queries.
  , cfDNSClientSubnet     :: Bool
    -- | Clients allowed to fetch metrics from the web interface.
  , cfHTTPMetricsAllowFrom :: [AddressPattern]
    -- | Addresses that exit tests may never show a relay exiting from.
  , cfExitTestIgnoreAddresses :: [AddressPattern]
    -- | List only relays that the consensus says are running.
  , cfRequireRunningFlag  :: Bool
    -- | List the IPv6 address in a relay's descriptor only if the consensus
    -- lists it too.
  , cfRequireConsensusIPv6 :: Bool
    -- | Requests per second to the web interface allowed to each client
    -- network, or 0 for no limit.
  , cfHTTPRateLimit       :: Int
  } deriving Show

-- | Exit test configuration options.
data TestConfig = TestConfig
  { -- | Addresses and ports to bind the exit test listeners.
    tcfTestListenAddress      :: [(HostAddressAny, [Port])]
    -- | Addresses and ports to which we make exit test connections: one IPv4
    -- address, one IPv6 address, or one of each.
  , tcfTestDestinationAddress :: [(HostAddressAny, [Port])]
  } deriving Show

-- | The socket addresses of the exit test listeners.
testListenSockAddrs :: TestConfig -> [SockAddr]
testListenSockAddrs conf =
  [ toSockAddr addr port | (addr, ports) <- tcfTestListenAddress conf
                         , port <- ports ]

-- | Config items we know about.
knownConfigItems :: Set ByteString
knownConfigItems
  = S.fromList . map toItem $
  [ "StateDirectory"
  , "RuntimeDirectory"
  , "DNSListenAddress"
  , "TorControlAddress"
  , "TorSocksAddress"
  , "ZoneOfAuthority"
  , "DomainName"
  , "SOARName"
  , "RunAsDaemon"
  , "Log"
  , "ConfigFile"
  , "EnableActiveTesting"
  , "TestListenAddress"
  , "TestDestinationAddress"
  , "Address"
  , "TorControlPassword"
  , "User"
  , "Group"
  , "ChangeRootDirectory"
  , "PIDFile"
  , "ExitList"
  , "HTTPListenAddress"
  , "HTTPPublicAddress"
  , "DNSRateLimit"
  , "HTTPTrustedProxy"
  , "DNSClientSubnet"
  , "HTTPMetricsAllowFrom"
  , "ExitTestIgnoreAddress"
  , "RequireRunningFlag"
  , "RequireConsensusIPv6"
  , "HTTPRateLimit" ]

-- | Config items that may be given more than once. Their values are joined
-- with newlines.
multiValuedConfigItems :: Set ByteString
multiValuedConfigItems = S.fromList . map toItem $
  [ "ExitList", "HTTPTrustedProxy", "HTTPMetricsAllowFrom"
  , "ExitTestIgnoreAddress", "DNSListenAddress", "HTTPListenAddress"
  , "TestListenAddress", "TestDestinationAddress" ]

-- | The most addresses DNSListenAddress or HTTPListenAddress may give.
maxListenAddresses :: Int
maxListenAddresses = 8

-- | Merge in default config options, check for missing options, and parse
-- individual config values.
makeConfig :: MonadError ShowS m => ConfigMap -> m Config
makeConfig conf =
  return Config `app`
    "StateDirectory" `app`
    "RuntimeDirectory" `ap`
    listenAddresses "DNSListenAddress" `app`
    "TorControlAddress" `app`
    "TorSocksAddress" `app`
    "ZoneOfAuthority" `app`
    "DomainName" `app`
    "SOARName" `app`
    "RunAsDaemon" `app`
    "Log" `app`
    "ConfigFile" `ap`
    testConf `app`
    "Address" `app`
    "TorControlPassword" `app`
    "User" `app`
    "Group" `app`
    "ChangeRootDirectory" `app`
    "PIDFile" `app`
    "ExitList" `ap`
    listenAddresses "HTTPListenAddress" `app`
    "HTTPPublicAddress" `ap`
    rateLimit "DNSRateLimit" `app`
    "HTTPTrustedProxy" `app`
    "DNSClientSubnet" `app`
    "HTTPMetricsAllowFrom" `app`
    "ExitTestIgnoreAddress" `app`
    "RequireRunningFlag" `app`
    "RequireConsensusIPv6" `ap`
    rateLimit "HTTPRateLimit"
  where
    conf' = M.union conf . M.fromList . map (toItem *** toItem) $
      [ "DNSListenAddress"    ~> "127.0.0.1:53"
      , "TorControlAddress"   ~> "127.0.0.1:9051"
      , "RunAsDaemon"         ~> "False"
      , "EnableActiveTesting" ~> "False"
      , "TorSocksAddress"     ~> "127.0.0.1:9050"
      , "Log"                 ~> "notice stdout"
      , "DNSRateLimit"        ~> "100"
      , "HTTPRateLimit"       ~> "100"
      , "DNSClientSubnet"     ~> "True"
      , "RequireRunningFlag"  ~> "False"
      , "RequireConsensusIPv6" ~> "False" ]
    (~>) = (,)
    f `app` addr = f `ap` parse (B.pack addr) conf'
    -- We listen for DNS and HTTP on IP addresses only: any number of them
    -- (one per line, as for other options given more than once), up to
    -- maxListenAddresses, without repeats.
    listenAddresses item = case M.lookup (B.map toLower (B.pack item)) conf' of
      Nothing -> return []
      Just val -> do
        addrs <- mapM (\v -> parse (B.pack item) (M.singleton (B.map toLower
                                (B.pack item)) v) >>= checkInet item)
                      (filter (not . B.null) (B.lines val))
        when (null addrs) $
          throwError $ cat "\"" item "\" gives no address."
        when (length addrs > maxListenAddresses) $
          throwError $ cat "\"" item "\" may be given at most "
                           maxListenAddresses " times."
        when (length (L.nub addrs) /= length addrs) $
          throwError $ cat "\"" item "\" gives the same address twice."
        return addrs
    checkInet item a@(SockAddrUnix _) = throwError $
      cat "Parsing \"" item "\" failed: " (show a)
          " is a Unix socket; an IP address and port are needed."
    checkInet _ a = return a
    rateLimit item = do
      r <- parse (B.pack item) conf'
      if r < 0
        then throwError $ cat item " must not be negative."
        else return (r :: Int)
    testConf = do
      concTests <- parse (B.pack "EnableActiveTesting") conf'
      if concTests
        then do
          conf'' <- return TestConfig `app` "TestListenAddress"
                                      `app` "TestDestinationAddress"
          checkTestAddresses conf''
          return (Just conf'')
        else return Nothing
    checkTestAddresses testConf' = do
      let versions = map (ipVersion . fst)
          listening = versions (tcfTestListenAddress testConf')
          testing = versions (tcfTestDestinationAddress testConf')
      when (length (L.nub testing) /= length testing) $
        throwError ("\"TestDestinationAddress\" may give one IPv4 and one \
                    \IPv6 address." ++)
      forM_ (testing L.\\ L.nub listening) $ \v ->
        throwError $ cat "\"TestDestinationAddress\" gives an " (show v)
                         " address, but \"TestListenAddress\" doesn't."
      when (length (L.nub (testListenSockAddrs testConf')) /=
            length (testListenSockAddrs testConf')) $
        throwError ("\"TestListenAddress\" gives the same address and port \
                    \twice." ++)

-- | Given an old 'Config' and a new 'Config' generated by re-reading the config
-- file, return a list of the non-reconfigurable options that changed between
-- them.
staticConfigOptionsChanged :: Config -> Config -> [String]
staticConfigOptionsChanged old new =
  map snd . filter fst $
    [(changed cfRuntimeDirectory,    "RuntimeDirectory")
    ,(changed cfRunAsDaemon,         "RunAsDaemon")
    ,(changed cfUser,                "User")
    ,(changed cfGroup,               "Group")
    ,(changed cfChangeRootDirectory, "ChangeRootDirectory")
    ,(changed cfPIDFile,             "PIDFile")]
  where changed f = f old /= f new

-- | Given an old 'Config' and a new 'Config' generated by re-reading the config
-- file, copy values that can't be reconfigured from the old 'Config' to the new
-- 'Config'.
copyStaticConfigOptions :: Config -> Config -> Config
copyStaticConfigOptions old new =
  new { cfRuntimeDirectory    = cfRuntimeDirectory old
      , cfRunAsDaemon         = cfRunAsDaemon old
      , cfConfigFile          = cfConfigFile old
      , cfUser                = cfUser old
      , cfGroup               = cfGroup old
      , cfChangeRootDirectory = cfChangeRootDirectory old
      , cfPIDFile             = cfPIDFile old }

-- | Configuration information represented as a map from config item to unparsed
-- config value.
type ConfigMap = Map ByteString ByteString

-- | Lookup a config value by config item. 'throwError' in the monad when the
-- item isn't present.
lookupValue :: MonadError ShowS m => ByteString -> ConfigMap -> m ByteString
lookupValue item conf
  | Just val <- M.lookup (B.map toLower item) conf = return val
  | otherwise = throwError $ cat "Missing config option " item " is required."

-- | Prepend a \"parsing failed\" message to a failure reason.
prependOnFail :: MonadError ShowS m => ByteString -> m a -> m a
prependOnFail item = prependError (cat "Parsing \"" item "\" failed: ")

-- | Values used in config files and passed as command line arguments.
class ConfigValue a where
  -- | Parse a config value. 'throwError' in the monad if parsing fails.
  parse :: MonadError ShowS m => ByteString -> ConfigMap -> m a

instance ConfigValue a => ConfigValue (Maybe a) where
  parse item conf
    | M.member (B.map toLower item) conf = Just `liftM` parse item conf
    | otherwise                          = return Nothing

instance ConfigValue ByteString where
  parse = lookupValue

instance ConfigValue String where
  parse = (liftM B.unpack .) . lookupValue

instance ConfigValue Int where
  parse item conf = lookupValue item conf >>= prependOnFail item . readInt

instance ConfigValue Integer where
  parse item conf = lookupValue item conf >>= prependOnFail item . readInteger

instance ConfigValue Bool where
  parse item conf = do
    val <- lookupValue item conf
    case B.map toLower val of
      lc | lc == B.pack "true"  -> return True
         | lc == B.pack "false" -> return False
         | otherwise -> throwError $ cat "Parsing \"" item "\" failed: Got "
                                     (esc maxBoolLen val) ", expecting \"True\"\
                                     \ or \"False\"."
    where maxBoolLen = 32

instance ConfigValue SockAddr where
  parse item conf = do
    val <- lookupValue item conf
    prependOnFail item $
      case B.split ':' val of
        -- A Unix domain socket, written as Tor writes them, e.g.
        -- unix:/run/tor/control
        _ | Just path <- B.stripPrefix (B.pack "unix:") val ->
              if B.pack "/" `B.isPrefixOf` path && B.length path < 108
                then return $! SockAddrUnix (B.unpack path)
                else throwError $ cat "Malformed Unix socket path "
                                      (esc maxAddrLen path) "; it must be \
                                      \absolute and shorter than 108 bytes."
        [addr,port] -> do
          addr' <- inet_atoh addr
          Port port' <- parsePort port
          return $! SockAddrInet (fromIntegral port') (htonl addr')
        -- An IPv6 address in brackets, e.g. [::1]:53
        _ | B.pack "[" `B.isPrefixOf` val
          , (addr,rest) <- B.break (== ']') (B.drop 1 val)
          , Just port <- B.stripPrefix (B.pack "]:") rest -> do
              addr' <- inet_atoh6 addr
              Port port' <- parsePort port
              return $! SockAddrInet6 (fromIntegral port') 0 addr' 0
        _ -> throwError $ cat "Malformed address/port " (esc maxAddrLen val) '.'
    where maxAddrLen = 64

instance ConfigValue (HostAddress, Port) where
  parse item conf = do
    val <- lookupValue item conf
    prependOnFail item $
      case B.split ':' val of
        [addr,port] -> liftM2 (,) (inet_atoh addr) (parsePort port)
        _ -> throwError $ cat "Malformed address/port " (esc 32 val) '.'

-- | Addresses and networks, e.g. for @HTTPTrustedProxy@. Optional: none
-- given means an empty list.
instance ConfigValue [AddressPattern] where
  parse item conf = case M.lookup (B.map toLower item) conf of
    Nothing -> return []
    Just val -> prependOnFail item $ parseAddressPatterns val

-- | Named exit lists, one per (newline-separated) @ExitList@ value. The
-- option is optional: no lists means \"list\" queries are disabled.
instance ConfigValue NamedLists where
  parse item conf = case M.lookup (B.map toLower item) conf of
    Nothing -> return M.empty
    Just val -> prependOnFail item $ do
      lists <- mapM parseNamedList . filter (not . B.null) $ B.lines val
      let dup = [n | (n,k) <- M.toList (M.fromListWith (+) [(n,1::Int) | (n,_) <- lists]), k > 1]
      case dup of
        n:_ -> throwError $ cat "Exit list " (esc 64 n) " is defined twice."
        []  -> return $! M.fromList lists

-- | Addresses with several ports each, one per line: @192.0.2.1:80,443@ or
-- @[2001:db8::1]:80,443@.
instance ConfigValue [(HostAddressAny, [Port])] where
  parse item conf = do
    val <- lookupValue item conf
    prependOnFail item $
      case filter (not . B.null) (B.lines val) of
        []    -> throwError ("No address given." ++)
        lines' -> mapM parseLine lines'
    where
      parseLine line
        | Just rest <- B.stripPrefix (B.pack "[") line
        , (addr, rest') <- B.break (== ']') rest
        , Just ports <- B.stripPrefix (B.pack "]:") rest' = do
            a <- inet_atoh6 addr
            case a of
              (0, 0, 0xffff, _) -> throwError $
                cat "Write the IPv4 address " (esc maxAddrLen addr) " as one."
              _ -> (,) (Host6 a) `liftM` parsePorts ports
        | [addr, ports] <- B.split ':' line =
            liftM2 (,) (Host4 `liftM` inet_atoh addr) (parsePorts ports)
        | otherwise = throwError $ cat "Malformed address/ports "
                                       (esc maxAddrLen line) '.'
      parsePorts = mapM parsePort . B.split ','
      maxAddrLen = 256

instance ConfigValue HostAddress where
  parse item conf = lookupValue item conf >>= prependOnFail item . inet_atoh

instance ConfigValue LogConfig where
  parse item conf = do
    val <- lookupValue item conf
    prependError (cat "Parsing log option " (esc maxLogLen val)
                      " failed: ") $ do
      let (severity,(target,file)) = second (second (B.dropWhile isSpace) .
            B.break isSpace . B.dropWhile isSpace) . B.break isSpace $ val
      severity' <- case B.map toLower severity of
        lc | lc == B.pack "debug"  -> return Debug
           | lc == B.pack "info"   -> return Info
           | lc == B.pack "notice" -> return Notice
           | lc == B.pack "warn"   -> return Warn
           | lc == B.pack "error"  -> return Error
           | otherwise -> throwError $ cat "Invalid log severity "
               (esc maxSeverityLen severity) ". Expecting \"debug\", \"info\", \
               \\"notice\", \"warn\", or \"error\"."
      target' <- case B.map toLower target of
        lc | lc == B.pack "stdout" -> return ToStdOut
           | lc == B.pack "stderr" -> return ToStdErr
           | lc == B.pack "syslog" -> return ToSysLog
           | lc == B.pack "file" ->
               if B.null file then throwError ("Log file name is missing." ++)
                              else return . ToFile . B.unpack $ file
           | otherwise -> throwError $ cat "Invalid log target "
               (esc maxTargetLen target) ". Expecting \"stdout\", \"stderr\", \
               \\"syslog\", or \"file\"."
      return LogConfig { minSeverity = severity'
                       , logTarget   = target'
                       , logEnabled  = True }
    where
      maxLogLen = 512
      maxSeverityLen = 32
      maxTargetLen = 32

instance ConfigValue DomainName where
  parse item conf = (DomainName . map Label . reverse . dropWhile B.null .
    reverse . B.split '.' . B.map toLower) `liftM` lookupValue item conf

-- | Parse a config file, skipping comments. 'throwError' in the monad if an
-- unknown config item is present.
parseConfigFile :: MonadError ShowS m => ByteString -> m ConfigMap
parseConfigFile = liftM (fromConfigList . catMaybes) . mapM parseLine . B.lines
  where
    parseLine line
      | B.null line' = return Nothing
      | lcItem `S.notMember` knownConfigItems
      = throwError $ cat "Unknown config option " (esc maxOptionLen item) '.'
      | otherwise    = return $ Just (lcItem, value)
      where
        lcItem = B.map toLower item
        (item,value) = second (B.dropWhile isSpace) . B.break isSpace $ line'
        (line',_) = B.spanEnd isSpace . B.takeWhile (/= '#') $ line
        maxOptionLen = 64

-- | Given a list of command line arguments, return a map from config item to
-- option. 'throwError' in the monad if an unknown item was provided.
parseConfigArgs :: MonadError ShowS m => [String] -> m ConfigMap
parseConfigArgs =
  liftM fromConfigList . mapM parseArg . splitPairs . filter notVerifyConfig
  where
    notVerifyConfig arg = map toLower arg /= "--verify-config"
    parseArg ["-f",option] = return (B.pack "configfile", B.pack option)
    parseArg [item,option] = parseItem item option
    parseArg args = throwError $ cat "Malformed command line arguments "
                                     (esc 128 . B.pack $ unwords args) '.'
    parseItem item option
      | S.member lcItem knownConfigItems = return (lcItem, B.pack option)
      | otherwise = throwError $ cat "Unknown config option "
                                     (esc maxOptionLen $ B.pack item') '.'
      where
        lcItem = B.pack . map toLower $ item'
        item' = dropWhile (== '-') item
        maxOptionLen = 64
    splitPairs = takeWhile isPair . map (take 2) . iterate (drop 2)
    isPair [_,_] = True
    isPair _     = False

-- | Build a 'ConfigMap' from (item, value) pairs in order of appearance.
-- Later values of an ordinary item replace earlier ones; the values of
-- 'multiValuedConfigItems' accumulate, separated by newlines.
fromConfigList :: [(ByteString, ByteString)] -> ConfigMap
fromConfigList = L.foldl' insert M.empty
  where
    insert m (k,v)
      | k `S.member` multiValuedConfigItems =
          M.insertWith (\new old -> B.concat [old, B.pack "\n", new]) k v m
      | otherwise = M.insert k v m

-- | Canonicalize a config item.
toItem :: String -> ByteString
toItem = B.pack . map toLower

--------------------------------------------------------------------------------
-- Reconfigure server

-- | A handle to the reconfigure server thread.
data ReconfigServer = ReconfigServer ThreadId (ReconfigMessage -> IO ())

instance Thread ReconfigServer where
  threadId (ReconfigServer tid _) = tid

-- | An internal types representing the current reconfigure server state.
data State = State
  { reconfigChan  :: !(MsgChan ReconfigMessage)
  , listenSock    :: !Socket
  , sendNewConfig :: !(Config -> (Maybe String -> IO ()) -> IO ())
  , listenerTid   :: !ThreadId }

-- | An internal type for messages sent to the reconfigure server thread.
data ReconfigMessage
  = NewClient Socket (IO ()) -- ^ A new client has been accepted.
  | Terminate ExitReason     -- ^ Terminate the reconfigure server.
  | Exit ThreadId ExitReason -- ^ An exit signal sent to the reconfigure server.

-- | The path to the reconfigure socket given the runtime directory path.
reconfigSocketPath :: FilePath -> FilePath
reconfigSocketPath = (++ "/reconfigure.socket")

-- | Connect to the reconfigure socket, given the runtime directory.
connectToReconfigSocket :: FilePath -> IO Socket
connectToReconfigSocket runtimeDir =
  E.bracketOnError (socket AF_UNIX Stream 0) closeSocket $ \sock -> do
    connect sock (SockAddrUnix $ reconfigSocketPath runtimeDir)
    return sock

-- | Given the runtime directory and an optional owner uid, bind and return the
-- reconfigure socket.
bindReconfigSocket :: FilePath -> Maybe UserID -> IO Socket
bindReconfigSocket runtimeDir mbUidOwner =
  E.bracketOnError (bindListeningUnixDomainStreamSocket sockPath 0o600) closeSocket $
    \sock -> do whenJust mbUidOwner $ \uidOwner ->
                  setOwnerAndGroup sockPath uidOwner (-1)
                return sock
  where sockPath = reconfigSocketPath runtimeDir

{- | Start a server listening on a socket in our runtime directory for the
contents of a new config file. Link the server thread to the calling thread.

In the following description of the reconfiguration protocol, both the server
and client are TorDNSEL processes -- the server being the "real" TorDNSEL and
the client being a TorDNSEL invoked with the "--reconfigure" command-line
argument.

After connecting, the client sends the contents of the config file, then shuts
down the writing part of the connection.

  Client: <contents of config file> EOF

If parsing the config file fails, the server continues running with the old
configuration and says:

  Server: "Parse error: " <error message> CRLF EOF

If parsing succeeds, but reconfiguring the server using the new config file
fails, the server process exits and says:

  Server: "Config error: " <error message> CRLF EOF

Otherwise, the server runs with the new configuration and closes the connection:

  Server: EOF
-}
startReconfigServer
  :: Socket -> (Config -> (Maybe String -> IO ()) -> IO ()) -> IO ReconfigServer
startReconfigServer sock sendConfig = do
  log Info "Starting reconfigure server."
  chan <- newMsgChan
  tid <- forkLinkIO $ do
    setTrapExit $ (writeMsgChan chan .) . Exit
    initListener <- forkListener sock (writeMsgChan chan)
    fix (\loop (!s) -> readMsgChan chan >>= handleMessage s >>= loop)
        (State chan sock sendConfig initListener)
  return $ ReconfigServer tid (writeMsgChan chan)

handleMessage :: State -> ReconfigMessage -> IO State
handleMessage s (NewClient client signal) = do
  E.handle
    (\(e :: E.IOException) -> log Warn "Reading config from reconfigure socket failed: " e) $
    E.bracket (socketToHandle client ReadWriteMode) hClose $ \handle -> do
      -- B.hGetContents would close the (duplex) handle, and we still need
      -- to write a response, so read up to EOF without closing it. Read at
      -- most 'maxReconfigSize' bytes, for at most 'reconfigTimeout': we
      -- serve one client at a time, so one that never finishes mustn't
      -- keep the socket from everyone else.
      let readAll len acc
            | len > maxReconfigSize = return Nothing
            | otherwise = do
                chunk <- B.hGetSome handle 4096
                if B.null chunk
                  then return . Just . B.concat $ reverse acc
                  else readAll (len + B.length chunk) (chunk : acc)
      mbStr <- timeout reconfigTimeout (readAll 0 [])
      case maybe (Left ("the config was too large or took too long to \
                        \arrive" ++))
                 Right (join mbStr) >>= parseConfigFile >>= makeConfig of
        Left e -> do
          hCat handle "Parse error: " e "\r\n"
          log Warn "Parsing config from reconfigure socket failed: " e
        Right config -> do
          mv <- newEmptyMVar
          sendNewConfig s config (\resp -> tryPutMVar mv resp >> return ())
          resp <- takeMVar mv
          whenJust resp $ \errMsg ->
            hCat handle "Config error: " errMsg "\r\n"
  signal
  return s

handleMessage s (Terminate reason) = do
  log Info "Terminating reconfigure server."
  terminateThread Nothing (listenerTid s) (killThread $ listenerTid s)
  msgs <- drainMsgChan $ reconfigChan s
  sequence_ [closeSocket client | NewClient client _ <- msgs]
  exit reason

handleMessage s (Exit tid reason)
  | tid == listenerTid s = do
      log Warn "The reconfigure listener thread exited unexpectedly: "
               (show reason) "; restarting."
      newListenerTid <- forkListener (listenSock s) (writeMsgChan $ reconfigChan s)
      return s { listenerTid = newListenerTid }
  | isAbnormal reason = exit reason
  | otherwise = return s

-- | The longest config we read from the reconfigure socket, in bytes.
maxReconfigSize :: Int
maxReconfigSize = 1024 * 1024

-- | How long a reconfigure client may take to send its config, in
-- microseconds.
reconfigTimeout :: Int
reconfigTimeout = 10 * 10^(6 :: Int)

-- | Fork the listener thread.
forkListener :: Socket -> (ReconfigMessage -> IO ()) -> IO ThreadId
forkListener sock send =
  forkLinkIO . forever $ do
    (client,_) <- accept sock
    mv <- newEmptyMVar
    send $ NewClient client (putMVar mv ())
    takeMVar mv

-- | Terminate the reconfigure server gracefully. The optional parameter
-- specifies the amount of time in microseconds to wait for the thread to
-- terminate. If the thread hasn't terminated by the timeout, an uncatchable
-- exit signal will be sent.
terminateReconfigServer :: Maybe Int -> ReconfigServer -> IO ()
terminateReconfigServer mbWait (ReconfigServer tid send) =
  terminateThread mbWait tid (send $ Terminate NormalExit)
