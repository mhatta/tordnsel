-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.Directory.Internals
-- License     : Public domain (see LICENSE)
--
-- Maintainer  : tup.tuple@googlemail.com
-- Stability   : alpha
-- Portability : non-portable (pattern guards, type synonym instances,
--                             GHC primitives)
--
-- /Internals/: should only be imported by the public module and tests.
--
-- Parsing and processing router descriptors, exit policies, and router
-- status entries as served by Tor's control port. We only parse information
-- necessary for running the exit list server.
--
-- See <https://spec.torproject.org/dir-spec/> and
-- <https://spec.torproject.org/control-spec/> for details.
--
-----------------------------------------------------------------------------

-- #not-home
module TorDNSEL.Directory.Internals (
  -- * Router descriptors
    Descriptor(..)
  , mkDescriptor
  , withIPv6
  , maxOrAddresses6
  , isGlobalUnicast6
  , parseDescriptor
  , parseDescriptors

  -- * Router status entries
  , RouterStatus(..)
  , parseRouterStatus
  , parseRouterStatuses

  -- * Router identifiers
  , RouterID(..)
  , decodeBase16RouterID
  , decodeBase64RouterID
  , encodeBase16RouterID

  -- * Exit policies
  , ExitPolicy
  , Rule(..)
  , RuleType(..)
  , parseExitPolicy
  , exitPolicyAccepts
  , exitPolicyAcceptsSome
  , isPrefixMask
  , exitPolicyAcceptsSome'
  , exitPolicyAcceptsSomeBounded
  , Rect(..)
  , netRect
  , wholeRect
  , maxUndecidedRects
  , maxUndecidedRectsOnce
  , privateNetworks

  -- * IPv6 exit policy summaries
  , PortPolicy(..)
  , rejectAllPorts
  , parsePortPolicy
  , portPolicyAccepts
  , portPolicyAcceptsSome
  ) where

import Control.Monad (when, unless, liftM)
import Control.Monad.Except (MonadError(throwError))
import Data.Char
  ( ord, isSpace, isHexDigit, digitToInt, isAscii, isAsciiUpper
  , isAsciiLower, isAlpha, isDigit, toLower )
import qualified Data.List as L
import Data.Bits ((.|.), (.&.), complement, shiftL, shiftR)
import qualified Data.ByteString.Char8 as B
import qualified Data.ByteString as W
import Data.ByteString (ByteString)
import Data.Map (Map)
import qualified Data.Map as M
import Data.Maybe (fromMaybe, isNothing, listToMaybe)
import Data.Time (UTCTime)
import Data.Time.Clock.POSIX
  (POSIXTime, utcTimeToPOSIXSeconds, posixSecondsToUTCTime)
import Data.Word (Word32)
import Network.Socket (HostAddress, HostAddress6)

import TorDNSEL.Document
import TorDNSEL.Util

--------------------------------------------------------------------------------
-- Router descriptors

-- | A router descriptor.
data Descriptor = Desc
  { -- | The IPv4 address at which this router accepts connections.
    descListenAddr :: !HostAddress,
    -- | The time when this descriptor was generated.
    descPublished  :: !POSIXTime,
    -- | This router's identifier.
    descRouterID   :: !RouterID,
    -- | This router's exit policy.
    descExitPolicy :: !ExitPolicy,
    -- | Does the exit policy accept connections to any address and port at
    -- all? Every \"exit\" query asks, so it's worked out once, when the
    -- descriptor is parsed (in the thread talking to Tor, not one answering
    -- queries), and kept with it.
    descExitsAnywhere :: !Bool,
    -- | Was the exit policy too complex to work that out exactly (so that
    -- 'descExitsAnywhere' is 'True' to be safe)?
    descPolicyTooComplex :: !Bool,
    -- | Does the exit policy accept connections somewhere in each of the
    -- operator's exit lists? Keyed by the list's name and patterns (see
    -- 'TorDNSEL.ExitList.listKey'), and filled in by the network state
    -- manager, which knows the lists, when the descriptor arrives or the
    -- lists change. A list missing here is worked out when asked.
    descListHits :: !(Map ByteString Bool),
    -- | The IPv6 address at which this router accepts connections, if any
    -- (from its @or-address@ lines; at most 'maxOrAddresses6').
    descOrAddrs6 :: ![HostAddress6],
    -- | Which ports this router accepts connections to on IPv6 addresses
    -- (its @ipv6-policy@ line; with none, it doesn't exit to IPv6).
    descIPv6Policy :: !PortPolicy,
    -- | Does it exit to IPv6 at all? Worked out once, like
    -- 'descExitsAnywhere'.
    descExits6 :: !Bool }

instance Show Descriptor where
  showsPrec _ d = cat (descRouterID d) ' ' (inet_htoa $ descListenAddr d) ' '
    (posixSecondsToUTCTime $ descPublished d) '\n'
    (L.foldl' (.) id (map (\p -> shows p . ('\n' :)) (descExitPolicy d)))
    (L.foldl' (.) id [ ("or-address [" ++) . (inet_htoa6 a ++) . ("]\n" ++)
                     | a <- descOrAddrs6 d ])
    (if descIPv6Policy d == rejectAllPorts then id
     else ("ipv6-policy " ++) . shows (descIPv6Policy d) . ('\n' :))

-- | Make a descriptor from its fields, working out 'descExitsAnywhere' from
-- the exit policy. That's done once per descriptor, so it may take more
-- work than a query may ('maxUndecidedRectsOnce'), and is exact for any
-- policy short of one built to defeat it.
mkDescriptor :: HostAddress -> POSIXTime -> RouterID -> ExitPolicy -> Descriptor
mkDescriptor addr time rid policy =
  Desc addr time rid policy (fromMaybe True anywhere) (isNothing anywhere)
       M.empty [] rejectAllPorts False
  where anywhere = exitPolicyAcceptsSomeBounded maxUndecidedRectsOnce
                                                [wholeRect] policy

-- | Give a descriptor IPv6 addresses (at most 'maxOrAddresses6' are kept)
-- and an IPv6 exit policy summary.
withIPv6 :: [HostAddress6] -> PortPolicy -> Descriptor -> Descriptor
withIPv6 addrs policy d =
  d { descOrAddrs6 = take maxOrAddresses6 (L.nub addrs)
    , descIPv6Policy = policy
    , descExits6 = portPolicyAcceptsSome policy }

-- | The most IPv6 addresses we keep for one router. A descriptor may have
-- any number of @or-address@ lines, but Tor uses, and the directory
-- authorities check, only the first IPv6 one. The others are whatever the
-- relay's operator cares to write there: listing them would let any operator
-- list other people's addresses.
maxOrAddresses6 :: Int
maxOrAddresses6 = 1

-- | Is this a global unicast address (in @2000::\/3@, all that's assigned)?
-- Not one that's unspecified, loopback, link-local, multicast,
-- IPv4-mapped and so on, which no exit traffic comes from.
isGlobalUnicast6 :: HostAddress6 -> Bool
isGlobalUnicast6 (a, _, _, _) = a .&. 0xe0000000 == 0x20000000

-- | The address in an IPv6 address and port, as in @or-address@ lines of
-- descriptors and \"a\" lines of the consensus: @[2001:db8::1]:9001@.
-- 'Nothing' for IPv4 ones and anything malformed.
parseORAddress6 :: ByteString -> Maybe HostAddress6
parseORAddress6 arg
  | Just ('[', rest) <- B.uncons arg
  , (a, rest') <- B.break (== ']') rest
  , B.pack "]:" `B.isPrefixOf` rest' = hush (inet_atoh6 a)
  | otherwise = Nothing

-- | Parse a router descriptor. Return the result or 'throwError' in the monad
-- if the format is invalid.
parseDescriptor :: MonadError ShowS m => Document -> m Descriptor
parseDescriptor items =
  prependError ("Failed parsing router descriptor: " ++) $ do
    address    <- parseRouter    =<< findArg (B.pack "router")      items
    time       <- parsePOSIXTime =<< findArg (B.pack "published")   items
    fp         <- parseRouterID  =<< findArg (B.pack "fingerprint") items
    exitPolicy <- parseExitPolicy . filter isRule $ items
    -- The IPv6 parts are optional, and a malformed line only loses itself:
    -- it would be wrong to drop the router's IPv4 address over it.
    -- Take the first IPv6 address before asking whether it's a usable one:
    -- if it isn't, the next is still one nobody has checked.
    let addrs6 = filter isGlobalUnicast6 . take 1 $
                   [ a | Item k (Just arg) _ <- items, k == B.pack "or-address"
                       , Just a <- [parseORAddress6 arg] ]
        policy6 = maybe rejectAllPorts id $
                    hush . parsePortPolicy =<< hush (findArg (B.pack "ipv6-policy") items)
    return $! withIPv6 addrs6 policy6 (mkDescriptor address time fp exitPolicy)
  where
    isRule = (\k -> k == (B.pack "accept") || k == B.pack("reject")) . iKey

    parseRouter router
      | _:address:_ <- B.splitWith isSpace router = inet_atoh address
      | otherwise = throwError $ cat "Malformed router item "
                                     (esc maxRouterLen router) '.'
      where maxRouterLen = 53

    parsePOSIXTime = liftM utcTimeToPOSIXSeconds . parseUTCTime . B.take 19

    parseRouterID = decodeBase16RouterID . B.filter (/= ' ')

-- | Parse a 'Document' containing multiple router descriptors.
parseDescriptors :: Document -> [Either ShowS Descriptor]
parseDescriptors = parseSubDocs (B.pack "router") parseDescriptor

--------------------------------------------------------------------------------
-- IPv6 exit policy summaries

-- | An exit policy summary, as in a descriptor's @ipv6-policy@ line: the
-- ports to which connections are accepted (or, for 'Reject', all ports but
-- these), on any address.
data PortPolicy = PortPolicy !RuleType ![(Port, Port)]
  deriving (Eq, Show)

-- | The summary of a router that doesn't exit to IPv6.
rejectAllPorts :: PortPolicy
rejectAllPorts = PortPolicy Accept []

-- | Parse a policy summary such as @accept 80,443,6660-6669@. Return the
-- result or 'throwError' in the monad if the format is invalid.
parsePortPolicy :: MonadError ShowS m => ByteString -> m PortPolicy
parsePortPolicy bs = case filter (not . B.null) (B.splitWith isSpace bs) of
  [kind, ports] -> do
    t <- if kind == B.pack "accept" then return Accept
         else if kind == B.pack "reject" then return Reject
         else throwError $ cat "Malformed policy summary " (esc 64 bs) '.'
    ranges <- mapM range (B.split ',' ports)
    return $! PortPolicy t ranges
  _ -> throwError $ cat "Malformed policy summary " (esc 64 bs) '.'
  where
    range r = case B.split '-' r of
      [p] -> do p' <- parsePort p; return (p', p')
      [b, e] -> do
        b' <- parsePort b
        e' <- parsePort e
        when (b' > e') $
          throwError $ cat "Malformed port range " (esc 16 r) '.'
        return (b', e')
      _ -> throwError $ cat "Malformed port range " (esc 16 r) '.'

-- | Does the summary accept connections to the port?
portPolicyAccepts :: PortPolicy -> Port -> Bool
portPolicyAccepts (PortPolicy t ranges) p =
  (t == Accept) == any (\(b, e) -> b <= p && p <= e) ranges

-- | Does the summary accept connections to some port (1 to 65535)?
portPolicyAcceptsSome :: PortPolicy -> Bool
portPolicyAcceptsSome (PortPolicy Accept ranges) =
  any (\(_, e) -> e >= Port 1) ranges
portPolicyAcceptsSome (PortPolicy Reject ranges) = go (1 :: Int) sorted
  where
    sorted = L.sort [ (fromIntegral (unPort b), fromIntegral (unPort e))
                    | (b, e) <- ranges ]
    -- Is some port from n up not covered by the remaining ranges?
    go n _ | n > 65535 = False
    go _ [] = True
    go n ((b, e):rest)
      | b > n     = True
      | otherwise = go (max n (e + 1)) rest

--------------------------------------------------------------------------------
-- Router status entries

-- | A router status entry.
data RouterStatus = RS
  { -- | This router's identifier.
    rsRouterID  :: !RouterID,
    -- | When this router's most recent descriptor was published.
    rsPublished :: !UTCTime,
    -- | Is this router running?
    rsIsRunning :: !Bool,
    -- | The IPv6 address the consensus lists for it (its first \"a\" line),
    -- if any. The directory authorities that have IPv6 connectivity connect
    -- to the address in the descriptor before voting for it.
    rsORAddr6   :: !(Maybe HostAddress6) }
  deriving Show

-- | Parse a router status entry. Return the result or 'throwError' in the
-- monad if the format is invalid.
--
-- Both forms of the \"r\" line are accepted: the one used by the control
-- port and the @ns@ consensus flavour,
--
-- > r nickname identity digest YYYY-MM-DD HH:MM:SS address orport dirport
--
-- and the one used by the @microdesc@ consensus flavour, which has no
-- descriptor digest:
--
-- > r nickname identity YYYY-MM-DD HH:MM:SS address orport dirport
--
-- An IPv6 address follows on an \"a\" line of its own:
--
-- > a [2001:db8::1]:9001
--
-- Since Tor 0.4.8 the publication time in consensus entries is a fixed
-- placeholder, so it must not be relied upon.
parseRouterStatus :: MonadError ShowS m => Document -> m RouterStatus
parseRouterStatus items = do
  (rid,published) <- prependError ("Failed parsing router status entry: " ++)
                                  (parseRouter =<< findArg (B.pack "r") items)
  return $! RS rid published (parseStatus . hush $ findArg (B.pack "s") items)
                           (listToMaybe [ a | Item k (Just arg) _ <- items
                                            , k == B.pack "a"
                                            , Just a <- [parseORAddress6 arg] ])
  where
    parseRouter router = case filter (not . B.null) $ B.splitWith isSpace router of
      [_, base64RouterID, _, date, time, _, _, _] -> go base64RouterID date time
      [_, base64RouterID, date, time, _, _, _]    -> go base64RouterID date time
      _ -> throwError $ cat "Malformed status " (esc maxStatusLen router) '.'
      where
        maxStatusLen = 160
        go base64RouterID date time = do
          rid <- decodeBase64RouterID base64RouterID
          published <- parseUTCTime $ B.unwords [date, time]
          return (rid, published)

    parseStatus = maybe False (elem (B.pack "Running") . B.splitWith isSpace)

-- | Parse a 'Document' containing multiple router status entries. Such a
-- document isn't the same as a network-status document as it doesn't contain
-- a preamble or a signature.
parseRouterStatuses :: Document -> [Either ShowS RouterStatus]
parseRouterStatuses = parseSubDocs (B.pack "r") parseRouterStatus

--------------------------------------------------------------------------------
-- Router identifiers

-- | A digest of a router's identity key.
newtype RouterID = RtrId { unRtrId :: ByteString }
  deriving (Eq, Ord)

instance Show RouterID where
  show = B.unpack . encodeBase16RouterID

-- | Decode a 'RouterID' encoded in base16. Return the result or 'throwError' in
-- the monad if the format is invalid.
decodeBase16RouterID :: MonadError ShowS m => ByteString -> m RouterID
decodeBase16RouterID bs = do
  unless (B.length bs == routerIDLen && B.all isHexDigit bs) $
    throwError $ cat "Failed hex-decoding router identifier "
                     (esc routerIDLen bs) '.'
  return $! RtrId . fst . W.unfoldrN 20 toBytes . B.unpack $ bs
  where
    toBytes (x:y:ys) = Just (fromBase16 x `shiftL` 4 .|. fromBase16 y, ys)
    toBytes _        = Nothing
    fromBase16 = fromIntegral . digitToInt
    routerIDLen = 40

-- | Decode a 'RouterID' encoded in base64 with trailing \'=\' signs removed.
-- Return the result or 'throwError' in the monad if the format is invalid.
decodeBase64RouterID :: MonadError ShowS m => ByteString -> m RouterID
decodeBase64RouterID bs = do
  unless (B.length bs == routerIDLen && B.all isBase64Char bs) $
    throwError $ cat "Failed base64-decoding router identifier "
                     (esc routerIDLen bs) '.'
  return $! RtrId . B.init . toBytes . split 4 $ bs
  where
    routerIDLen = 27
    toBytes = W.pack . concatMap (indicesToBytes . map base64Index . B.unpack)

    indicesToBytes is = map (fromIntegral . (0xff .&.) . shiftR buf) [16,8,0]
      where buf = L.foldl' (.|.) 0 $ zipWith shiftL is [18,12..]

    base64Index x
      | isAsciiUpper x = ord x - 65
      | isAsciiLower x = ord x - 71
      | isDigit x      = ord x + 4
    base64Index '+'    = 62
    base64Index '/'    = 63
    base64Index _      = error "base64Index: invalid base64 index"

    isBase64Char x = isAscii x && or [isAlpha x, isDigit x, x `elem` "+/"]

-- | Encode a 'RouterID' in base16.
encodeBase16RouterID :: RouterID -> ByteString
encodeBase16RouterID = encodeBase16 . unRtrId

--------------------------------------------------------------------------------
-- Exit policies

-- | An exit policy consisting of a sequence of rules.
type ExitPolicy = [Rule]

-- | An exit policy rule consisting of a 'RuleType' and an address\/mask and
-- port range pattern.
data Rule = Rule
  { -- | Whether an exit connection is allowed.
    ruleType      :: !RuleType,
    -- | The IPv4 address part of the pattern.
    ruleAddress   :: !HostAddress,
    -- | The IPv4 address mask part of the pattern.
    ruleMask      :: !HostAddress,
    -- | The first port in the pattern's port range.
    ruleBeginPort :: !Port,
    -- | The last port in the pattern's port range.
    ruleEndPort   :: !Port
  } deriving (Eq, Ord)

instance Show Rule where
  showsPrec _ p = cat (ruleType p) ' ' (inet_htoa $ ruleAddress p) '/'
    (inet_htoa $ ruleMask p) ':' (ruleBeginPort p) '-' (ruleEndPort p)

-- | Whether a rule allows an exit connection.
data RuleType
  = Accept -- ^ The rule accepts connections.
  | Reject -- ^ The rule rejects connections.
  deriving (Show, Eq, Ord)

-- | Parse an 'ExitPolicy' from a list of accept or reject items. Return the
-- result or 'throwError' in the monad if the format is invalid.
--
-- Only the IPv4 part of a policy is represented. Rules whose pattern is an
-- IPv6 address (@[...]@) or @*6@ can never match an IPv4 destination and are
-- dropped; @private@ is expanded to the networks Tor considers private.
parseExitPolicy :: MonadError ShowS m => [Item] -> m ExitPolicy
parseExitPolicy xs = do
  policy <- mapM (prependError ("Failed parsing exit rule: " ++) . parseRule) xs
  return $! concat policy
  where
    parseRule (Item key (Just arg) _)
      | (addrSpec',portSpec) <- B.spanEnd (/= ':') arg
      , Just (addrSpec,':') <- unsnoc addrSpec'
      , not (B.null portSpec) = do
        ruleType' <- parseRuleType key
        (beginPort,endPort) <- prependError
          (cat "Malformed port specifier " (esc maxPortLen portSpec) ": ")
          (parsePortSpec portSpec)
        nets <- prependError
          (cat "Malformed address specifier " (esc maxAddrLen addrSpec) ": ")
          (parseAddrSpec addrSpec)
        return [ Rule ruleType' address mask beginPort endPort
               | (address,mask) <- nets ]
    parseRule (Item key arg _) =
      throwError $ cat "Malformed exit rule " (esc maxRuleTypeLen key) ' '
                       (maybe id (esc maxRuleLen) arg) '.'

    parseRuleType key
      | key == (B.pack "accept") = return Accept
      | key == (B.pack "reject") = return Reject
      | otherwise = throwError $ cat "Invalid rule type "
                                     (esc maxRuleTypeLen key) '.'

    parseAddrSpec bs
      | bs == B.pack "*" || bs == B.pack "*4" = return [(0, 0)]
      | bs == B.pack "*6"                     = return []
      | B.pack "[" `B.isPrefixOf` bs          = return [] -- IPv6 pattern
      | B.map toLower bs == B.pack "private"  = return privateNetworks
      | [addr,mask] <- B.split '/' bs = do
        addr' <- inet_atoh addr
        mask' <- either (const $ bitsToMask =<< readInt mask) return
                        (inet_atoh mask)
        return [(addr' .&. mask', mask')]
      | otherwise = do
        addr <- inet_atoh bs
        return [(addr, 0xffffffff)]

    parsePortSpec bs
      | bs == (B.pack "*") = return (0, 65535)
      | [b,e] <- B.split '-' bs = do
        begin <- parsePort b
        end   <- parsePort e
        when (begin > end) $
          throwError $ cat "Begin port is greater then end port."
        return (begin, end)
      | otherwise = do
        port <- parsePort bs
        return (port, port)

    bitsToMask x
      | 0 <= x, x <= 32 = return $ 0xffffffff `shiftL` (32 - x)
      | otherwise = throwError $ cat "Prefix length " x " is out of range."

    maxRuleLen = maxAddrLen + 1 + maxPortLen
    maxRuleTypeLen = 6
    maxAddrLen = 64
    maxPortLen = 11

-- | The IPv4 networks Tor's @private@ address pattern expands to, as
-- (address, mask) pairs.
privateNetworks :: [(HostAddress, HostAddress)]
privateNetworks =
  [ (0x00000000, 0xff000000)   -- 0.0.0.0/8
  , (0xa9fe0000, 0xffff0000)   -- 169.254.0.0/16
  , (0x7f000000, 0xff000000)   -- 127.0.0.0/8
  , (0xc0a80000, 0xffff0000)   -- 192.168.0.0/16
  , (0x0a000000, 0xff000000)   -- 10.0.0.0/8
  , (0xac100000, 0xfff00000) ] -- 172.16.0.0/12

-- | Return whether the exit policy allows an exit connection to the given IPv4
-- address and port. The first matching rule determines the result. If no rule
-- matches, the address\/port are accepted.
exitPolicyAccepts :: HostAddress -> Port -> ExitPolicy -> Bool
{-# INLINE exitPolicyAccepts #-}
exitPolicyAccepts addr port exitPolicy
  | Reject:_ <- matchingRules = False
  | otherwise                 = True
  where
    matchingRules = map ruleType . filter matches $ exitPolicy
    matches r = addr .&. ruleMask r == ruleAddress r &&
                ruleBeginPort r <= port && port <= ruleEndPort r

-- | Is a netmask a prefix: some ones, then only zeroes?
isPrefixMask :: Word32 -> Bool
isPrefixMask m = complement m .&. (complement m + 1) == 0

-- | Does an exit policy accept a connection to at least one address\/port in
-- the given rectangles?
--
-- Tor applies the first rule matching a connection, and accepts the
-- connection if none matches. We track the part of the destination space not
-- yet decided by an earlier rule, as disjoint rectangles: an accept rule that
-- overlaps it means some destination is accepted; a reject rule removes its
-- rectangle from it.
--
-- Each reject rule can split every undecided rectangle in four, so a relay
-- could publish a policy (a grid of rules rejecting single ports and single
-- addresses) that makes the undecided part shatter into a number of pieces
-- that grows with the square of the number of rules, and the work with its
-- cube: a few seconds for a policy that fits in a descriptor. Should the
-- undecided part ever need more than 'maxUndecidedRects' rectangles, give up
-- and answer that some destination is accepted. That errs on the side of
-- listing the relay, which is the safe side for an exit list, and the
-- addresses so listed are the relay's own.
exitPolicyAcceptsSome :: [Rect] -> ExitPolicy -> Bool
exitPolicyAcceptsSome = exitPolicyAcceptsSome' maxUndecidedRects

-- | 'exitPolicyAcceptsSome', giving up past the given number of rectangles.
exitPolicyAcceptsSome' :: Int -> [Rect] -> ExitPolicy -> Bool
exitPolicyAcceptsSome' maxRects rects =
  fromMaybe True . exitPolicyAcceptsSomeBounded maxRects rects

-- | Does an exit policy accept a connection to at least one address\/port in
-- the given rectangles? 'Nothing' if we gave up, the undecided part of the
-- space needing more than the given number of rectangles.
exitPolicyAcceptsSomeBounded :: Int -> [Rect] -> ExitPolicy -> Maybe Bool
exitPolicyAcceptsSomeBounded maxRects = go
  where
    go [] _ = Just False
    go _ [] = Just True
    go undecided (r:rs)
      | ruleType r == Accept = if any (overlaps rect) undecided
                                 then Just True else go undecided rs
      -- A reject rule whose mask isn't a prefix (Tor allows only prefixes,
      -- but we may be handed anything) doesn't cover a rectangle, so we
      -- can't subtract one. Ignore the rule: that may count a policy as
      -- accepting where it doesn't, which lists the relay (the safe side),
      -- but never the other way round, which would hide an exit.
      | not (isPrefixMask (ruleMask r)) = go undecided rs
      | otherwise = boundedSubtract maxRects undecided >>= \u -> go u rs
      where
        rect = ruleRect r
        -- Subtract the rule's rectangle from every undecided rectangle,
        -- failing as soon as the result would be too large.
        boundedSubtract _ [] = Just []
        boundedSubtract n (u:us) =
          let pieces = subtractRect u rect
              n' = n - length pieces
          in if n' < 0 then Nothing
                       else (pieces ++) `fmap` boundedSubtract n' us

-- | The most rectangles 'exitPolicyAcceptsSome' keeps track of, answering a
-- query.
maxUndecidedRects :: Int
maxUndecidedRects = 256

-- | The most rectangles we keep track of working out 'descExitsAnywhere',
-- once per descriptor: enough for policies rejecting tens of separate
-- networks and hundreds of separate ports, and still well under a second
-- for the worst policy a descriptor can hold.
maxUndecidedRectsOnce :: Int
maxUndecidedRectsOnce = 8192

-- | A rectangle in (address, port) space; all bounds are inclusive.
data Rect = Rect !Word32 !Word32 !Int !Int
  deriving (Eq, Show)

-- | Every IPv4 address and port.
wholeRect :: Rect
wholeRect = Rect 0 0xffffffff 0 65535

ruleRect :: Rule -> Rect
ruleRect r = netRect (ruleAddress r) (ruleMask r)
                     (fromIntegral $ ruleBeginPort r)
                     (fromIntegral $ ruleEndPort r)

-- | The rectangle of a network and a port range. For a mask that isn't a
-- prefix, it's the smallest rectangle holding every address the network
-- matches (which also holds others).
netRect :: Word32 -> Word32 -> Int -> Int -> Rect
netRect addr mask = Rect lo (lo .|. complement mask)
  where lo = addr .&. mask

overlaps :: Rect -> Rect -> Bool
overlaps (Rect a1 a2 p1 p2) (Rect b1 b2 q1 q2) =
  a1 <= b2 && b1 <= a2 && p1 <= q2 && q1 <= p2

-- | The part of the first rectangle not covered by the second, as at most
-- four disjoint rectangles.
subtractRect :: Rect -> Rect -> [Rect]
subtractRect r@(Rect a1 a2 p1 p2) s@(Rect b1 b2 q1 q2)
  | not (overlaps r s) = [r]
  | otherwise = concat
      [ [Rect a1 (b1 - 1) p1 p2 | b1 > a1]
      , [Rect (b2 + 1) a2 p1 p2 | b2 < a2]
      , [Rect lo hi p1 (q1 - 1) | q1 > p1]
      , [Rect lo hi (q2 + 1) p2 | q2 < p2] ]
  where lo = max a1 b1
        hi = min a2 b2
