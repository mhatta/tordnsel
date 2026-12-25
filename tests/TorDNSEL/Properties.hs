{-# OPTIONS_GHC -Wno-orphans #-}
-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.Properties
-- License     : Public domain (see LICENSE)
--
-- QuickCheck properties of the parts of TorDNSEL that read untrusted input:
-- the DNS decoder (fed by anyone who can send us a packet), the SOCKS and
-- control port parsers, and the UDP rate limiter.
--
-- Each property runs as one HUnit test case, so that the test suite keeps a
-- single runner.
--
-----------------------------------------------------------------------------

-- #hide
module TorDNSEL.Properties (tests) where

import qualified Control.Exception as E
import Control.Monad (replicateM)
import qualified Data.ByteString as B
import qualified Data.ByteString.Char8 as BC
import qualified Data.List as L
import qualified Data.Bits as Bits
import Network.Socket (SockAddr(..))
import Test.HUnit (Test(..), assertFailure)
import Test.QuickCheck

import TorDNSEL.DNS.Internals
import TorDNSEL.RateLimit (RateDecision(..), rateLimit, emptyRateLimiter)
import TorDNSEL.Socks.Internals
  (Result(Granted), decodeReplyHead, encodeRequest)
import TorDNSEL.TorControl.Internals (parseAuthChallenge)
import TorDNSEL.ExitTest.Request (getRequest)
import TorDNSEL.Web.Internals (parseRequest)
import Network.Socket
  (socketPair, Family(AF_UNIX), SocketType(Stream), socketToHandle)
import System.IO (IOMode(ReadWriteMode), hClose)
import TorDNSEL.Util (Port(..), htonl)
import TorDNSEL.Directory.Internals
  ( Rule(..), RuleType(..), ExitPolicy, exitPolicyAccepts
  , exitPolicyAcceptsSome', wholeRect )
import TorDNSEL.ExitList (AddrPortPattern(..), patternRect)
import Network.Socket (HostAddress)

tests :: Test
tests = TestList
  [ prop "decoding arbitrary bytes doesn't crash" decodeTotal
  , prop "decoding damaged messages doesn't crash" decodeDamaged
  , prop "decode . encode == id" roundTrip
  , prop "re-encoding a decoded message loses nothing" reencode
  , prop "EDNS options: round trip, and total" ednsOptionsProp
  , prop "client subnet option: round trip, and total" clientSubnetProp
  , prop "SOCKS replies: parsing is right, and total" socks
  , prop "AUTHCHALLENGE replies: parsing is total" authChallenge
  , prop "HTTP requests: parsing is total" httpRequests
  , prop "exit test requests: reading them doesn't crash" exitTestRequests
  , prop "the rate limiter allows at most rate*(1+t) queries" rateBound
  , prop "a policy accepts somewhere iff some destination is accepted"
         policyAnywhere
  , prop "a policy accepts within patterns iff some destination there is"
         policyWithin
  , prop "with any masks, a policy accepting somewhere is never missed"
         policyAnyMasks ]

-- | Turn a property into a test case.
prop :: Testable p => String -> p -> Test
prop name p = TestLabel name . TestCase $ do
  r <- quickCheckWithResult stdArgs { maxSuccess = 500, chatty = False } p
  case r of
    Success {} -> return ()
    _          -> assertFailure (name ++ ":\n" ++ output r)

-- | Evaluate a value to WHNF, failing the property if that throws.
noException :: a -> Property
noException x = ioProperty $ do
  r <- E.try (E.evaluate x)
  return $ case r of
    Left (e :: E.SomeException) -> counterexample (show e) False
    Right _                     -> property True

--------------------------------------------------------------------------------
-- DNS

decodeTotal :: Property
decodeTotal = forAll bytes $ \bs ->
  noException (decodeMessage (Packet bs))
  where
    -- Mostly short strings, with headers that claim records.
    bytes = oneof [ B.pack <$> arbitrary
                  , B.append header . B.pack <$> arbitrary ]
    header = B.pack [0,1, 0,0, 0,1, 0,2, 0,1, 0,1]

-- | Valid messages with bytes changed, inserted or cut off: the decoder may
-- reject them, but must not crash.
decodeDamaged :: Property
decodeDamaged = forAll damagedMessage $ \bs ->
  noException (decodeMessage (Packet bs))

-- | An encoded message, damaged.
damagedMessage :: Gen B.ByteString
damagedMessage = do
  msg <- arbitrary
  damage (unPacket $ encodeMessage msg)
  where
    damage bs = oneof
      [ do i <- choose (0, B.length bs - 1)
           w <- arbitrary
           return $ B.concat [B.take i bs, B.singleton w, B.drop (i + 1) bs]
      , do i <- choose (0, B.length bs)
           return (B.take i bs)
      , do i <- choose (0, B.length bs)
           ws <- listOf1 arbitrary
           return $ B.concat [B.take i bs, B.pack ws, B.drop i bs]
      -- a compression pointer somewhere
      , do i <- choose (12, max 12 (B.length bs - 2))
           p <- choose (0, 0x3fff :: Int)
           let ptr = B.pack [0xc0 + fromIntegral (p `div` 256), fromIntegral p]
           return $ B.concat [B.take i bs, ptr, B.drop (i + 2) bs] ]

roundTrip :: Message -> Property
roundTrip msg =
  let pkt = encodeMessage msg
  in counterexample (show pkt) $ decodeMessage pkt === Just msg

-- | Whatever the decoder accepts, it can read back from our encoding of it:
-- nothing it produces is something we can't send.
reencode :: Property
reencode = forAll damagedMessage $ \bs ->
  case decodeMessage (Packet bs) of
    Nothing  -> property True
    Just msg -> decodeMessage (encodeMessage msg) === Just msg

instance Arbitrary Message where
  arbitrary = do
    q <- arbitrary
    Message <$> arbitrary <*> arbitrary <*> opCode <*> arbitrary
            <*> arbitrary <*> arbitrary <*> arbitrary <*> arbitrary
            <*> arbitrary <*> rCode <*> pure q
            <*> records q <*> records q <*> records q
    where
      opCode = elements [StandardQuery, InverseQuery, ServerStatusRequest]
               `orElse` (UnknownOpCode <$> choose (3, 15))
      rCode = elements [NoError, FormatError, ServerFailure, NXDomain
                       , NotImplemented, Refused]
              `orElse` (UnknownRCode <$> choose (6, 15))
      -- Records are often about the question's name, so that name
      -- compression has something to do.
      records q = do
        n <- choose (0, 3)
        replicateM n $ do
          rr <- arbitrary
          sameName <- arbitrary
          return $ if sameName then rr { rrName = qName q } else rr

instance Arbitrary Question where
  arbitrary = Question <$> arbitrary <*> arbitrary <*> arbitrary

instance Arbitrary ResourceRecord where
  arbitrary = oneof
    [ A <$> arbitrary <*> arbitrary <*> arbitrary
    , NS <$> arbitrary <*> arbitrary <*> arbitrary
    , SOA <$> arbitrary <*> arbitrary <*> arbitrary <*> arbitrary
          <*> arbitrary <*> arbitrary <*> arbitrary <*> arbitrary
          <*> arbitrary
    , TXT <$> arbitrary <*> arbitrary <*> strings
    , do (t, c) <- ((,) <$> arbitrary <*> arbitrary) `suchThat` unsupported
         UnsupportedResourceRecord <$> arbitrary <*> arbitrary <*> pure t
           <*> pure c <*> (B.pack <$> resize 64 (listOf arbitrary)) ]
    where
      -- A few character strings of up to 255 bytes, the most there can be.
      strings = do
        n <- choose (0, 3)
        replicateM n $ B.pack <$> (vector =<< choose (0, 255))
      -- Records we decode as A, NS, SOA or TXT can't be unsupported.
      unsupported (t, c) = not (c == IN && t `elem` [TA, TNS, TSOA, TTXT])

instance Arbitrary DomainName where
  arbitrary = do
    n <- choose (0, 5)
    DomainName <$> replicateM n arbitrary

instance Arbitrary Label where
  -- Labels from a small alphabet, so that names share suffixes and get
  -- compressed. At most 49 bytes, so that five of them fit in a name.
  arbitrary = do
    len <- frequency [(9, choose (1, 8)), (1, choose (1, 49))]
    Label . BC.pack <$> replicateM len (elements "abc-0")

instance Arbitrary Type where
  arbitrary = elements [TA, TNS, TSOA, TTXT, TOPT, TAny]
              `orElse` (UnsupportedType <$> arbitrary `suchThat`
                          (`notElem` [1, 2, 6, 16, 41, 255]))

instance Arbitrary Class where
  arbitrary = elements [IN, AnyClass]
              `orElse` (UnsupportedClass <$> arbitrary `suchThat`
                          (`notElem` [1, 255]))

orElse :: Gen a -> Gen a -> Gen a
orElse a b = frequency [(3, a), (1, b)]

ednsOptionsProp :: Property
ednsOptionsProp = valid .&&. total
  where
    valid = forAll (listOf ((,) <$> arbitrary <*> (B.pack <$> resize 40 (listOf arbitrary)))) $
      \opts -> parseEDNSOptions (renderEDNSOptions opts) === Just opts
    total = forAll (B.pack <$> arbitrary) $ \bs ->
      noException (maybe () (const ()) (parseEDNSOptions bs))

clientSubnetProp :: Property
clientSubnetProp = valid .&&. total
  where
    -- a valid IPv4 or IPv6 subnet: the right number of address bytes, and
    -- no bits beyond the prefix
    valid = forAll genSubnet $ \cs ->
      parseClientSubnet (renderClientSubnet cs) === Just cs
    genSubnet = do
      (family, maxBits) <- elements [(1, 32), (2, 128 :: Int)]
      source <- choose (0, maxBits)
      bytes <- vector ((source + 7) `div` 8)
      let bytes' | source `mod` 8 == 0 || null bytes = bytes
                 | otherwise = init bytes ++
                     [last bytes Bits..&. (0xff `Bits.shiftL` (8 - source `mod` 8))]
      return $ ClientSubnet family (fromIntegral source) 0 (B.pack bytes')
    total = forAll (B.pack <$> arbitrary) $ \bs ->
      noException (maybe () (const ()) (parseClientSubnet bs))

--------------------------------------------------------------------------------
-- SOCKS and the control port

socks :: Property
socks = valid .&&. total .&&. request
  where
    valid = forAll ((,) <$> arbitrary <*> elements [1, 3, 4]) $
      \(code, addrType) -> forAll arbitrary $ \first ->
        let reply = decodeReplyHead (B.pack [5, code, 0, addrType, first])
            -- what's left of the address, and two bytes of port
            left = case addrType of
              1 -> 5
              4 -> 17
              _ -> fromIntegral first + 2
        in (fmap snd reply === Just left) .&&.
           (fmap ((== Granted) . fst) reply === Just (code == 0))
    total = forAll (B.pack <$> arbitrary) $ noException . decodeReplyHead
    request = forAll (choose (0, 300)) $ \n -> forAll arbitrary $ \p ->
      let host = BC.replicate n 'x'
      in encodeRequest host (Port p) ===
           if n < 1 || n > 255 then Nothing
           else Just $ B.concat [ B.pack [5, 1, 0, 3, fromIntegral n], host
                                , B.pack (be16 p) ]
    be16 x = map fromIntegral [x `div` 256, x `mod` 256]

authChallenge :: Property
authChallenge = forAll text $ \t ->
  noException (either (const ()) (const ()) (parseAuthChallenge t))
  where
    text = BC.pack <$> oneof
      [ arbitrary
      , (\a b -> "AUTHCHALLENGE SERVERHASH=" ++ a ++ " SERVERNONCE=" ++ b)
          <$> hex <*> hex ]
    hex = listOf (elements "0123456789abcdefABCDEFxyz")

-- | Lines that look a bit like HTTP: a request line, header-ish lines (with
-- and without colons) and some body.
httpish :: Gen B.ByteString
httpish = do
  reqLine <- elements [ "POST / HTTP/1.0", "POST / HTTP/1.1", "GET / HTTP/1.1"
                      , "GET /api/v1/ip-port?ip=1.2.3.4&port=80&dest=5.6.7.8 HTTP/1.1"
                      , "GET /%zz HTTP/1.0", "" ]
  hs <- listOf $ oneof
    [ elements [ "Content-Type: application/octet-stream", "Content-Length: 32"
               , "Content-Length", "content-type", "Content-Length: x", ":"
               , "Host: example.com" ]
    , BC.unpack . B.pack <$> listOf arbitrary ]
  body <- B.pack <$> resize 64 (listOf arbitrary)
  let crlf = "\r\n"
  return $ B.concat [ BC.pack (reqLine ++ crlf ++ concatMap (++ crlf) hs ++ crlf)
                    , body ]

httpRequests :: Property
httpRequests = forAll (oneof [httpish, B.pack <$> arbitrary]) $ \bs ->
  noException (maybe () (const ()) (parseRequest bs))

-- | 'getRequest' reads from anyone who connects to an exit test listener.
exitTestRequests :: Property
exitTestRequests = forAll httpish $ \bs -> ioProperty $ do
  (a, b) <- socketPair AF_UNIX Stream 0
  ha <- socketToHandle a ReadWriteMode
  hb <- socketToHandle b ReadWriteMode
  B.hPut hb bs >> hClose hb
  r <- E.try (getRequest ha >>= E.evaluate)
  hClose ha
  return $ case r of
    Left (e :: E.SomeException)
      | Just (_ :: E.IOException) <- E.fromException e -> property True
      | otherwise -> counterexample (show e) False
    Right _ -> property True

--------------------------------------------------------------------------------
-- Rate limiting

-- | Whatever the timing of the queries from one network, no more than
-- @rate@ (the burst) plus @rate@ per elapsed second are allowed.
rateBound :: Property
rateBound =
  forAll (choose (1, 20)) $ \rate ->
  forAll (listOf (choose (0, 300 :: Int))) $ \gaps ->
    let times = scanl1 (+) (map (\ms -> fromIntegral ms / 1000) gaps)
        src = SockAddrInet 4000 (htonl 0xc0000201)
        step (rl, allowed) t =
          let (d, rl') = rateLimit rate (1000 + t) src rl
          in (rl', if d == Allow then allowed + 1 else allowed)
        (_, n) = L.foldl' step (emptyRateLimiter, 0 :: Int) times
        elapsed = if null times then 0 else last times - head times
        bound = fromIntegral rate * (1 + realToFrac elapsed) :: Double
    in counterexample (show (n, bound)) $ fromIntegral n <= bound + 1e-9


--------------------------------------------------------------------------------
-- Exit policies

-- | Small policies whose rules overlap a lot: networks near a few addresses,
-- port ranges among the first few ports or all of them.
smallPolicy :: Gen ExitPolicy
smallPolicy = do
  n <- choose (0, 8)
  rules <- replicateM n rule
  end <- elements [[], [Rule Accept 0 0 0 65535], [Rule Reject 0 0 0 65535]]
  return (rules ++ end)
  where
    rule = do
      typ <- elements [Accept, Reject]
      (addr, mask) <- net
      (b, e) <- ports
      return (Rule typ addr mask b e)

net :: Gen (HostAddress, HostAddress)
net = do
  base <- elements [0, 0x0a000000, 0x0a000004, 0x7f000001, 0xffffffff]
  off <- choose (0, 7)
  bits <- elements [0, 8, 24, 29, 30, 31, 32]
  let mask = if bits == 0 then 0 else 0xffffffff `Bits.shiftL` (32 - bits)
  return ((base + off) Bits..&. mask, mask)

ports :: Gen (Port, Port)
ports = oneof [ return (0, 65535)
              , do b <- choose (0, 6)
                   e <- choose (b, 7)
                   return (Port b, Port e) ]

-- | Addresses and ports at which the answer of a policy can change: the
-- edges of every rule's network and port range, and just past them.
-- Checking every combination of these is checking every destination.
candidates :: [(HostAddress, HostAddress, Port, Port)] -> [(HostAddress, Port)]
candidates boxes = [ (a, p) | a <- edges addrs, p <- edges portList ]
  where
    addrs = concat [ [lo, hi] | (lo, hi, _, _) <- boxes ] ++ [0, maxBound]
    portList = concat [ [b, e] | (_, _, b, e) <- boxes ] ++ [0, 65535]
    edges :: (Bounded a, Num a, Ord a) => [a] -> [a]
    edges xs = L.nub $ concat [ [x] ++ [x - 1 | x > minBound]
                                    ++ [x + 1 | x < maxBound] | x <- xs ]

ruleBox :: Rule -> (HostAddress, HostAddress, Port, Port)
ruleBox r = ( ruleAddress r, ruleAddress r Bits..|. Bits.complement (ruleMask r)
            , ruleBeginPort r, ruleEndPort r )

policyAnywhere :: Property
policyAnywhere = forAll smallPolicy $ \p ->
  let exact = any (\(a, pt) -> exitPolicyAccepts a pt p)
                  (candidates (map ruleBox p))
  in counterexample (show p) $
       exitPolicyAcceptsSome' maxBound [wholeRect] p === exact

policyWithin :: Property
policyWithin = forAll smallPolicy $ \p -> forAll (listOf1 pattern) $ \pats ->
  let patBoxes = [ ( patAddress q
                   , patAddress q Bits..|. Bits.complement (patMask q)
                   , patBeginPort q, patEndPort q ) | q <- pats ]
      inPats (a, pt) = or [ lo <= a && a <= hi && b <= pt && pt <= e
                          | (lo, hi, b, e) <- patBoxes ]
      exact = any (\(a, pt) -> inPats (a, pt) && exitPolicyAccepts a pt p)
                  (candidates (map ruleBox p ++ patBoxes))
  in counterexample (show (p, pats)) $
       exitPolicyAcceptsSome' maxBound (map patternRect pats) p === exact
  where
    pattern = do
      (addr, mask) <- net
      (b, e) <- ports
      return (AddrPortPattern addr mask b e)

-- | Masks that aren't prefixes (which Tor doesn't allow, but we may be
-- handed) can make us count a policy as accepting where it doesn't; never the
-- other way round.
policyAnyMasks :: Property
policyAnyMasks = forAll (listOf1 rule) $ \p ->
  let exact = any (\(a, pt) -> exitPolicyAccepts a pt p)
                  (candidatesAnyMask p)
  in counterexample (show p) $
       exact ==> exitPolicyAcceptsSome' maxBound [wholeRect] p
  where
    rule = do
      typ <- elements [Accept, Reject]
      mask <- elements [0, 0xffffffff, 0xffffff00, 1, 2, 0xff00ff00, 0x80000001]
      addr <- (Bits..&. mask) <$> elements [0, 1, 2, 3, 0x0a000001, 0xffffffff]
      (b, e) <- ports
      return (Rule typ addr mask b e)
    -- With masks that aren't prefixes, a rule's matches aren't an interval,
    -- so check every address made of the bits the rules care about.
    candidatesAnyMask p =
      [ (a, pt) | a <- L.nub ([0, 1, 2, 3, 0x0a000001, maxBound] ++
                              [ ruleAddress r | r <- p ] ++
                              [ ruleAddress r Bits..|. Bits.complement (ruleMask r)
                              | r <- p ])
                , pt <- [0 .. 8] ++ [65535] ]
