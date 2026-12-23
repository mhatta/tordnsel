-----------------------------------------------------------------------------
-- |
-- Module      : TorDNSEL.ExitTest.Tests
-- License     : Public domain (see LICENSE)
--
-- Tests for the exit test server.
--
-----------------------------------------------------------------------------

-- #hide
module TorDNSEL.ExitTest.Tests (tests) where

import Control.Concurrent.QSemN (newQSemN, waitQSemN, signalQSemN)
import System.Timeout (timeout)
import Test.HUnit (Test(..), (@=?))

import TorDNSEL.ExitTest.Server.Internals (changeHandlerLimit)

tests :: Test
tests = TestList [TestCase lowerLimit]

-- | Lowering the concurrent client limit by reconfiguring admits fewer
-- handlers, also while more than the new limit are running.
lowerLimit :: IO ()
lowerLimit = do
  let try1 sem = maybe False (const True) <$> timeout 100000 (waitQSemN sem 1)
  -- a limit of 4 lowered to 2: two more handlers, then none
  s1 <- newQSemN 4
  changeHandlerLimit s1 (-2)
  admitted <- mapM (const $ try1 s1) [1 .. 4 :: Int]
  [True, True, False, False] @=? admitted
  -- a limit of 2 with two running, lowered to 1: the first to finish
  -- doesn't make room; the second does
  s2 <- newQSemN 2
  waitQSemN s2 1 >> waitQSemN s2 1
  changeHandlerLimit s2 (-1)
  signalQSemN s2 1
  r1 <- try1 s2
  signalQSemN s2 1
  r2 <- try1 s2
  (False, True) @=? (r1, r2)
  -- raising it admits more
  s3 <- newQSemN 1
  waitQSemN s3 1
  changeHandlerLimit s3 1
  r3 <- try1 s3
  True @=? r3
