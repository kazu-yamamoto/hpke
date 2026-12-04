{-# LANGUAGE OverloadedStrings #-}

module MLKEM768X25519Spec where

import Control.Monad (forM_)
import Crypto.Error (CryptoError (..), CryptoFailable (..))
import Data.Aeson (FromJSON (..), eitherDecodeStrict, withObject, (.:))
import Data.Aeson.Types (Parser)
import Data.Bits (complementBit, (.|.))
import qualified Data.ByteArray as BA
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import qualified Data.ByteString.Base16 as B16
import qualified Data.ByteString.Char8 as C8
import Data.Proxy (Proxy (..))
import Test.Hspec
import Test.Hspec.QuickCheck (prop)
import Test.QuickCheck

import Crypto.HPKE
import Crypto.HPKE.MLKEM768X25519

kem :: Proxy MLKEM768_X25519
kem = Proxy

----------------------------------------------------------------

-- | X-Wing test vector from draft-connolly-cfrg-xwing-kem.
data XWingVector = XWingVector
    { xwvSeed :: !ByteString
    , xwvEseed :: !ByteString
    , xwvPk :: !ByteString
    , xwvCt :: !ByteString
    , xwvSs :: !ByteString
    }

instance FromJSON XWingVector where
    parseJSON = withObject "XWingVector" $ \o ->
        XWingVector
            <$> (hexField =<< o .: "seed")
            <*> (hexField =<< o .: "eseed")
            <*> (hexField =<< o .: "pk")
            <*> (hexField =<< o .: "ct")
            <*> (hexField =<< o .: "ss")

hexField :: String -> Parser ByteString
hexField = either fail return . B16.decode . C8.pack

loadXWingVectors :: IO [XWingVector]
loadXWingVectors =
    either fail return . eitherDecodeStrict =<< BS.readFile "test/vectors/xwing.json"

----------------------------------------------------------------

spec :: Spec
spec = do
    xwing <- runIO loadXWingVectors

    describe "MLKEM768-X25519 against the X-Wing vectors" $ do
        it "has all three vectors" $ length xwing `shouldBe` 3
        forM_ (zip [1 :: Int ..] xwing) $ \(i, v) -> do
            it ("vector " ++ show i ++ ": the public key") $
                toEncapsulationKey kem (EncodedSecretKey (xwvSeed v))
                    `shouldBe` Right (EncodedPublicKey (xwvPk v))
            it ("vector " ++ show i ++ ": encapsulation") $
                case encapsulateWith kem (EncodedPublicKey (xwvPk v)) (EncodedSecretKey (xwvEseed v)) of
                    CryptoFailed e -> expectationFailure (show e)
                    CryptoPassed (EncodedPublicKey ct, ss) -> do
                        ct `shouldBe` xwvCt v
                        ssBytes ss `shouldBe` xwvSs v
            it ("vector " ++ show i ++ ": decapsulation") $
                decap' (xwvSeed v) (xwvCt v) `shouldBe` Right (xwvSs v)

    describe "MLKEM768-X25519 properties" $ do
        prop "decapsulation recovers the encapsulated secret" $
            forAll (genBytes 32) $ \seed -> forAll (genBytes 64) $ \coins ->
                let (ct, ss) = encap' seed coins
                 in decap' seed ct === Right (ssBytes ss)

        -- One flipped bit lands on a low-order point with negligible probability.
        prop "a changed X25519 ciphertext decapsulates to another secret" $
            forAll (genBytes 32) $ \seed -> forAll (genBytes 64) $ \coins ->
                forAll (choose (1088 * 8, 1120 * 8 - 1)) $ \bit ->
                    let (ct, ss) = encap' seed coins
                     in case decap' seed (flipBit bit ct) of
                            Right ss' -> ss' =/= ssBytes ss
                            Left e -> counterexample e False

        -- X25519 ignores the top bit, so only the bytes the combiner hashes
        -- tell the two keys apart.
        prop "hashes the recipient's X25519 key as received" $
            forAll (genBytes 32) $ \seed -> forAll (genBytes 64) $ \coins ->
                let pk = publicKey seed
                    run k = encapsulateWith kem (EncodedPublicKey k) (EncodedSecretKey coins)
                 in case (run pk, run (flipBit (1216 * 8 - 1) pk)) of
                        (CryptoPassed (ct, ss), CryptoPassed (ct', ss')) ->
                            ct === ct' .&&. ssBytes ss =/= ssBytes ss'
                        _ -> counterexample "encapsulation failed" False

        it "refuses an ML-KEM coefficient of q or more (FIPS 203 7.2)" $ do
            -- Coefficient 0 of ek_M is byte 0 and the low nibble of byte 1.
            -- Setting all 12 bits makes it 4095, past q = 3329.
            let pk = publicKey (BS.replicate 32 0)
                bad = BS.pack [0xff, BS.index pk 1 .|. 0x0f] <> BS.drop 2 pk
            case encapsulateWith kem (EncodedPublicKey bad) (EncodedSecretKey (BS.replicate 64 0)) of
                CryptoFailed CryptoError_PointFormatInvalid -> return ()
                r -> expectationFailure $ "not refused as a bad key: " ++ show (fmap (const ()) r)

    describe "MLKEM768-X25519 refuses wrong lengths" $ do
        prop "secret key" $
            forAll (genWrongLength 32) $ \n -> forAll (genBytes n) $ \sk -> forAll (genBytes 1120) $ \ct ->
                isLeft (toEncapsulationKey kem (EncodedSecretKey sk))
                    .&&. isFailed (decapsulate kem (EncodedSecretKey sk) (EncodedPublicKey ct))
        prop "public key" $
            forAll (genWrongLength 1216) $ \n -> forAll (genBytes n) $ \pk -> forAll (genBytes 64) $ \coins ->
                isFailed (encapsulateWith kem (EncodedPublicKey pk) (EncodedSecretKey coins))
        prop "ciphertext" $
            forAll (genBytes 32) $ \seed -> forAll (genWrongLength 1120) $ \n -> forAll (genBytes n) $ \ct ->
                isFailed (decapsulate kem (EncodedSecretKey seed) (EncodedPublicKey ct))
        prop "coins" $
            forAll (genBytes 32) $ \seed -> forAll (genWrongLength 64) $ \n -> forAll (genBytes n) $ \coins ->
                isFailed (encapsulateWith kem (EncodedPublicKey (publicKey seed)) (EncodedSecretKey coins))

    describe "MLKEM768-X25519 refuses an all-zero X25519 secret" $ do
        prop "in a ciphertext" $
            forAll (genBytes 32) $ \seed -> forAll (genBytes 64) $ \coins ->
                let (ct, _) = encap' seed coins
                 in conjoin $
                        flip map lowOrderPoints $ \p ->
                            counterexample (show p) $
                                isZeroSecret (decapsulate kem (EncodedSecretKey seed) (EncodedPublicKey (BS.take 1088 ct <> p)))
        prop "in a public key" $
            forAll (genBytes 32) $ \seed -> forAll (genBytes 64) $ \coins ->
                conjoin $
                    flip map lowOrderPoints $ \p ->
                        counterexample (show p) $
                            isZeroSecret (encapsulateWith kem (EncodedPublicKey (BS.take 1184 (publicKey seed) <> p)) (EncodedSecretKey coins))

----------------------------------------------------------------

-- | X25519 encodings whose product with any clamped scalar is zero.
--
-- These are the seven of libsodium's @has_small_order@, each with the top
-- bit clear and set.  X25519 ignores the top bit.
lowOrderPoints :: [ByteString]
lowOrderPoints = concatMap withTopBit points
  where
    withTopBit p = [p, BS.init p <> BS.singleton (BS.last p .|. 0x80)]
    points =
        map
            hex
            [ "0000000000000000000000000000000000000000000000000000000000000000"
            , "0100000000000000000000000000000000000000000000000000000000000000"
            , "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"
            , "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"
            , "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
            , "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
            , "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
            ]

----------------------------------------------------------------

publicKey :: ByteString -> ByteString
publicKey seed = case toEncapsulationKey kem (EncodedSecretKey seed) of
    Right (EncodedPublicKey pk) -> pk
    Left e -> error (show e)

encap' :: ByteString -> ByteString -> (ByteString, SharedSecret)
encap' seed coins =
    case encapsulateWith kem (EncodedPublicKey (publicKey seed)) (EncodedSecretKey coins) of
        CryptoPassed (EncodedPublicKey ct, ss) -> (ct, ss)
        CryptoFailed e -> error (show e)

decap' :: ByteString -> ByteString -> Either String ByteString
decap' seed ct = case decapsulate kem (EncodedSecretKey seed) (EncodedPublicKey ct) of
    CryptoPassed ss -> Right (ssBytes ss)
    CryptoFailed e -> Left (show e)

ssBytes :: SharedSecret -> ByteString
ssBytes (SharedSecret s) = BA.convert s

flipBit :: Int -> ByteString -> ByteString
flipBit n bs = BS.take i bs <> BS.singleton (complementBit (BS.index bs i) (n `mod` 8)) <> BS.drop (i + 1) bs
  where
    i = n `div` 8

genBytes :: Int -> Gen ByteString
genBytes n = BS.pack <$> vectorOf n arbitrary

genWrongLength :: Int -> Gen Int
genWrongLength n = choose (0, 2 * n + 64) `suchThat` (/= n)

-- | Whether a KEM call failed on an all-zero X25519 secret.
--
-- Length and parse failures come back as 'CryptoError_PointFormatInvalid',
-- so this tells the zero check apart from them.
isZeroSecret :: CryptoFailable a -> Bool
isZeroSecret (CryptoFailed CryptoError_ScalarMultiplicationInvalid) = True
isZeroSecret _ = False

isFailed :: CryptoFailable a -> Bool
isFailed (CryptoFailed _) = True
isFailed (CryptoPassed _) = False

isLeft :: Either a b -> Bool
isLeft = either (const True) (const False)

hex :: ByteString -> ByteString
hex h = case B16.decode h of
    Right b -> b
    Left e -> error e
