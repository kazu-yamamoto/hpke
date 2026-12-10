{-# LANGUAGE DataKinds #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE TypeFamilies #-}

-- | MLKEM768-X25519 as an instance of @crypton@'s 'KEM' class.
--
-- This is the hybrid of draft-ietf-hpke-pq-05, KEM ID @0x647a@ (i.e. X-Wing,
-- draft-connolly-cfrg-xwing-kem-11).  ML-KEM-768 and X25519 each produce a
-- secret, and SHA3-256 over both secrets, the X25519 ciphertext, the
-- recipient's X25519 public key and a fixed label gives the shared secret.
--
-- The secret key is the 32-byte seed the draft serializes.  It is expanded
-- with SHAKE256 into an ML-KEM-768 key-generation seed and an X25519 secret
-- key on every use.  The coins 'encapsulateWith' takes are 64 bytes: the
-- ML-KEM-768 randomness @m@, then the X25519 ephemeral secret key.
--
-- One thing here goes beyond X-Wing.  An X25519 secret that comes out
-- all-zero is refused, on both sides, as RFC 9180 section 7.1.4 requires of
-- X25519.  X-Wing never fails there.  Only a low-order point can cause it,
-- and no honest party sends one.
--
-- There is no authenticated mode.  draft-ietf-hpke-pq-05 section 7.2 says this
-- KEM has none, so 'authEncapWith' and 'authDecap' keep the class defaults,
-- which refuse.
module Crypto.HPKE.MLKEM768X25519 (
    -- * The suite
    MLKEM768_X25519,

    -- * The classes it implements
    KEM (..),
    HPKEKEM (..),
    SharedSecret (..),
) where

import Crypto.ECC (
    Curve_X25519,
    EllipticCurve (..),
    EllipticCurveDH (..),
 )
import Crypto.Hash (Digest, SHA3_256, SHAKE256, hash)
import Crypto.KEM (KEM (..))
import qualified Crypto.PubKey.MLKEM as MLKEM
import Crypto.Random (MonadRandom (..))
import Data.ByteArray (ScrubbedBytes)
import qualified Data.ByteArray as BA
import qualified Data.ByteString as BS

import Crypto.HPKE.Error
import Crypto.HPKE.KEM
import Crypto.HPKE.Types

----------------------------------------------------------------

-- | MLKEM768-X25519 hybrid KEM of draft-ietf-hpke-pq-05 (i.e. X-Wing).
data MLKEM768_X25519

----------------------------------------------------------------

-- Sizes from draft-ietf-hpke-pq-05 section 8.2, and their parts.

nPk, nSk, nEnc, nCoins :: Int
nPk = 1216
nSk = 32
nEnc = 1120
nCoins = 64

mlkemPkSize, mlkemCtSize, mlkemCoinsSize :: Int
mlkemPkSize = 1184
mlkemCtSize = 1088
mlkemCoinsSize = 32

-- The combiner label, @\\.\/\/^\\@.
label :: ByteString
label = "\x5c\x2e\x2f\x2f\x5e\x5c"

mlkem768 :: Proxy MLKEM.MLKEM768
mlkem768 = Proxy

x25519 :: Proxy Curve_X25519
x25519 = Proxy

----------------------------------------------------------------

-- | The keys and the ciphertext are the byte strings the draft serializes,
-- which is what travels and what this package's entry points take.  The
-- coins are the 64 bytes of encapsulation randomness the draft's vectors
-- fix as @ikmE@.
instance KEM MLKEM768_X25519 where
    type EncapsulationKey MLKEM768_X25519 = EncodedPublicKey
    type DecapsulationKey MLKEM768_X25519 = EncodedSecretKey
    type Ciphertext MLKEM768_X25519 = EncodedPublicKey
    type Coins MLKEM768_X25519 = EncodedSecretKey
    generateKeyPair _ = do
        seed <- getRandomBytes nSk
        -- A seed of the right length always expands.
        case publicKeyOf seed of
            Right pk -> return (pk, EncodedSecretKey seed)
            Left e -> error $ "MLKEM768_X25519.generateKeyPair: " ++ show e
    encapsulate p pk = encapsulateWith p pk <$> generateCoins p
    encapsulateWith _ pk coins = toCryptoFailable $ encap pk coins
    decapsulate _ sk enc = toCryptoFailable $ decap sk enc

-- | No authenticated mode, so only the coins and the public key are here.
instance HPKEKEM MLKEM768_X25519 where
    generateCoins _ = EncodedSecretKey <$> getRandomBytes nCoins
    toEncapsulationKey _ (EncodedSecretKey sk) = publicKeyOf sk

----------------------------------------------------------------

-- | Secret key seed expanded into the two keys it stands for.
data ExpandedSecretKey = ExpandedSecretKey
    { eskMLKEMEncapsulationKey :: !(MLKEM.EncapsulationKey MLKEM.MLKEM768)
    , eskMLKEMDecapsulationKey :: !(MLKEM.DecapsulationKey MLKEM.MLKEM768)
    , eskX25519SecretKey :: !(Scalar Curve_X25519)
    , eskX25519PublicKey :: !ByteString
    }

-- | Expands a 32-byte seed with SHAKE256 into its ML-KEM-768 and X25519 keys.
--
-- The 96 bytes of output split 64 and 32.  The first 64 are @d@ and @z@ of
-- FIPS 203 key generation, and the last 32 are the X25519 secret key.
expand :: ByteString -> Either HPKEError ExpandedSecretKey
expand seed
    | BS.length seed /= nSk = Left $ DeserializeError "MLKEM768-X25519 secret key length"
    | otherwise = do
        let e = BA.convert (hash seed :: Digest (SHAKE256 768)) :: ScrubbedBytes
            (mlkemSeed, x25519Seed) = BA.splitAt MLKEM.seedSize e
        (ekM, dkM) <-
            deserialize "ML-KEM-768 key generation" $ MLKEM.keyPairFromSeed mlkem768 mlkemSeed
        skX <- deserialize "X25519 secret key" $ decodeScalar x25519 x25519Seed
        return
            ExpandedSecretKey
                { eskMLKEMEncapsulationKey = ekM
                , eskMLKEMDecapsulationKey = dkM
                , eskX25519SecretKey = skX
                , eskX25519PublicKey = encodePoint x25519 $ scalarToPoint x25519 skX
                }

-- | Public key that goes with a 32-byte seed.
publicKeyOf :: ByteString -> Either HPKEError EncodedPublicKey
publicKeyOf seed = do
    esk <- expand seed
    return $
        EncodedPublicKey $
            BA.convert (eskMLKEMEncapsulationKey esk) <> eskX25519PublicKey esk

-- | @Encaps@ of X-Wing with the randomness supplied.
--
-- The combiner takes the recipient's X25519 public key as the bytes that
-- arrived.  X25519 accepts non-canonical encodings, and re-encoding one
-- would change the shared secret.
encap
    :: EncodedPublicKey
    -> EncodedSecretKey
    -> Either HPKEError (EncodedPublicKey, SharedSecret)
encap (EncodedPublicKey pk) (EncodedSecretKey coins)
    | BS.length pk /= nPk = Left $ DeserializeError "MLKEM768-X25519 public key length"
    | BS.length coins /= nCoins = Left $ DeserializeError "MLKEM768-X25519 coins length"
    | otherwise = do
        let (ekMm, pkXm) = BS.splitAt mlkemPkSize pk
            (m, skEm) = BA.splitAt mlkemCoinsSize (BA.convert coins :: ScrubbedBytes)
        -- This runs the modulus check of FIPS 203 section 7.2.
        ekM <- deserialize "ML-KEM-768 encapsulation key" $ MLKEM.encapsulationKey ekMm
        pkX <- deserialize "X25519 public key" $ decodePoint x25519 pkXm
        (ctM, ssM) <- failWith EncapError "ML-KEM-768 encapsulation" $ encapsulateWith mlkem768 ekM m
        skE <- deserialize "X25519 ephemeral key" $ decodeScalar x25519 skEm
        let ctX = encodePoint x25519 $ scalarToPoint x25519 skE
        ssX <- failWith EncapError "X25519 shared secret is all-zero" $ ecdh x25519 skE pkX
        return (EncodedPublicKey (BA.convert ctM <> ctX), combine ssM ssX ctX pkXm)

-- | @Decaps@ of X-Wing.
--
-- ML-KEM-768 rejects implicitly.  A ciphertext made for some other key gives
-- an unrelated secret here, and the AEAD is what refuses it.
decap :: EncodedSecretKey -> EncodedPublicKey -> Either HPKEError SharedSecret
decap (EncodedSecretKey sk) (EncodedPublicKey enc)
    | BS.length enc /= nEnc = Left $ DeserializeError "MLKEM768-X25519 ciphertext length"
    | otherwise = do
        esk <- expand sk
        let (ctMm, ctXm) = BS.splitAt mlkemCtSize enc
        ctM <- deserialize "ML-KEM-768 ciphertext" $ MLKEM.ciphertext ctMm
        ctX <- deserialize "X25519 ciphertext" $ decodePoint x25519 ctXm
        ssM <-
            failWith DecapError "ML-KEM-768 decapsulation" $
                decapsulate mlkem768 (eskMLKEMDecapsulationKey esk) ctM
        ssX <-
            failWith DecapError "X25519 shared secret is all-zero" $
                ecdh x25519 (eskX25519SecretKey esk) ctX
        return $ combine ssM ssX ctXm (eskX25519PublicKey esk)

-- | X-Wing's combiner, @SHA3-256(ss_M || ss_X || ct_X || pk_X || label)@.
combine :: SharedSecret -> SharedSecret -> ByteString -> ByteString -> SharedSecret
combine (SharedSecret ssM) (SharedSecret ssX) ctX pkX =
    SharedSecret $ BA.convert (hash input :: Digest SHA3_256)
  where
    input :: ScrubbedBytes
    input = BA.concat [ssM, ssX, BA.convert ctX, BA.convert pkX, BA.convert label]

----------------------------------------------------------------

deserialize :: String -> CryptoFailable a -> Either HPKEError a
deserialize = failWith DeserializeError

failWith :: (String -> HPKEError) -> String -> CryptoFailable a -> Either HPKEError a
failWith _ _ (CryptoPassed a) = Right a
failWith err msg (CryptoFailed e) = Left $ err $ msg ++ ": " ++ show e
