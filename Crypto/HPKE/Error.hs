module Crypto.HPKE.Error (
    toCryptoFailable,
) where

import Crypto.Error (CryptoError (..))

import Crypto.HPKE.Types

-- | The class answers with a 'CryptoFailable', which carries a reason from
-- a fixed list and not a message.  What is lost is the string; what each
-- error means is kept.  'Crypto.HPKE.setupBaseS' and its neighbours turn
-- the reason back into an 'EncapError' or a 'DecapError'.
toCryptoFailable :: Either HPKEError a -> CryptoFailable a
toCryptoFailable (Right a) = CryptoPassed a
toCryptoFailable (Left e) = CryptoFailed $ case e of
    DeserializeError _ -> CryptoError_PointFormatInvalid
    EncapError _ -> CryptoError_ScalarMultiplicationInvalid
    DecapError _ -> CryptoError_ScalarMultiplicationInvalid
    _ -> CryptoError_ParameterInvalid
