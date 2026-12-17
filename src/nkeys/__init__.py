# Copyright 2019 The NATS Authors
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

import nacl.exceptions
import nacl.public
import nacl.signing

from .generation import (  # noqa: F401
    create_account, create_cluster, create_operator, create_pair, create_server,
    create_user, create_curve_keys,
)
from .validation import (  # noqa: F401
    is_valid_account_id, is_valid_cluster_id, is_valid_curve_id, is_valid_id,
    is_valid_operator_id, is_valid_public_account_key,
    is_valid_public_cluster_key, is_valid_public_curve_key,
    is_valid_public_key, is_valid_public_operator_key,
    is_valid_public_server_key, is_valid_public_user_key, is_valid_server_id,
    is_valid_user_id, match_public_key_to_id,
)
from .creds import (  # noqa: F401
    parse_decorated_jwt, parse_decorated_nkey, parse_decorated_user_nkey,
)
from .encoding import (  # noqa: F401
    ED25519, ML_DSA_44, ML_DSA_65, ML_DSA_87, X25519, XWING_ML_DSA_44,
    PREFIX_BYTE_ACCOUNT, PREFIX_BYTE_CLUSTER, PREFIX_BYTE_CURVE,
    PREFIX_BYTE_OPERATOR, PREFIX_BYTE_PRIVATE, PREFIX_BYTE_SEED,
    PREFIX_BYTE_SERVER, PREFIX_BYTE_USER, DecodedKey, crc16, crc16_checksum,
    decode, decode_seed, encode, encode_seed, id_from_public_key, id_of,
    valid_prefix_byte, valid_public_prefix_byte,
)
from .errors import (  # noqa: F401
    NkeysError, CannotSignError, InvalidAlgorithmError, InvalidChecksumError,
    InvalidContextError, InvalidEncodingError, InvalidKeyError, InvalidKindError,
    InvalidLengthError, InvalidPrefixByteError, InvalidPublicKeyError, InvalidSeedError,
    InvalidSeedLengthError, InvalidSignatureError, PublicKeyOnlyError,
    InvalidCiphertextError,
)

__version__ = '0.2.1'

CONTEXT_CLIENT_AUTH_NONCE_V1 = b'NATS client auth nonce v1'
CONTEXT_LEAF_AUTH_NONCE_V1 = b'NATS leaf auth nonce v1'
CONTEXT_PROXY_AUTH_NONCE_V1 = b'NATS proxy auth nonce v1'
CONTEXT_JWT_V2 = b'NATS jwt v2'


def _mldsa_types(algorithm):
    if algorithm not in (ML_DSA_44, ML_DSA_65, ML_DSA_87):
        raise InvalidAlgorithmError()
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError as exc:
        raise ImportError(
            "ML-DSA requires cryptography >= 48. Install nkeys[pq]."
        ) from exc
    return {
        ML_DSA_44: (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
        ML_DSA_65: (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
        ML_DSA_87: (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey),
    }[algorithm]


def _check_context(algorithm, context):
    if not isinstance(context, bytes) or len(context) > 255 or (
            algorithm == ED25519 and context):
        raise InvalidContextError()


def from_seed(seed):
    """Load an encoded signing or X25519 seed."""
    try:
        key = decode(seed, 'seed', load=True)
    except (InvalidEncodingError, InvalidKindError, InvalidLengthError):
        raise InvalidSeedError() from None
    canonical = encode_seed(key.raw, key.prefix, key.algorithm)
    # Preserve a caller's writable seed buffer if it was already canonical.
    return _key_pair(
        seed if seed == canonical else canonical, key.raw, key.prefix,
        key.algorithm
    )


def from_raw_seed(raw_seed, prefix, algorithm=None):
    """Derive a key pair, defaulting to X25519 for curves and Ed25519 otherwise."""
    if algorithm is None:
        algorithm = X25519 if prefix == PREFIX_BYTE_CURVE else ED25519
    if isinstance(raw_seed, bytearray):
        raw_seed = bytes(raw_seed)
    seed = encode_seed(raw_seed, prefix, algorithm)
    return _key_pair(seed, raw_seed, prefix, algorithm)


def _private_key(raw_seed, algorithm):
    if algorithm == ED25519:
        return nacl.signing.SigningKey(bytes(raw_seed))
    if algorithm == X25519:
        # An SX seed contains the private key bytes, without a KDF.
        return nacl.public.PrivateKey(bytes(raw_seed))
    private_type, _ = _mldsa_types(algorithm)
    return private_type.from_seed_bytes(raw_seed)


def _key_pair(seed, raw_seed, prefix, algorithm):
    keys = _private_key(raw_seed, algorithm)
    return KeyPair(seed=seed, keys=keys, prefix=prefix, algorithm=algorithm)


def from_public_key(public_nkey):
    """Load an encoded public key without private key material."""
    return KeyPair(public_key=public_nkey)


def verifying_nkey_to_ed25519(public_nkey):
    """Return a PyNaCl VerifyKey for an encoded Ed25519 public key."""
    try:
        key = decode(public_nkey, 'public', load=True)
    except (InvalidKindError, InvalidLengthError):
        raise InvalidPublicKeyError() from None
    if key.algorithm != ED25519:
        raise InvalidAlgorithmError()
    return nacl.signing.VerifyKey(key.raw)


def verify(public_nkey, input, sig, context=b''):
    """Return True for a valid signature or raise InvalidSignatureError."""
    key = decode(public_nkey, 'public', load=True)
    if key.prefix == PREFIX_BYTE_CURVE:
        raise InvalidAlgorithmError()
    _check_context(key.algorithm, context)
    if isinstance(sig, bytearray):
        sig = bytes(sig)
    if not isinstance(sig, bytes):
        raise InvalidSignatureError()
    if key.algorithm == ED25519:
        try:
            nacl.signing.VerifyKey(key.raw).verify(input, sig)
        except (nacl.exceptions.BadSignatureError, ValueError):
            raise InvalidSignatureError() from None
    else:
        _, public_type = _mldsa_types(key.algorithm)
        from cryptography.exceptions import InvalidSignature
        public = public_type.from_public_bytes(key.raw)
        try:
            public.verify(sig, input, context)
        except InvalidSignature:
            raise InvalidSignatureError() from None
    return True


_XKV1 = b'xkv1'
_XKV1_MIN_SIZE = len(_XKV1) + nacl.public.Box.NONCE_SIZE + 16  # Poly1305 tag


class KeyPair(object):
    """An NKey signing or X25519 key pair, optionally public only."""

    def __init__(
        self,
        seed=None,
        keys=None,
        public_key=None,
        private_key=None,
        *,
        prefix=None,
        algorithm=ED25519
    ):
        if public_key is not None:
            key = decode(public_key, 'public', load=True)
            if key.algorithm == XWING_ML_DSA_44:
                raise InvalidAlgorithmError()
            # Never select a nonce context from caller-supplied metadata.
            prefix, algorithm = key.prefix, key.algorithm
            public_key = encode('public', prefix, algorithm, key.raw)
        self._seed = seed
        self._keys = keys
        self._public_key = public_key
        self._private_key = private_key
        self._prefix = prefix
        self._algorithm = algorithm

    @property
    def algorithm(self):
        return self._algorithm

    @property
    def prefix(self):
        if self._prefix is None:
            self._prefix = decode(self._seed or self._public_key).prefix
        return self._prefix

    def sign(self, input, context=b''):
        """Sign bytes. ML-DSA uses randomized signing and a FIPS 204 context."""
        if self.algorithm == X25519:
            raise InvalidAlgorithmError()
        if self._keys is None:
            raise CannotSignError()
        _check_context(self.algorithm, context)
        if self.algorithm == ED25519:
            return self._keys.sign(input).signature
        return self._keys.sign(input, context)

    def verify(self, input, sig, context=b''):
        """Verify a signature with this key and the given signing context."""
        return verify(self.public_key, input, sig, context)

    @property
    def _nonce_context(self):
        return b'' if self.algorithm == ED25519 else CONTEXT_CLIENT_AUTH_NONCE_V1

    def sign_nonce(self, nonce):
        """Sign the server's INFO nonce for a client CONNECT."""
        return self.sign(nonce, self._nonce_context)

    def verify_nonce(self, nonce, sig):
        """Check a client CONNECT signature with the required context."""
        return self.verify(nonce, sig, self._nonce_context)

    @property
    def public_key(self):
        """The full encoded public key."""
        if self._public_key is None:
            if self.algorithm == ED25519:
                raw = bytes(self._keys.verify_key)
            elif self.algorithm == X25519:
                raw = bytes(self._keys.public_key)
            else:
                raw = self._keys.public_key().public_bytes_raw()
            self._public_key = encode(
                'public', self.prefix, self.algorithm, raw
            )
        return self._public_key

    @property
    def id(self):
        """The canonical ID. For classical keys this is the public key itself."""
        return id_from_public_key(self.public_key)

    @property
    def private_key(self):
        """The encoded private key without a role prefix."""
        if self._private_key is None:
            if self._keys is None:
                raise PublicKeyOnlyError()
            if self.algorithm == ED25519:
                raw = bytes(self._keys) + bytes(self._keys.verify_key)
            elif self.algorithm == X25519:
                raw = bytes(self._keys)
            else:
                raw = self._keys.private_bytes_raw()
            self._private_key = encode('private', None, self.algorithm, raw)
        return self._private_key

    @property
    def seed(self):
        if not hasattr(self, "_seed"):
            raise InvalidSeedError()
        if self._seed is None:
            raise PublicKeyOnlyError()
        return self._seed

    def _box(self, peer):
        if self.algorithm != X25519:
            raise InvalidAlgorithmError()
        if getattr(self, '_keys', None) is None:
            raise PublicKeyOnlyError()

        # Go's legacy XKey peer decoder accepts line-wrapped public keys.
        if isinstance(peer, str):
            peer = peer.replace('\r', '').replace('\n', '')
        elif isinstance(peer, (bytes, bytearray)):
            peer = peer.replace(b'\r', b'').replace(b'\n', b'')
        try:
            key = decode(peer, 'public')
            if key.algorithm != X25519:
                raise InvalidPublicKeyError()
            # libsodium checks the X25519 agreement and rejects low-order peers.
            return nacl.public.Box(self._keys, nacl.public.PublicKey(key.raw))
        except (NkeysError, nacl.exceptions.CryptoError):
            raise InvalidPublicKeyError() from None

    def seal(self, plaintext, recipient):
        """Authenticate and encrypt bytes for an encoded X25519 public key.

        PyNaCl generates a fresh nonce and returns nonce || tag || ciphertext.
        """
        if isinstance(plaintext, bytearray):
            plaintext = bytes(plaintext)
        if not isinstance(plaintext, bytes):
            raise TypeError('plaintext must be bytes')
        return _XKV1 + self._box(recipient).encrypt(plaintext)

    def open(self, ciphertext, sender):
        """Decrypt an xkv1 message authenticated by the sender's public key."""
        if not isinstance(ciphertext, (bytes, bytearray)):
            raise InvalidCiphertextError()
        if len(ciphertext) < _XKV1_MIN_SIZE:
            raise InvalidCiphertextError()
        if not ciphertext.startswith(_XKV1):
            raise InvalidCiphertextError()
        box = self._box(sender)
        try:
            return box.decrypt(bytes(ciphertext[len(_XKV1):]))
        except nacl.exceptions.CryptoError:
            raise InvalidCiphertextError() from None

    def wipe(self):
        """Drop references to key material. Python cannot guarantee zeroization."""
        del self._seed
        del self._keys
        del self._public_key
        del self._private_key


# Deprecated aliases for backward compatibility.
# These names do not follow Python naming conventions and will be removed in a future version.
# Use the new names (suffixed with 'Error') instead.

#: .. deprecated::
#:    Use :class:`InvalidSeedError` instead.
ErrInvalidSeed = InvalidSeedError

#: .. deprecated::
#:    Use :class:`InvalidPrefixByteError` instead.
ErrInvalidPrefixByte = InvalidPrefixByteError

#: .. deprecated::
#:    Use :class:`InvalidKeyError` instead.
ErrInvalidKey = InvalidKeyError

#: .. deprecated::
#:    Use :class:`InvalidPublicKeyError` instead.
ErrInvalidPublicKey = InvalidPublicKeyError

#: .. deprecated::
#:    Use :class:`InvalidSeedLengthError` instead.
ErrInvalidSeedLen = InvalidSeedLengthError

#: .. deprecated::
#:    Use :class:`InvalidEncodingError` instead.
ErrInvalidEncoding = InvalidEncodingError

#: .. deprecated::
#:    Use :class:`InvalidChecksumError` instead.
ErrInvalidCheckSum = InvalidChecksumError

#: .. deprecated::
#:    Use :class:`InvalidSignatureError` instead.
ErrInvalidSignature = InvalidSignatureError

#: .. deprecated::
#:    Use :class:`CannotSignError` instead.
ErrCannotSign = CannotSignError

#: .. deprecated::
#:    Use :class:`PublicKeyOnlyError` instead.
ErrPublicKeyOnly = PublicKeyOnlyError
