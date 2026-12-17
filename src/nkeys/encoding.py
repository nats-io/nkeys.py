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
"""Canonical NKey strings. No cryptographic backend is needed for this module."""

import base64
import binascii
import hashlib
from typing import Callable, NamedTuple, Optional

from .errors import (
    InvalidAlgorithmError,
    InvalidChecksumError,
    InvalidEncodingError,
    InvalidKindError,
    InvalidLengthError,
    InvalidPrefixByteError,
    InvalidPublicKeyError,
    InvalidSeedError,
    InvalidSeedLengthError,
)

# A prefix occupies the high five bits of a classical NKey's first byte.
PREFIX_BYTE_ACCOUNT = 0
PREFIX_BYTE_CLUSTER = 2 << 3
PREFIX_BYTE_SERVER = 13 << 3
PREFIX_BYTE_OPERATOR = 14 << 3
PREFIX_BYTE_PRIVATE = 15 << 3
PREFIX_BYTE_SEED = 18 << 3
PREFIX_BYTE_USER = 20 << 3
PREFIX_BYTE_CURVE = 23 << 3

ED25519 = 'ed25519'
X25519 = 'x25519'
ML_DSA_44 = 'ml-dsa-44'
ML_DSA_65 = 'ml-dsa-65'
ML_DSA_87 = 'ml-dsa-87'
XWING_ML_DSA_44 = 'xwing-ml-dsa-44'

_ALPHABET = b'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
_ROLES = (
    PREFIX_BYTE_ACCOUNT, PREFIX_BYTE_CLUSTER, PREFIX_BYTE_SERVER,
    PREFIX_BYTE_OPERATOR, PREFIX_BYTE_USER, PREFIX_BYTE_CURVE
)


class _Parameters(NamedTuple):
    symbol: bytes
    public_size: int
    id_hash: Callable


_PQ = {
    ML_DSA_44: _Parameters(b'2', 1312, hashlib.sha256),
    ML_DSA_65: _Parameters(b'3', 1952, hashlib.sha384),
    ML_DSA_87: _Parameters(b'5', 2592, hashlib.sha512),
    XWING_ML_DSA_44: _Parameters(b'W', 2528, hashlib.sha256),
}
_PARAMS = {spec.symbol: algorithm for algorithm, spec in _PQ.items()}
_MAX_ENCODED = 4156  # ML-DSA-87 public key, including header and CRC
# Unicode White_Space, as used by Go's strings.TrimSpace. Python's default
# strip also removes the ASCII information separators U+001C through U+001F.
_WHITESPACE = (
    ' \t\n\r\v\f\x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004'
    '\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000'
)


class DecodedKey(NamedTuple):
    kind: str
    prefix: Optional[int]
    algorithm: str
    raw: bytes


def crc16(data):
    return binascii.crc_hqx(data, 0)


def crc16_checksum(data):
    return crc16(data).to_bytes(2, byteorder='little')


def valid_public_prefix_byte(prefix):
    return prefix in _ROLES


def valid_prefix_byte(prefix):
    return valid_public_prefix_byte(prefix) or prefix in (
        PREFIX_BYTE_SEED, PREFIX_BYTE_PRIVATE
    )


def _header(kind, prefix, algorithm):
    if algorithm not in _PQ and algorithm not in (ED25519, X25519):
        raise InvalidAlgorithmError()
    if kind == 'private':
        if prefix is not None:
            raise InvalidPrefixByteError()
        prefix = PREFIX_BYTE_PRIVATE
    else:
        if kind not in ('seed', 'public', 'id'):
            raise InvalidKindError()
        if not valid_public_prefix_byte(prefix):
            raise InvalidPrefixByteError()
        curve = algorithm in (X25519, XWING_ML_DSA_44)
        if (prefix == PREFIX_BYTE_CURVE) != curve:
            raise InvalidAlgorithmError()

    if algorithm not in _PQ:
        if kind == 'id':
            raise InvalidKindError()  # Classical public keys are already IDs.
        if kind == 'seed':
            return bytes(
                (PREFIX_BYTE_SEED | (prefix >> 5), (prefix & 31) << 3)
            )
        return bytes((prefix, ))

    # Build the header from its Base32 symbols. A seed has seven reserved
    # zero bits. Other headers have an ID flag and three reserved zero bits.
    tag = bytes((_ALPHABET[prefix >> 3], )) + b'PQ' + _PQ[algorithm].symbol
    if kind == 'seed':
        return base64.b32decode(b'S' + tag + b'AA=')
    return base64.b32decode(tag + (b'Q===' if kind == 'id' else b'A==='))


def _check_length(kind, algorithm, length):
    if kind == 'seed' and length != 32:
        raise InvalidSeedLengthError()
    expected = 32
    if kind == 'private' and algorithm == ED25519:
        expected = 64
    elif kind == 'public' and algorithm in _PQ:
        expected = _PQ[algorithm].public_size
    elif kind == 'id':
        expected = _PQ[algorithm].id_hash().digest_size
    if length != expected:
        raise InvalidLengthError()


def _frame(data):
    return base64.b32encode(data + crc16_checksum(data)).rstrip(b'=')


def encode(kind, prefix, algorithm, payload):
    """Encode raw bytes as a seed, public key, ID digest or private key.

    The prefix is a PREFIX_BYTE_* role, or None for a private key.
    """
    header = _header(kind, prefix, algorithm)
    _check_length(kind, algorithm, len(payload))
    return _frame(header + payload)


def encode_seed(src, prefix, algorithm=None):
    """Encode a 32-byte seed for a role and algorithm."""
    if algorithm is None:
        algorithm = X25519 if prefix == PREFIX_BYTE_CURVE else ED25519
    return encode('seed', prefix, algorithm, src)


def id_of(prefix, algorithm, public_raw):
    """Compute the canonical ID from a raw public key and its role."""
    header = _header('public', prefix, algorithm)
    _check_length('public', algorithm, len(public_raw))
    if algorithm not in _PQ:
        return _frame(header + public_raw)
    digest = _PQ[algorithm].id_hash(header + public_raw).digest()
    return encode('id', prefix, algorithm, digest)


def _normalize(src, load):
    if not isinstance(src, (str, bytes, bytearray)):
        raise InvalidEncodingError()
    if not load and len(src) > _MAX_ENCODED:
        raise InvalidLengthError()
    if isinstance(src, bytes) and not load:
        return src
    try:
        if not isinstance(src, str):
            src = src.decode('utf-8')
        if load:
            src = src.strip(_WHITESPACE)
        if len(src) > _MAX_ENCODED:
            raise InvalidLengthError()
        return src.encode('ascii')
    except UnicodeError:
        raise InvalidEncodingError() from None


def _parse(text):
    if len(text) < 8 or b'=' in text:
        raise InvalidEncodingError()
    try:
        frame = base64.b32decode(text + b'=' * (-len(text) % 8))
    except binascii.Error:
        raise InvalidEncodingError() from None
    # b32decode ignores unused bits in the final symbol.
    if base64.b32encode(frame).rstrip(b'=') != text:
        raise InvalidEncodingError()
    body = frame[:-2]
    seed = text.startswith(b'S')
    offset = 1 if seed else 0
    prefix: Optional[int] = _ALPHABET.index(text[offset]) << 3
    kind = 'seed' if seed else 'public'
    if not seed and prefix == PREFIX_BYTE_PRIVATE:
        prefix = None
        kind = 'private'

    # Classify the PQ marker before any classical decode. A malformed PQ
    # header must never be reinterpreted as a classical key.
    if text[offset + 1:offset + 3] == b'PQ':
        algorithm = _PARAMS.get(text[offset + 3:offset + 4])
        if algorithm is None:
            raise InvalidAlgorithmError()
        if kind == 'public' and body[2] & 8:
            kind = 'id'
    elif kind == 'private':
        # Classical private keys carry no role. X25519 stores just the
        # seed, while Ed25519 stores both the seed and public key.
        algorithm = X25519 if len(body) == 33 else ED25519
    elif prefix == PREFIX_BYTE_CURVE:
        algorithm = X25519
    else:
        algorithm = ED25519

    header = _header(kind, prefix, algorithm)
    if not body.startswith(header):
        raise InvalidPrefixByteError()
    if crc16_checksum(body) != frame[-2:]:
        raise InvalidChecksumError()
    raw = body[len(header):]
    _check_length(kind, algorithm, len(raw))
    return DecodedKey(kind, prefix, algorithm, raw)


# The seven small-order Ed25519 encodings rejected by Go NKeys (sign bit ignored).
_P = 2**255 - 19
_SMALL_ORDER = {
    0,
    1,
    _P - 1,
    _P,
    _P + 1,
    int(
        '05fc536d880238b13933c6d305acdfd5f098eff289f4c345b027b2c28f95e826', 16
    ),
    int(
        '7a03ac9277fdc74ec6cc392cfa53202a0f67100d760b3cba4fd84d3d706a17c7', 16
    ),
}


def _validate_public(algorithm, raw):
    if algorithm == ED25519:
        y = int.from_bytes(raw, 'little') & ((1 << 255) - 1)
        if y in _SMALL_ORDER:
            raise InvalidPublicKeyError()
    elif algorithm == XWING_ML_DSA_44:
        # The ML-KEM-768 vector contains 768 packed 12-bit coefficients.
        # FIPS 203 section 7.2 requires each to be reduced modulo 3329.
        for i in range(0, 1152, 3):
            pair = int.from_bytes(raw[i:i + 3], 'little')
            if (pair & 0xfff) >= 3329 or (pair >> 12) >= 3329:
                raise InvalidPublicKeyError()


def decode(src, expect='any', *, load=False):
    """Decode a canonical NKey, optionally requiring a particular kind.

    With load=True accept only seeds and public keys, trim outer whitespace
    and validate public key material as when loading a key for use.
    """
    text = _normalize(src, load)
    if expect == 'seed' and not text.startswith(b'S'):
        raise InvalidKindError()
    key = _parse(text)
    if expect == 'id' and key.algorithm not in _PQ:
        expect = 'public'
    if expect not in ('any', key.kind):
        raise InvalidKindError()
    if load:
        if key.kind == 'public':
            _validate_public(key.algorithm, key.raw)
        elif key.kind != 'seed':
            raise InvalidKindError()
    return key


def decode_seed(src):
    """Decode a classical seed. Use decode(src, 'seed') to retain a PQ algorithm."""
    try:
        key = decode(src, 'seed')
    except (InvalidEncodingError, InvalidKindError, InvalidLengthError):
        raise InvalidSeedError() from None
    if key.algorithm in _PQ:
        raise InvalidAlgorithmError()
    return key.prefix, key.raw


def id_from_public_key(src):
    """Return the canonical ID of an encoded public key."""
    key = decode(src, 'public', load=True)
    return id_of(key.prefix, key.algorithm, key.raw)
