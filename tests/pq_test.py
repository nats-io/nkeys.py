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

import base64
import sys
import unittest
from unittest.mock import patch

import nkeys

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:
    mldsa = None

# Go nkeys v0.5.0, role user, with a reproducible seed for each parameter set.
RAW = bytes(range(32))
CASES = (
    (
        nkeys.ML_DSA_44,
        1312,
        2420,
        b'SUPQ2AAAAEBAGBAFAYDQQCIKBMGA2DQPCAIREEYUCULBOGAZDINRYHI6D52UU',
        b'UPQ2RF23SPNSFWV5THGMRAFRZ672ZGDAOR3FLWUHLSKU5ZF3LNU7XJ6RC6WQ',
    ),
    (
        nkeys.ML_DSA_65,
        1952,
        3309,
        b'SUPQ3AAAAEBAGBAFAYDQQCIKBMGA2DQPCAIREEYUCULBOGAZDINRYHI6D53YY',
        b'UPQ3QE73O744TNG237Q66J3LXAEGXHR2NDT3YGHVOIL3QXHW4R2JPU57U7D326EJY2QR73R3MQA3GIYKUMOR2',
    ),
    (
        nkeys.ML_DSA_87,
        2592,
        4627,
        b'SUPQ5AAAAEBAGBAFAYDQQCIKBMGA2DQPCAIREEYUCULBOGAZDINRYHI6D44TQ',
        b'UPQ5QPGXASYBNBYSTI7A5AMNL6CRPVHNXXPCR3VFCRGCUC3B2SFUYWXX'
        b'L4EGG4XFJDGTKATSKPEBAWTGPVYZ46LNWYBF6ECT5RWRJSONMXHN3AQ',
    ),
)
USER = nkeys.PREFIX_BYTE_USER


class KeyEncodingTest(unittest.TestCase):

    def test_pq_strings_without_crypto(self):
        for alg, size, _, seed, key_id in CASES:
            with self.subTest(alg=alg):
                self.assertEqual(nkeys.encode_seed(RAW, USER, alg), seed)
                self.assertEqual(
                    nkeys.decode(seed, 'seed'), ('seed', USER, alg, RAW)
                )
                self.assertEqual(nkeys.decode(key_id).kind, 'id')
                with self.assertRaises(nkeys.InvalidAlgorithmError):
                    nkeys.decode_seed(seed)  # must not lose the algorithm
                with self.assertRaises(nkeys.InvalidKindError):
                    nkeys.from_public_key(key_id)
                with self.assertRaises(nkeys.InvalidLengthError):
                    nkeys.id_of(USER, alg, bytes(size - 1))
                with self.assertRaises(nkeys.InvalidAlgorithmError):
                    nkeys.encode_seed(RAW, nkeys.PREFIX_BYTE_CURVE, alg)

    def test_kind_and_role_separation(self):
        raw = bytes(1312)
        alg = nkeys.ML_DSA_44
        public = nkeys.encode('public', USER, alg, raw)
        with self.assertRaises(nkeys.InvalidKindError):
            nkeys.decode(public, 'id')
        with self.assertRaises(nkeys.InvalidPrefixByteError):
            nkeys.encode('private', USER, alg, RAW)
        self.assertNotEqual(
            nkeys.id_of(USER, alg, raw),
            nkeys.id_of(nkeys.PREFIX_BYTE_ACCOUNT, alg, raw)
        )

    def test_strict_decoding(self):
        seed = CASES[0][3]
        # Last Base32 symbol has one unused bit. Flip it without changing the bytes.
        for text in (seed.lower(), seed + b'=', seed + b'\n', seed[:-1] + b'V',
                     seed[:8] + b'\n' + seed[8:], b'\xff', b'A' * 4157):
            with self.subTest(text=text[:10]
                              ), self.assertRaises(nkeys.NkeysError):
                nkeys.decode(text)
        padded = '\u00a0' + seed.decode() + '\r\n'
        self.assertEqual(nkeys.decode(padded, load=True), nkeys.decode(seed))
        with self.assertRaises(nkeys.InvalidEncodingError):
            nkeys.decode('\x1c' + seed.decode(), load=True)

    def test_bad_headers_with_valid_crc(self):
        body = bytearray(base64.b32decode(CASES[0][3] + b'==='))[:-2]
        for flag in (1, 0x40):
            corrupt = body[:]
            corrupt[3] |= flag
            seed = base64.b32encode(corrupt + nkeys.crc16_checksum(corrupt)
                                    ).rstrip(b'=')
            with self.assertRaises(nkeys.InvalidPrefixByteError):
                nkeys.from_seed(seed)

    def test_key_material_is_checked_on_load(self):
        for alg, prefix, raw in (
            (nkeys.ED25519, USER, bytes(32)),
            (nkeys.ED25519, USER, bytes(31) + b'\x80'),
            (nkeys.XWING_ML_DSA_44, nkeys.PREFIX_BYTE_CURVE,
             b'\x01\x0d' + bytes(2526)),  # first coefficient = 3329
        ):
            key = nkeys.encode('public', prefix, alg, raw)
            self.assertEqual(nkeys.decode(key).raw, raw)
            with self.assertRaises(nkeys.InvalidPublicKeyError):
                nkeys.decode(key, load=True)

    def test_optional_backend(self):
        module = 'cryptography.hazmat.primitives.asymmetric'
        with patch.dict(sys.modules, {module: None}):
            with self.assertRaisesRegex(ImportError, r'nkeys\[pq\]'):
                nkeys.from_seed(CASES[0][3])
            self.assertEqual(nkeys.decode(CASES[0][3]).raw, RAW)
            self.assertEqual(
                nkeys.from_raw_seed(RAW, USER).algorithm, nkeys.ED25519
            )

    def test_legacy_error_aliases(self):
        self.assertIs(nkeys.ErrInvalidSignature, nkeys.InvalidSignatureError)
        self.assertIs(nkeys.ErrInvalidCheckSum, nkeys.InvalidChecksumError)

    def test_ed25519_compatibility(self):
        seed = bytearray(nkeys.encode_seed(RAW, USER))
        pair = nkeys.from_seed(seed)
        self.assertIs(pair.seed, seed)
        self.assertEqual(pair.id, pair.public_key)
        sig = pair.sign(b'test')
        self.assertEqual(pair.sign_nonce(b'test'), sig)
        self.assertTrue(
            nkeys.from_public_key(pair.public_key).verify_nonce(b'test', sig)
        )
        with self.assertRaises(nkeys.InvalidSignatureError):
            pair.verify_nonce(sig + b'test', None)
        with self.assertRaises(nkeys.InvalidSignatureError):
            pair.verify(b'test', sig[:-1])
        with self.assertRaises(nkeys.InvalidContextError):
            pair.sign(b'test', context=b'ctx')
        with self.assertRaises(nkeys.InvalidContextError):
            pair.verify(b'test', sig, context=b'ctx')


@unittest.skipUnless(mldsa, 'install nkeys[pq] for ML-DSA')
class SigningTest(unittest.TestCase):

    def test_derive_and_load(self):
        for alg, size, _, seed, key_id in CASES:
            with self.subTest(alg=alg):
                pair = nkeys.from_raw_seed(RAW, USER, alg)
                self.assertEqual(pair.seed, seed)
                self.assertEqual(pair.id, key_id)
                self.assertEqual(pair.prefix, USER)
                self.assertEqual(len(nkeys.decode(pair.public_key).raw), size)
                self.assertEqual(
                    nkeys.decode(pair.private_key),
                    ('private', None, alg, RAW)
                )
                loaded = nkeys.from_seed(seed + b'\r\n')
                self.assertEqual(loaded.public_key, pair.public_key)
                self.assertEqual(loaded.seed, seed)
                pair.wipe()
                with self.assertRaises(nkeys.InvalidSeedError):
                    _ = pair.seed

    def test_contexts_and_signatures(self):
        msg = b'data'
        for alg, _, sig_size, seed, _ in CASES:
            pair = nkeys.from_seed(seed)
            public = nkeys.from_public_key(pair.public_key)
            self.assertEqual(public.algorithm, alg)
            with self.assertRaises(nkeys.CannotSignError):
                public.sign(msg)
            with self.assertRaises(nkeys.PublicKeyOnlyError):
                _ = public.private_key
            for context in (b'', nkeys.CONTEXT_JWT_V2, bytes(255)):
                with self.subTest(alg=alg, context=context):
                    sig = pair.sign(msg, context)
                    self.assertEqual(len(sig), sig_size)
                    self.assertTrue(public.verify(msg, sig, context))
                    with self.assertRaises(nkeys.InvalidSignatureError):
                        nkeys.verify(
                            public.public_key, msg, sig, context=b'wrong'
                        )
                    with self.assertRaises(nkeys.InvalidSignatureError):
                        public.verify(msg, sig[:-1], context)
            with self.assertRaises(nkeys.InvalidContextError):
                pair.sign(msg, bytes(256))
            with self.assertRaises(nkeys.InvalidContextError):
                public.verify(msg, sig, bytes(256))

    def test_nonce_domain(self):
        msg = b'PXoWU7zWAMt75FY'
        for alg, _, _, seed, _ in CASES:
            with self.subTest(alg=alg):
                pair = nkeys.from_seed(seed)
                buf = bytearray(pair.public_key)
                public = nkeys.KeyPair(public_key=buf)
                buf.clear()
                sig = pair.sign_nonce(msg)
                self.assertTrue(public.verify_nonce(msg, sig))
                self.assertTrue(
                    public.verify(msg, sig, b'NATS client auth nonce v1')
                )
                with self.assertRaises(nkeys.InvalidSignatureError):
                    public.verify_nonce(msg, pair.sign(msg))
                for other in (b'', nkeys.CONTEXT_LEAF_AUTH_NONCE_V1,
                              nkeys.CONTEXT_PROXY_AUTH_NONCE_V1):
                    with self.assertRaises(nkeys.InvalidSignatureError):
                        public.verify(msg, sig, other)
