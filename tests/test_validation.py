# Copyright 2026 The NATS Authors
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

import unittest

import nkeys


class ValidationTest(unittest.TestCase):

    def test_role_predicates(self):
        roles = ('user', 'account', 'operator', 'server', 'cluster', 'curve')
        for role in roles:
            prefix = getattr(nkeys, 'PREFIX_BYTE_' + role.upper())
            alg = nkeys.X25519 if role == 'curve' else nkeys.ED25519
            public = nkeys.encode('public', prefix, alg, bytes(range(32)))
            self.assertTrue(
                nkeys.match_public_key_to_id(public, public.decode())
            )
            for expected in roles:
                with self.subTest(role=role, expected=expected):
                    check_public = getattr(
                        nkeys, 'is_valid_public_' + expected + '_key'
                    )
                    check_id = getattr(nkeys, 'is_valid_' + expected + '_id')
                    self.assertEqual(check_public(public), role == expected)
                    self.assertEqual(
                        check_id(public.decode()), role == expected
                    )

    def test_pq_key_and_id_are_distinct(self):
        for alg, prefix, size in (
            (nkeys.ML_DSA_44, nkeys.PREFIX_BYTE_USER, 1312),
            (nkeys.ML_DSA_65, nkeys.PREFIX_BYTE_USER, 1952),
            (nkeys.ML_DSA_87, nkeys.PREFIX_BYTE_USER, 2592),
            (nkeys.XWING_ML_DSA_44, nkeys.PREFIX_BYTE_CURVE, 2528),
        ):
            with self.subTest(algorithm=alg):
                public = nkeys.encode('public', prefix, alg, bytes(size))
                key_id = nkeys.id_from_public_key(public)
                self.assertTrue(nkeys.is_valid_public_key(public, prefix))
                self.assertTrue(nkeys.is_valid_id(key_id, prefix))
                self.assertFalse(nkeys.is_valid_public_key(key_id))
                self.assertFalse(nkeys.is_valid_id(public))
                self.assertTrue(
                    nkeys.match_public_key_to_id(
                        public.decode(), bytearray(key_id)
                    )
                )
                with self.assertRaises(nkeys.InvalidKindError):
                    nkeys.match_public_key_to_id(key_id, key_id)
                with self.assertRaises(nkeys.InvalidKindError):
                    nkeys.match_public_key_to_id(public, public)

    def test_id_must_match_key_and_role(self):
        alg = nkeys.ML_DSA_44
        prefix = nkeys.PREFIX_BYTE_USER
        raw = bytes(1312)
        public = nkeys.encode('public', prefix, alg, raw)
        for key_id in (
                nkeys.id_of(nkeys.PREFIX_BYTE_ACCOUNT, alg, raw),
                nkeys.id_of(prefix, alg, bytes([1]) + raw[1:]),
        ):
            with self.assertRaises(nkeys.InvalidKeyError):
                nkeys.match_public_key_to_id(public, key_id)

    def test_invalid_or_noncanonical_keys(self):
        pair = nkeys.from_raw_seed(bytes(32), nkeys.PREFIX_BYTE_USER)
        public = pair.public_key
        bad_crc = public[:-1] + (b'B' if public[-1:] == b'A' else b'A')
        small_order = nkeys.encode(
            'public', pair.prefix, nkeys.ED25519, bytes(32)
        )
        for invalid in (None, b'', pair.seed, pair.private_key, b' ' + public,
                        public + b'\n', bad_crc, small_order):
            self.assertFalse(nkeys.is_valid_public_key(invalid))
            self.assertFalse(nkeys.is_valid_id(invalid))
            with self.assertRaises(nkeys.NkeysError):
                nkeys.match_public_key_to_id(invalid, public)
            with self.assertRaises(nkeys.NkeysError):
                nkeys.match_public_key_to_id(public, invalid)
