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
from unittest.mock import patch

import nkeys

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:
    mldsa = None

ROLES = (
    (nkeys.create_user, nkeys.PREFIX_BYTE_USER),
    (nkeys.create_account, nkeys.PREFIX_BYTE_ACCOUNT),
    (nkeys.create_operator, nkeys.PREFIX_BYTE_OPERATOR),
    (nkeys.create_server, nkeys.PREFIX_BYTE_SERVER),
    (nkeys.create_cluster, nkeys.PREFIX_BYTE_CLUSTER),
)


class GenerationTest(unittest.TestCase):

    def test_classical_defaults(self):
        for create, prefix in ROLES:
            with self.subTest(prefix=prefix):
                pair = create()
                self.assertEqual(pair.prefix, prefix)
                self.assertEqual(pair.algorithm, nkeys.ED25519)
                loaded = nkeys.from_seed(pair.seed)
                self.assertEqual(loaded.public_key, pair.public_key)
                self.assertTrue(loaded.verify(b'data', pair.sign(b'data')))

    def test_each_call_uses_fresh_entropy(self):
        raw = [bytes(range(32)), bytes(reversed(range(32)))]
        with patch('nkeys.generation.os.urandom', side_effect=raw) as random:
            first = nkeys.create_user()
            second = nkeys.create_pair(nkeys.PREFIX_BYTE_USER)
        self.assertEqual(random.call_count, 2)
        random.assert_called_with(32)
        self.assertEqual(nkeys.decode(first.seed).raw, raw[0])
        self.assertEqual(nkeys.decode(second.seed).raw, raw[1])

    def test_invalid_pair_arguments(self):
        with self.assertRaises(nkeys.InvalidPrefixByteError):
            nkeys.create_pair(nkeys.PREFIX_BYTE_SEED)
        with self.assertRaises(nkeys.InvalidAlgorithmError):
            nkeys.create_user(algorithm=nkeys.X25519)
        with self.assertRaises(nkeys.InvalidAlgorithmError):
            nkeys.create_pair(nkeys.PREFIX_BYTE_CURVE, nkeys.ED25519)

    @unittest.skipUnless(mldsa, 'install nkeys[pq] for ML-DSA')
    def test_post_quantum_signing_roles(self):
        for create, prefix in ROLES:
            for alg in (nkeys.ML_DSA_44, nkeys.ML_DSA_65, nkeys.ML_DSA_87):
                with self.subTest(prefix=prefix, algorithm=alg):
                    pair = create(algorithm=alg)
                    self.assertEqual(pair.prefix, prefix)
                    self.assertEqual(pair.algorithm, alg)
                    self.assertEqual(nkeys.from_seed(pair.seed).id, pair.id)
                    self.assertTrue(
                        pair.verify_nonce(b'n', pair.sign_nonce(b'n'))
                    )
