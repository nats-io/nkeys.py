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
from nkeys import (
    parse_decorated_jwt,
    parse_decorated_nkey,
    parse_decorated_user_nkey,
)

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:
    mldsa = None

RAW = bytes(range(32))
TOKEN = 'opaque.test.token'
JWT = '-----BEGIN NATS USER JWT-----\n' + TOKEN + '\n------END NATS USER JWT------'


def decorate(seed, role='USER'):
    label = role + ' NKEY SEED'
    return f'-----BEGIN {label}-----\n{seed.decode()}\n------END {label}------'


class CredentialsTest(unittest.TestCase):

    def test_credentials_and_bare_values(self):
        pair = nkeys.from_raw_seed(RAW, nkeys.PREFIX_BYTE_USER)
        block = decorate(pair.seed)
        file = JWT + '\n\n*** IMPORTANT ***\n' + block
        for contents in (file, file.encode(), bytearray(file, 'ascii'),
                         file.replace('\n', '\r\n') + '\r\n',
                         block + '\n' + JWT):
            self.assertEqual(parse_decorated_jwt(contents), TOKEN)
            self.assertEqual(
                parse_decorated_user_nkey(contents).public_key, pair.public_key
            )
        self.assertEqual(parse_decorated_jwt(TOKEN + '\n'), TOKEN)
        self.assertEqual(parse_decorated_jwt(JWT), TOKEN)
        for contents in (block, b' ' + pair.seed + b'\r\n'):
            self.assertEqual(parse_decorated_nkey(contents).seed, pair.seed)

    def test_check_seed_role_and_label(self):
        for label, role in [('OPERATOR', nkeys.PREFIX_BYTE_OPERATOR),
                            ('ACCOUNT', nkeys.PREFIX_BYTE_ACCOUNT)]:
            seed = nkeys.encode_seed(RAW, role)
            block = decorate(seed, label)
            self.assertEqual(parse_decorated_nkey(block).seed, seed)
            for data in (seed, block):
                with self.assertRaises(nkeys.InvalidSeedError):
                    parse_decorated_user_nkey(data)
            with self.assertRaises(nkeys.InvalidSeedError):
                parse_decorated_nkey(decorate(seed))
        for role in (nkeys.PREFIX_BYTE_CLUSTER, nkeys.PREFIX_BYTE_SERVER):
            with self.assertRaises(nkeys.InvalidSeedError):
                parse_decorated_nkey(nkeys.encode_seed(RAW, role))

    def test_seed_is_never_returned_as_a_jwt(self):
        seed = nkeys.encode_seed(RAW, nkeys.PREFIX_BYTE_USER)
        block = decorate(seed)
        for contents in (seed, block, JWT.replace(TOKEN, seed.decode()),
                         JWT + '\n' + JWT, JWT + '\n' + block + '\n' + block,
                         block.replace('END USER', 'END ACCOUNT'),
                         JWT + '\n' + block.split('------END')[0]):
            with self.assertRaises(nkeys.NkeysError) as err:
                parse_decorated_jwt(contents)
            self.assertNotIn(seed.decode(), str(err.exception))

    def test_reject_missing_ambiguous_or_malformed_seeds(self):
        seed = nkeys.encode_seed(RAW, nkeys.PREFIX_BYTE_USER)
        block = decorate(seed)
        bad = seed[:8] + b'Z' + seed[9:]
        for contents in ('', JWT, block + '\n' + block, decorate(bad),
                         block.replace('END USER', 'END OPERATOR')):
            with self.assertRaises(nkeys.NkeysError):
                parse_decorated_nkey(contents)

    @unittest.skipUnless(mldsa, 'install nkeys[pq] for ML-DSA')
    def test_post_quantum_credentials(self):
        for alg in (nkeys.ML_DSA_44, nkeys.ML_DSA_65, nkeys.ML_DSA_87):
            pair = nkeys.from_raw_seed(RAW, nkeys.PREFIX_BYTE_USER, alg)
            creds = JWT + '\n' + decorate(pair.seed)
            loaded = parse_decorated_user_nkey(creds)
            self.assertEqual(loaded.public_key, pair.public_key)
            self.assertTrue(
                pair.verify_nonce(b'abc', loaded.sign_nonce(b'abc'))
            )
