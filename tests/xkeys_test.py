"""X25519 key handling compatible with Go NKeys."""

import unittest

import nkeys

CURVE = nkeys.PREFIX_BYTE_CURVE


class CurveKeyTest(unittest.TestCase):

    def test_key_material(self):
        # Go NKeys v0.5.0 FromRawSeed for a fixed test key.
        raw = b'\x11' * 32
        seed = b'SXABCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEKMVA'
        public = b'XB5U5EE3XZ774RGEMWRCAA35MCHOGWEX2MPPS4XQP52ISLFQ647RHUN5'
        private = b'PAIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRC4UB'
        self.assertEqual(nkeys.encode_seed(raw, CURVE), seed)
        for pair in (
                nkeys.from_raw_seed(raw, CURVE),
                nkeys.from_raw_seed(bytearray(raw), CURVE, nkeys.X25519),
                nkeys.from_seed(seed + b'\n'),
        ):
            self.assertEqual(pair.algorithm, nkeys.X25519)
            self.assertEqual(pair.prefix, CURVE)
            self.assertEqual(pair.seed, seed)
            self.assertEqual(pair.public_key, public)
            self.assertEqual(pair.id, public)
            self.assertEqual(pair.private_key, private)
            self.assertEqual(nkeys.decode(private).raw, raw)

    def test_random_and_public_only(self):
        pair = nkeys.create_curve_keys()
        self.assertEqual(nkeys.create_pair(CURVE).algorithm, nkeys.X25519)
        self.assertNotEqual(pair.seed, nkeys.create_curve_keys().seed)
        self.assertEqual(
            nkeys.from_seed(pair.seed).public_key, pair.public_key
        )
        public = nkeys.from_public_key(pair.public_key.decode() + '\r\n')
        self.assertEqual(public.algorithm, nkeys.X25519)
        self.assertEqual(public.prefix, CURVE)
        self.assertEqual(public.id, pair.public_key)
        with self.assertRaises(nkeys.PublicKeyOnlyError):
            _ = public.seed
        with self.assertRaises(nkeys.PublicKeyOnlyError):
            _ = public.private_key

    def test_curve_keys_cannot_sign_or_verify(self):
        key = nkeys.create_curve_keys()
        for pair in (key, nkeys.from_public_key(key.public_key)):
            with self.assertRaises(nkeys.InvalidAlgorithmError):
                pair.sign(b'msg')
            with self.assertRaises(nkeys.InvalidAlgorithmError):
                pair.verify_nonce(b'nonce', bytes(64))

    def test_reject_mismatched_and_unsupported_algorithms(self):
        raw = bytes(range(32))
        with self.assertRaises(nkeys.InvalidAlgorithmError):
            nkeys.from_raw_seed(raw, CURVE, nkeys.ED25519)
        with self.assertRaises(nkeys.InvalidAlgorithmError):
            nkeys.from_raw_seed(raw, nkeys.PREFIX_BYTE_USER, nkeys.X25519)
        seed = nkeys.encode_seed(raw, CURVE, nkeys.XWING_ML_DSA_44)
        with self.assertRaises(nkeys.InvalidAlgorithmError):
            nkeys.from_seed(seed)
        public = nkeys.encode(
            'public', CURVE, nkeys.XWING_ML_DSA_44, bytes(2528)
        )
        with self.assertRaises(nkeys.InvalidAlgorithmError):
            nkeys.from_public_key(public)
