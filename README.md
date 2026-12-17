# NKEYS for Python3

[![License Apache 2](https://img.shields.io/badge/License-Apache2-blue.svg)](https://www.apache.org/licenses/LICENSE-2.0)
[![Build Status](https://travis-ci.org/nats-io/nkeys.py.svg?branch=master)](http://travis-ci.org/nats-io/nkeys.py)
[![pypi](https://img.shields.io/pypi/v/nkeys.svg)](https://pypi.org/project/nkeys)
[![Versions](https://img.shields.io/pypi/pyversions/nkeys.svg)](https://pypi.org/project/nkeys)

NKeys for NATS supports Ed25519 and optional post-quantum ML-DSA signatures.
A seed determines the key pair. Its prefix identifies the role (operator,
account, user, server or cluster) and algorithm. Key strings use canonical
unpadded Base32 with a CRC16 checksum.

## Installation

```sh
pip install nkeys
```

The base package supports Python 3.8 and later. ML-DSA requires Python 3.9.2
or later and a compatible backend (`cryptography` 48 or newer).

```sh
pip install 'nkeys[pq]'
```

## Basic API Usage

```python
from pathlib import Path
import nkeys

user = nkeys.from_seed(Path("user.nkey").read_bytes())
try:
    data = b'arGTKH8q7XDmgy0'
    signature = user.sign(data)
    nkeys.verify(user.public_key, data, signature)
finally:
    # Drop references held by the key pair. Python cannot guarantee zeroization.
    user.wipe()
```

## Reading NATS credentials

```python
from pathlib import Path
import nkeys

contents = Path("user.creds").read_bytes()
token = nkeys.parse_decorated_jwt(contents)
user = nkeys.parse_decorated_user_nkey(contents)
```

The JWT helper returns compact text without verifying the token. It also
accepts a bare JWT. The user key helper validates the seed role. Use
`parse_decorated_nkey` to accept account and operator seeds as well.
Both key helpers accept a bare seed or a labeled block.

## Generating keys

Use `create_user()`, `create_account()`, `create_operator()`, `create_server()`
or `create_cluster()` to generate a fresh signing key. Each call uses the
operating system's random source. For a role selected at runtime, call
`create_pair(prefix)`. All signing roles default to Ed25519.

```python
import nkeys

account = nkeys.create_account()
user = nkeys.create_user(algorithm=nkeys.ML_DSA_65)  # Requires nkeys[pq].
```

Save the seed securely if you need to recover the same key pair.
`from_seed` and `from_raw_seed` load existing key material.

## Post-quantum keys

`from_seed` recognizes both classical and ML-DSA seeds. To derive a user
key pair from 32 random bytes, choose `ML_DSA_44`, `ML_DSA_65` or `ML_DSA_87`.
The default remains Ed25519.

```python
import os
import nkeys

user = nkeys.from_raw_seed(os.urandom(32), nkeys.PREFIX_BYTE_USER, nkeys.ML_DSA_65)
verifier = nkeys.from_public_key(user.public_key)

nonce = b'PXoWU7zWAMt75FY'  # Use the nonce bytes from the server's INFO.
signature = user.sign_nonce(nonce)
verifier.verify_nonce(nonce, signature)
```

`sign_nonce` uses the NATS client authentication context for ML-DSA and
plain signing for Ed25519. It returns raw signature bytes. For other protocols,
pass the same `context` bytes to `sign` and `verify`. ML-DSA accepts up to
255 bytes and defaults to the empty context. Ed25519 accepts only the empty
context. Verification raises `InvalidSignatureError` on a mismatch.

Use `user.public_key` for verification and bare NKey authentication.
`user.id` is a compact hash ID for post-quantum keys and the public key
itself for classical keys. Treat both `user.seed` and `user.private_key`
as secrets.

### Checking keys and IDs

`is_valid_public_key` requires a full key. `is_valid_id` accepts a classical
public key or a compact PQ ID. Both take an optional role prefix. Helpers
such as `is_valid_public_user_key` and `is_valid_account_id` select a role
directly. These checks require canonical input, including no outer whitespace.

```python
import nkeys

account = nkeys.create_account()
assert nkeys.is_valid_public_account_key(account.public_key)
assert nkeys.is_valid_account_id(account.id)
nkeys.match_public_key_to_id(account.public_key, account.id)
```

`match_public_key_to_id` raises `NkeysError` on invalid input or a mismatch.
Callers still decide which identities to trust.

### Key strings

`nkeys.decode(text)` strictly checks the encoding, header, length and CRC,
returning the kind, prefix, algorithm and raw bytes. `nkeys.encode(*decoded)`
reconstructs the canonical string. `from_seed` and `from_public_key` also
accept surrounding whitespace. The two-value `decode_seed` API is for
classical seeds. Use `decode(text, 'seed')` to retain the algorithm.

### Curve keys

Use `create_curve_keys()` for a fresh X25519 key pair, or `from_seed()`
to load an existing SX seed. A curve key cannot sign or verify messages.
The codec recognizes hybrid X-Wing + ML-DSA-44 strings, but key derivation
for that algorithm is unavailable.

Use a trusted peer's X25519 public key to encrypt or authenticate a
message in the NATS `xkv1` format. Each call to `seal` generates a fresh
nonce. If authentication fails, `open` raises `InvalidCiphertextError`.

```python
import nkeys

alice = nkeys.create_curve_keys()
bob = nkeys.create_curve_keys()
encrypted = alice.seal(b'hello', bob.public_key)
assert bob.open(encrypted, alice.public_key) == b'hello'
```

See [conformance tests](tests/conformance/README.md) for interoperability checks.

## Development

Use uv to run the checks and tests from a checkout.

```sh
uv sync --locked
make ci
uv run --locked --extra pq pytest
uv build --no-sources
sh scripts/check-wheel.sh
```

## License

Unless otherwise noted, the NATS source files are distributed under the Apache Version 2.0 license found in the LICENSE file.
