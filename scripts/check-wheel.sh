#!/bin/sh
# Smoke-test the actual wheel outside the project environment.
set -eu
set -- dist/nkeys-*.whl
test "$#" -eq 1 && test -f "$1" || { echo "Expected one nkeys wheel in dist/" >&2; exit 1; }
wheel="file://$PWD/$1"

uv run --no-project --isolated --with "nkeys @ $wheel" python -I - <<'PY'
from importlib.metadata import version
import os
import nkeys

assert nkeys.__version__ == version("nkeys")
if os.environ.get("RELEASE_TAG"):
    assert os.environ["RELEASE_TAG"] == "v" + version("nkeys"), "tag and wheel version differ"
key = nkeys.from_raw_seed(os.urandom(32), nkeys.PREFIX_BYTE_USER)
assert nkeys.verify(key.public_key, b"data", key.sign(b"data"))
PY

uv run --no-project --isolated --with "nkeys[pq] @ $wheel" python -I - <<'PY'
import os
import nkeys

key = nkeys.from_raw_seed(os.urandom(32), nkeys.PREFIX_BYTE_USER, nkeys.ML_DSA_65)
assert nkeys.from_public_key(key.public_key).verify_nonce(b"nonce", key.sign_nonce(b"nonce"))
PY
