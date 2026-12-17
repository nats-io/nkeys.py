# NKeys conformance tests

The JSON-lines adapter uses the source checkout and the public NKeys API.
The vectors and runner live in the separate NKeys conformance kit. Set
`NKEYS_SPEC` to the absolute path of its `nkeys-spec` directory. From this
repository's root, in a virtual environment, run

```sh
python -m pip install '.[pq]'
python -I "$NKEYS_SPEC/runner/run.py" \
    --ports-dir tests/conformance/ports \
    --port "nkeyspy=python -I tests/conformance/adapter.py" \
    --vectors v1,v2l1,v2l2 --matrix
```

The matrix above checks the Python implementation against itself. To add
Go, build the reference adapter and put both ports' lists in a temporary
directory.

```sh
(cd "$NKEYS_SPEC/gocheck-pq" && go build -o bin/nkeys-go-adapter ./adapter)
ports=$(mktemp -d)
cp -R tests/conformance/ports/nkeyspy "$NKEYS_SPEC/runner/ports/go" "$ports/"
python -I "$NKEYS_SPEC/runner/run.py" \
    --ports-dir "$ports" \
    --port "nkeyspy=python -I tests/conformance/adapter.py" \
    --port "go=$NKEYS_SPEC/gocheck-pq/bin/nkeys-go-adapter" \
    --vectors v1,v2l1,v2l2 --matrix
```

The runner checks key strings, signature verification and context handling.
ML-DSA signing uses fresh randomness, so the signature and nonce matrices
check interoperability by verification. The adapter supports classical
X25519 sealing and opening. The Layer 2 encryption vectors exercise only
X-Wing (`xkv2`), so `tests/xkeys_test.py` checks the Go `xkv1` wire format.
Deterministic ML-DSA signing, X-Wing and JWT processing remain unsupported.
The five listed classical deviations cover outer whitespace accepted when
loading a key, matching Go. Strict decoding rejects whitespace.
