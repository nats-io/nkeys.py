"""JSON-lines adapter for the NKeys conformance runner. Run with python -I."""

import binascii
import json
import sys
from pathlib import Path

# Exercise this checkout even when another version of nkeys is installed.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
import nkeys  # noqa: E402

PREFIXES = {
    "operator": nkeys.PREFIX_BYTE_OPERATOR,
    "account": nkeys.PREFIX_BYTE_ACCOUNT,
    "user": nkeys.PREFIX_BYTE_USER,
    "server": nkeys.PREFIX_BYTE_SERVER,
    "cluster": nkeys.PREFIX_BYTE_CLUSTER,
    "curve": nkeys.PREFIX_BYTE_CURVE,
    None: None,  # Private keys carry no role.
}
ROLES = {prefix: role for role, prefix in PREFIXES.items()}
ERRORS = {
    nkeys.InvalidContextError: "context",
    nkeys.InvalidEncodingError: "encoding",
    nkeys.InvalidChecksumError: "crc",
    nkeys.InvalidPrefixByteError: "header",
    nkeys.InvalidAlgorithmError: "role_alg",
    nkeys.InvalidKindError: "kind",
    nkeys.InvalidSeedLengthError: "length",
    nkeys.InvalidLengthError: "length",
}


def text(req, field):
    value = req[field]
    if not isinstance(value, str):
        raise ValueError(field + " must be a string")
    return value


def keypair(req):
    if req["op"] == "from_raw_seed":
        seed = binascii.unhexlify(text(req, "raw_seed"))
        prefix = PREFIXES[req["role"]]
        alg = text(req, "alg")
        try:
            return nkeys.from_raw_seed(seed, prefix, alg)
        except nkeys.InvalidAlgorithmError:
            if prefix == nkeys.PREFIX_BYTE_CURVE and alg == nkeys.XWING_ML_DSA_44:
                raise NotImplementedError("X-Wing key derivation")
            raise
    return pair_from_seed(text(req, "seed"))


def pair_from_seed(seed):
    try:
        return nkeys.from_seed(seed)
    except nkeys.InvalidAlgorithmError:
        if nkeys.decode(seed, "seed",
                        load=True).algorithm == nkeys.XWING_ML_DSA_44:
            raise NotImplementedError("X-Wing key derivation")
        raise


def dispatch(req):
    op = text(req, "op")
    if op == "decode":
        load = {"strict": False, "from": True}[req["api"]]
        key = nkeys.decode(text(req, "input"), text(req, "expect"), load=load)
        return dict(
            kind=key.kind,
            role=ROLES[key.prefix],
            alg=key.algorithm,
            raw=key.raw.hex()
        )
    if op == "encode":
        payload = binascii.unhexlify(text(req, "payload"))
        kind = text(req, "kind")
        role = req.get("role") if kind == "private" else req["role"]
        encoded = nkeys.encode(kind, PREFIXES[role], text(req, "alg"), payload)
        return dict(text=encoded.decode())
    if op == "id_of":
        raw = binascii.unhexlify(text(req, "public_raw"))
        key_id = nkeys.id_of(PREFIXES[req["role"]], text(req, "alg"), raw)
        return dict(id=key_id.decode())
    if op in ("from_raw_seed", "keypair"):
        pair = keypair(req)
        result = dict(
            public_key=pair.public_key.decode(),
            private_key=pair.private_key.decode(),
            id=pair.id.decode(),
        )
        if op == "from_raw_seed":
            result["seed"] = pair.seed.decode()
        else:
            result.update(role=ROLES[pair.prefix], alg=pair.algorithm)
        return result
    if op in ("sign", "verify"):
        msg = binascii.unhexlify(text(req, "msg"))
        context = b"" if req.get("context") is None else binascii.unhexlify(
            text(req, "context")
        )
        if op == "sign":
            if not isinstance(req["deterministic"], bool):
                raise ValueError("deterministic must be a boolean")
            pair = keypair(req)
            # Invalid contexts must still reach the library for rejection.
            if req["deterministic"] and pair.algorithm != "ed25519" and len(
                    context) <= 255:
                raise NotImplementedError("deterministic ML-DSA signing")
            return dict(sig=pair.sign(msg, context=context).hex())
        sig = binascii.unhexlify(text(req, "sig"))
        try:
            public = text(req, "public_key")
            return dict(valid=nkeys.verify(public, msg, sig, context=context))
        except nkeys.InvalidSignatureError:
            return dict(valid=False)
    if op == "seal":
        if "eseed" in req:
            raise NotImplementedError("deterministic sealing")
        sender = pair_from_seed(text(req, "sender_seed"))
        pt = binascii.unhexlify(text(req, "pt"))
        return dict(ct=sender.seal(pt, text(req, "recipient")).hex())
    if op == "open":
        recipient = pair_from_seed(text(req, "recipient_seed"))
        ct = binascii.unhexlify(text(req, "ct"))
        return dict(pt=recipient.open(ct, text(req, "sender")).hex())
    if op in ("pem_import", "pem_export", "jwt_verify", "jwt_decode"):
        raise NotImplementedError(op)
    raise ValueError("unknown operation")


def answer(line):
    try:
        return dict(ok=True, **dispatch(json.loads(line.decode("utf-8"))))
    except NotImplementedError as exc:
        return dict(ok=False, error="unsupported", detail=str(exc))
    except nkeys.NkeysError as exc:
        return dict(
            ok=False, error=ERRORS.get(type(exc), "key"), detail=str(exc)
        )
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        return dict(ok=False, error="other", detail=str(exc))
    except Exception as exc:
        # Make unexpected library failures visible even on negative cases.
        return dict(ok=False, error="panic", detail=repr(exc))


if __name__ == "__main__":
    for line in sys.stdin.buffer:
        print(json.dumps(answer(line)), flush=True)
