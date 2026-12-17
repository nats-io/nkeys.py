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
"""Strict NKey predicates for public keys and canonical IDs."""

from .encoding import (
    PREFIX_BYTE_ACCOUNT,
    PREFIX_BYTE_CLUSTER,
    PREFIX_BYTE_CURVE,
    PREFIX_BYTE_OPERATOR,
    PREFIX_BYTE_SERVER,
    PREFIX_BYTE_USER,
    _validate_public,
    decode,
    id_of,
)
from .errors import InvalidKeyError, NkeysError


def _checked(src, kind):
    # Wire identities must be canonical. Loading a key would trim whitespace.
    key = decode(src, kind)
    if key.kind == 'public':
        _validate_public(key.algorithm, key.raw)
    return key


def _valid(src, kind, prefix):
    try:
        key = _checked(src, kind)
    except NkeysError:
        return False
    return prefix is None or key.prefix == prefix


def is_valid_public_key(src, prefix=None):
    """Check a full public key, optionally requiring a specific role."""
    return _valid(src, 'public', prefix)


def is_valid_id(src, prefix=None):
    """Check a classical public key or compact PQ ID, optionally by role."""
    return _valid(src, 'id', prefix)


def match_public_key_to_id(public, key_id):
    """Return True for a matching canonical key and ID or raise NkeysError."""
    key = _checked(public, 'public')
    _checked(key_id, 'id')
    if isinstance(key_id, str):
        key_id = key_id.encode('ascii')
    if id_of(key.prefix, key.algorithm, key.raw) != key_id:
        raise InvalidKeyError()
    return True


def is_valid_public_user_key(src):
    return is_valid_public_key(src, PREFIX_BYTE_USER)


def is_valid_public_account_key(src):
    return is_valid_public_key(src, PREFIX_BYTE_ACCOUNT)


def is_valid_public_operator_key(src):
    return is_valid_public_key(src, PREFIX_BYTE_OPERATOR)


def is_valid_public_server_key(src):
    return is_valid_public_key(src, PREFIX_BYTE_SERVER)


def is_valid_public_cluster_key(src):
    return is_valid_public_key(src, PREFIX_BYTE_CLUSTER)


def is_valid_public_curve_key(src):
    return is_valid_public_key(src, PREFIX_BYTE_CURVE)


def is_valid_user_id(src):
    return is_valid_id(src, PREFIX_BYTE_USER)


def is_valid_account_id(src):
    return is_valid_id(src, PREFIX_BYTE_ACCOUNT)


def is_valid_operator_id(src):
    return is_valid_id(src, PREFIX_BYTE_OPERATOR)


def is_valid_server_id(src):
    return is_valid_id(src, PREFIX_BYTE_SERVER)


def is_valid_cluster_id(src):
    return is_valid_id(src, PREFIX_BYTE_CLUSTER)


def is_valid_curve_id(src):
    return is_valid_id(src, PREFIX_BYTE_CURVE)
