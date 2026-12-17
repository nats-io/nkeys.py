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
"""Extract a JWT or signing key from NATS credentials without verifying claims."""

import re

from .encoding import (
    PREFIX_BYTE_ACCOUNT,
    PREFIX_BYTE_OPERATOR,
    PREFIX_BYTE_USER,
    decode,
)
from .errors import InvalidSeedError, NkeysError

_SEED_ROLES = {
    b'USER': PREFIX_BYTE_USER,
    b'ACCOUNT': PREFIX_BYTE_ACCOUNT,
    b'OPERATOR': PREFIX_BYTE_OPERATOR,
}
_BOUNDARY = re.compile(
    rb'-{3,}(BEGIN|END) (NATS [A-Z_]+ JWT|(?:USER|ACCOUNT|OPERATOR) NKEY SEED)-{3,}'
)
_JWT = re.compile(rb'[\w-]+\.[\w-]+\.[\w-]+')


def _extract(contents, kind):
    """Select a single labeled block, or accept one undecorated line."""
    if isinstance(contents, str):
        try:
            contents = contents.encode('utf-8')
        except UnicodeError:
            raise NkeysError("nkeys: invalid credentials") from None
    if not isinstance(contents, (bytes, bytearray)):
        raise TypeError("expected credentials as text or bytes")
    lines = bytes(contents).strip().splitlines()
    if len(lines) == 1 and not lines[0].startswith(b'---'):
        return b'', lines[0]

    # Identify the blocks by their labels, never by position. In particular,
    # a file containing only a seed must never be returned as a JWT.
    blocks = {}
    it = iter(lines)
    for line in it:
        line = line.strip()
        if not line.startswith(b'---'):
            continue
        match = _BOUNDARY.fullmatch(line)
        if not match or match.group(1) != b'BEGIN':
            raise NkeysError("nkeys: invalid credential header")
        label = match.group(2)
        value = next(it, b'').strip()
        end = _BOUNDARY.fullmatch(next(it, b'').strip())
        if not value or not end or end.groups() != (b'END', label):
            raise NkeysError("nkeys: invalid credential block")
        block = label.split()[-1]
        if block in blocks:
            raise NkeysError("nkeys: duplicate credential block")
        blocks[block] = label, value
    if kind not in blocks:
        raise NkeysError("nkeys: missing credential block")
    return blocks[kind]


def parse_decorated_jwt(contents):
    """Return the compact JWT as text. This does not verify the JWT."""
    _, token = _extract(contents, b'JWT')
    if not _JWT.fullmatch(token):
        raise NkeysError("nkeys: invalid JWT format")
    return token.decode('ascii')


def _parse_seed(contents, user_only):
    from . import from_raw_seed

    label, seed = _extract(contents, b'SEED')
    key = decode(seed, 'seed')
    if key.prefix not in _SEED_ROLES.values():
        raise InvalidSeedError()
    if label and _SEED_ROLES[label.split()[0]] != key.prefix:
        raise InvalidSeedError()
    if user_only and key.prefix != PREFIX_BYTE_USER:
        raise InvalidSeedError()
    return from_raw_seed(key.raw, key.prefix, key.algorithm)


def parse_decorated_nkey(contents):
    """Load an operator, account or user key pair from credentials or a seed."""
    return _parse_seed(contents, user_only=False)


def parse_decorated_user_nkey(contents):
    """Load only a user key pair from credentials or a seed."""
    return _parse_seed(contents, user_only=True)
