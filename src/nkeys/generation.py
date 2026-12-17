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
"""Create NKeys from fresh operating-system randomness."""

import os

from .encoding import (
    ED25519,
    PREFIX_BYTE_ACCOUNT,
    PREFIX_BYTE_CLUSTER,
    PREFIX_BYTE_CURVE,
    PREFIX_BYTE_OPERATOR,
    PREFIX_BYTE_SERVER,
    PREFIX_BYTE_USER,
)


def create_pair(prefix, algorithm=None):
    """Generate a key pair for a role. Use from_raw_seed for a known seed."""
    from . import from_raw_seed

    return from_raw_seed(os.urandom(32), prefix, algorithm)


def create_user(algorithm=ED25519):
    """Generate a user signing key pair."""
    return create_pair(PREFIX_BYTE_USER, algorithm)


def create_account(algorithm=ED25519):
    """Generate an account signing key pair."""
    return create_pair(PREFIX_BYTE_ACCOUNT, algorithm)


def create_operator(algorithm=ED25519):
    """Generate an operator signing key pair."""
    return create_pair(PREFIX_BYTE_OPERATOR, algorithm)


def create_server(algorithm=ED25519):
    """Generate a server signing key pair."""
    return create_pair(PREFIX_BYTE_SERVER, algorithm)


def create_cluster(algorithm=ED25519):
    """Generate a cluster signing key pair."""
    return create_pair(PREFIX_BYTE_CLUSTER, algorithm)


def create_curve_keys():
    """Generate a classical X25519 key pair."""
    return create_pair(PREFIX_BYTE_CURVE)
