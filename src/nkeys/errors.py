# Copyright 2019 The NATS Authors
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


class NkeysError(Exception):
    pass


class InvalidSeedError(NkeysError):

    def __str__(self):
        return "nkeys: invalid seed"


class InvalidPrefixByteError(NkeysError):

    def __str__(self):
        return "nkeys: invalid prefix byte"


class InvalidKeyError(NkeysError):

    def __str__(self):
        return "nkeys: invalid key"


class InvalidPublicKeyError(NkeysError):

    def __str__(self):
        return "nkeys: invalid public key"


class InvalidSeedLengthError(NkeysError):

    def __str__(self):
        return "nkeys: invalid seed length"


class InvalidEncodingError(NkeysError):

    def __str__(self):
        return "nkeys: invalid encoded key"


class InvalidChecksumError(NkeysError):

    def __str__(self):
        return "nkeys: invalid crc16 checksum"


class InvalidSignatureError(NkeysError):

    def __str__(self):
        return "nkeys: signature verification failed"


class CannotSignError(NkeysError):

    def __str__(self):
        return "nkeys: can not sign, no private key available"


class PublicKeyOnlyError(NkeysError):

    def __str__(self):
        return "nkeys: no seed or private key available"


class InvalidAlgorithmError(NkeysError):

    def __str__(self):
        return "nkeys: invalid algorithm for this key"


class InvalidKindError(NkeysError):

    def __str__(self):
        return "nkeys: incorrect key kind"


class InvalidLengthError(NkeysError):

    def __str__(self):
        return "nkeys: invalid key length"


class InvalidContextError(NkeysError):

    def __str__(self):
        return "nkeys: invalid signing context"


class InvalidCiphertextError(NkeysError):

    def __str__(self):
        return "nkeys: invalid or unauthenticated ciphertext"
