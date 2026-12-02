"""Ed25519 signing keys for the ledger."""

from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ._util import atomic_write
from .errors import ConfigError

ENV_SIGNING_KEY = "SNARELINE_SIGNING_KEY"


def fingerprint(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "ed25519:" + hashlib.sha256(raw).hexdigest()[:32]


def public_b64(public: Ed25519PublicKey) -> str:
    raw = public.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


def load_public_b64(data: str) -> Ed25519PublicKey:
    try:
        return Ed25519PublicKey.from_public_bytes(base64.b64decode(data, validate=True))
    except (ValueError, TypeError) as exc:
        raise ConfigError(f"invalid public key: {exc}") from exc


class KeyPair:
    def __init__(self, private: Ed25519PrivateKey) -> None:
        self.private = private
        self.public = private.public_key()
        self.fingerprint = fingerprint(self.public)

    def sign(self, data: bytes) -> str:
        return base64.b64encode(self.private.sign(data)).decode("ascii")

    # -- storage -----------------------------------------------------------
    @classmethod
    def generate(cls) -> KeyPair:
        return cls(Ed25519PrivateKey.generate())

    def save(self, key_dir: Path) -> None:
        pem = self.private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        atomic_write(key_dir / "signing.key", pem, mode=0o600)
        atomic_write(key_dir / "signing.pub", (public_b64(self.public) + "\n").encode("ascii"), mode=0o644)

    @classmethod
    def load(cls, key_dir: Path) -> KeyPair:
        """Load the signing key, preferring ``SNARELINE_SIGNING_KEY`` if set.

        Supplying the key through the environment (from a secrets manager)
        keeps it off the disk the agent can read.
        """
        env = os.environ.get(ENV_SIGNING_KEY)
        if env:
            data = env.encode("ascii")
            if b"BEGIN" not in data:
                data = base64.b64decode(data)
        else:
            path = key_dir / "signing.key"
            if not path.exists():
                raise ConfigError(f"no signing key at {path}; run `snareline init`")
            data = path.read_bytes()
        try:
            key = serialization.load_pem_private_key(data, password=None)
        except (ValueError, TypeError) as exc:
            raise ConfigError(f"cannot load signing key: {exc}") from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise ConfigError("signing key must be Ed25519")
        return cls(key)


def verify_sig(public: Ed25519PublicKey, sig_b64: str, data: bytes) -> bool:
    try:
        public.verify(base64.b64decode(sig_b64, validate=True), data)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
