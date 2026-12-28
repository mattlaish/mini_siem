"""secretbox — authenticated encryption for secrets at rest.

Two token formats; ``decrypt()`` reads both:

* ``SB1`` (default): stdlib-only encrypt-then-MAC (PBKDF2-HMAC-SHA256 keys,
  SHA-256 keystream, HMAC-SHA256 tag). Readable on every host, so secrets
  and encrypted repair backups survive a restore onto a host without
  optional packages.
* ``SB2``: AES-256-GCM, written only when ``MINISIEM_SECRETBOX_FORMAT=sb2``
  is set. Needs the optional ``cryptography`` package on every host and in
  every process that reads these secrets, including any host a backup may
  be restored to. Requesting SB2 without the package raises instead of
  silently writing SB1.

The format is an explicit setting rather than "whatever is installed",
because ``cryptography`` often arrives indirectly (for example with authlib)
and one process could otherwise write tokens another cannot read.

This protects stored credentials (like a Sophos CLIENT_SECRET or AI API
key) against someone who reads the database file — NOT against a full
compromise of the host if the master key lives on the same box.
"""

import base64
import hashlib
import hmac
import os
import secrets
import struct

try:
    from cryptography.exceptions import InvalidTag as _InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
    _HAS_CRYPTOGRAPHY = True
except Exception:  # pragma: no cover - depends on environment
    _InvalidTag = Exception
    _AESGCM = None
    _HAS_CRYPTOGRAPHY = False

_PBKDF2_ROUNDS = 200_000
_MAGIC_V1 = b"SB1"  # legacy stdlib stream + HMAC-SHA256
_MAGIC_V2 = b"SB2"  # standard AES-256-GCM (cryptography)
_MAGIC = _MAGIC_V1  # kept for callers/tests inspecting module attribute


FORMAT_ENV = "MINISIEM_SECRETBOX_FORMAT"


def _write_format() -> str:
    """'sb1' (default) or 'sb2', from MINISIEM_SECRETBOX_FORMAT."""
    value = (os.environ.get(FORMAT_ENV) or "sb1").strip().lower()
    if value in {"sb2", "aes-256-gcm", "aes-gcm"}:
        return "sb2"
    if value in {"sb1", "stdlib", ""}:
        return "sb1"
    raise ValueError(f"{FORMAT_ENV} must be sb1 or sb2, not {value!r}")


def backend_name() -> str:
    """The format encrypt() writes: 'aes-256-gcm' (SB2) or 'stdlib-sb1'."""
    return "aes-256-gcm" if _write_format() == "sb2" else "stdlib-sb1"


def generate_master() -> str:
    """A fresh base64 master key (store once in app_config)."""
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def _derive(master: bytes, salt: bytes):
    dk = hashlib.pbkdf2_hmac("sha256", master, salt, _PBKDF2_ROUNDS, dklen=64)
    return dk[:32], dk[32:]  # enc_key, mac_key


def _derive_v2(master: bytes, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", master, salt, _PBKDF2_ROUNDS, dklen=32)


def _keystream(enc_key: bytes, nonce: bytes, n: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < n:
        block = hashlib.sha256(enc_key + nonce + struct.pack(">I", counter)).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:n])


def _encrypt_v1(plaintext: str, master: bytes) -> str:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    enc_key, mac_key = _derive(master, salt)
    pt = plaintext.encode("utf-8")
    ct = bytes(a ^ b for a, b in zip(pt, _keystream(enc_key, nonce, len(pt))))
    tag = hmac.new(mac_key, salt + nonce + ct, hashlib.sha256).digest()
    blob = _MAGIC_V1 + salt + nonce + tag + ct
    return base64.b64encode(blob).decode("ascii")


def _encrypt_v2(plaintext: str, master: bytes) -> str:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(12)
    key = _derive_v2(master, salt)
    aad = _MAGIC_V2 + salt
    ct = _AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    blob = _MAGIC_V2 + salt + nonce + ct
    return base64.b64encode(blob).decode("ascii")


def encrypt(plaintext: str, master_b64: str) -> str:
    """Return a base64 token embedding salt, nonce, ciphertext, and tag."""
    if plaintext is None:
        plaintext = ""
    master = base64.b64decode(master_b64)
    if _write_format() == "sb2":
        if not _HAS_CRYPTOGRAPHY:
            raise RuntimeError(f"{FORMAT_ENV}=sb2 needs the cryptography package; install it or use sb1")
        return _encrypt_v2(plaintext, master)
    return _encrypt_v1(plaintext, master)


def _decrypt_v1(blob: bytes, master: bytes) -> str:
    off = 3
    if len(blob) < off + 16 + 16 + 32:
        raise ValueError("truncated secret token")
    salt = blob[off:off + 16]; off += 16
    nonce = blob[off:off + 16]; off += 16
    tag = blob[off:off + 32]; off += 32
    ct = blob[off:]
    enc_key, mac_key = _derive(master, salt)
    expected = hmac.new(mac_key, salt + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("authentication failed — secret was tampered or wrong key")
    pt = bytes(a ^ b for a, b in zip(ct, _keystream(enc_key, nonce, len(ct))))
    return pt.decode("utf-8")


def _decrypt_v2(blob: bytes, master: bytes) -> str:
    if not _HAS_CRYPTOGRAPHY:
        raise ValueError("SB2 AES-256-GCM secret requires the cryptography package")
    off = 3
    if len(blob) < off + 16 + 12 + 16:
        raise ValueError("truncated secret token")
    salt = blob[off:off + 16]; off += 16
    nonce = blob[off:off + 12]; off += 12
    ct = blob[off:]
    key = _derive_v2(master, salt)
    aad = _MAGIC_V2 + salt
    try:
        pt = _AESGCM(key).decrypt(nonce, ct, aad)
    except _InvalidTag:
        raise ValueError("authentication failed — secret was tampered or wrong key") from None
    return pt.decode("utf-8")


def decrypt(token: str, master_b64: str) -> str:
    """Reverse encrypt(). Supports both SB2 (AES-256-GCM) and legacy SB1."""
    master = base64.b64decode(master_b64)
    blob = base64.b64decode(token)
    magic = blob[:3]
    if magic == _MAGIC_V2:
        return _decrypt_v2(blob, master)
    if magic == _MAGIC_V1:
        return _decrypt_v1(blob, master)
    raise ValueError("unrecognized secret format")
