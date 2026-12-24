"""Zero-dependency local API key vault using Windows DPAPI (ctypes) with POSIX fallback.

On Windows:
    Uses crypt32.CryptProtectData / CryptUnprotectData with:
    - CRYPTPROTECT_UI_FORBIDDEN (0x01)
    - pPromptStruct = None (avoids Microsoft's April 2027 pPromptStruct removal)
    - User-scoped encryption (never CRYPTPROTECT_LOCAL_MACHINE)
    - Per-app optional entropy
    - Proper kernel32.LocalFree on output buffers

On non-Windows (Linux/macOS dev/CI):
    Uses 0600-permissioned XOR+HMAC-SHA256 authenticated local storage bound to a
    machine/user keyfile so tests and Linux sandboxes run cleanly without external deps.
"""

from __future__ import annotations

import base64
import binascii
import ctypes
import ctypes.wintypes as wintypes
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Any

_APP_ENTROPY = b"CratePro-BYOK-Vault-v1-UserScoped"
_CRYPTPROTECT_UI_FORBIDDEN = 0x01


class VaultError(RuntimeError):
    """Raised when encrypting or decrypting the local BYOK key vault fails."""


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _dpapi_protect(plaintext: bytes) -> bytes:
    """Encrypt bytes via Windows DPAPI CryptProtectData."""
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    in_blob = _DATA_BLOB(len(plaintext), in_buf)

    ent_buf = ctypes.create_string_buffer(_APP_ENTROPY, len(_APP_ENTROPY))
    ent_blob = _DATA_BLOB(len(_APP_ENTROPY), ent_buf)

    out_blob = _DATA_BLOB()
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        None,  # szDataDescr
        ctypes.byref(ent_blob),
        None,  # pvReserved
        None,  # pPromptStruct (must be None; deprecated & removed April 2027)
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise VaultError("Windows DPAPI CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(ciphertext: bytes) -> bytes:
    """Decrypt bytes via Windows DPAPI CryptUnprotectData."""
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    in_blob = _DATA_BLOB(len(ciphertext), in_buf)

    ent_buf = ctypes.create_string_buffer(_APP_ENTROPY, len(_APP_ENTROPY))
    ent_blob = _DATA_BLOB(len(_APP_ENTROPY), ent_buf)

    out_blob = _DATA_BLOB()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise VaultError("Windows DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _posix_keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Derive a deterministic keystream using SHA-256 counter mode (stdlib only)."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


class KeyVault:
    """Encrypted local BYOK API key store."""

    def __init__(self, vault_path: Path) -> None:
        self.vault_path = vault_path
        self._key_file = vault_path.with_suffix(".key")

    @property
    def backend_name(self) -> str:
        return "windows-dpapi" if os.name == "nt" else "posix-hmac-0600"

    def _ensure_posix_key(self) -> bytes:
        if self._key_file.exists():
            return self._key_file.read_bytes()
        self._key_file.parent.mkdir(parents=True, exist_ok=True)
        raw = secrets.token_bytes(32)
        self._key_file.write_bytes(raw)
        try:
            os.chmod(self._key_file, 0o600)
        except OSError:
            pass
        return raw

    def _encrypt(self, data: bytes) -> bytes:
        if os.name == "nt":
            return b"DPAPI1:" + base64.b64encode(_dpapi_protect(data))
        key = self._ensure_posix_key()
        nonce = secrets.token_bytes(16)
        stream = _posix_keystream(key, nonce, len(data))
        ct = bytes(a ^ b for a, b in zip(data, stream))
        mac = hmac.new(key, nonce + ct, hashlib.sha256).digest()
        return b"POSIX1:" + base64.b64encode(nonce + mac + ct)

    def _decrypt(self, blob: bytes) -> bytes:
        if blob.startswith(b"DPAPI1:"):
            if os.name != "nt":
                raise VaultError("Cannot decrypt Windows DPAPI vault on non-Windows OS")
            try:
                decoded = base64.b64decode(blob[7:], validate=True)
            except (ValueError, binascii.Error) as exc:
                raise VaultError("Corrupted or tampered vault encoding") from exc
            return _dpapi_unprotect(decoded)
        if blob.startswith(b"POSIX1:"):
            key = self._ensure_posix_key()
            try:
                raw = base64.b64decode(blob[7:], validate=True)
            except (ValueError, binascii.Error) as exc:
                raise VaultError("Corrupted or tampered vault encoding") from exc
            if len(raw) < 48:
                raise VaultError("Corrupted vault payload")
            nonce, mac, ct = raw[:16], raw[16:48], raw[48:]
            expected = hmac.new(key, nonce + ct, hashlib.sha256).digest()
            if not hmac.compare_digest(mac, expected):
                raise VaultError("Vault integrity check failed")
            stream = _posix_keystream(key, nonce, len(ct))
            return bytes(a ^ b for a, b in zip(ct, stream))
        raise VaultError("Unknown vault format header")

    def load_all(self) -> dict[str, str]:
        if not self.vault_path.exists():
            return {}
        raw = self._decrypt(self.vault_path.read_bytes())
        parsed: Any = json.loads(raw.decode("utf-8"))
        if not isinstance(parsed, dict):
            return {}
        return {str(k): str(v) for k, v in parsed.items() if isinstance(v, str)}

    def save_key(self, provider: str, api_key: str) -> None:
        provider_clean = provider.strip().lower()
        if not provider_clean:
            raise ValueError("Provider name cannot be empty")
        data = self.load_all()
        if api_key.strip():
            data[provider_clean] = api_key.strip()
        else:
            data.pop(provider_clean, None)
        self.vault_path.parent.mkdir(parents=True, exist_ok=True)
        encoded = self._encrypt(json.dumps(data).encode("utf-8"))
        self.vault_path.write_bytes(encoded)
        if os.name != "nt":
            try:
                os.chmod(self.vault_path, 0o600)
            except OSError:
                pass

    def get_key(self, provider: str) -> str | None:
        return self.load_all().get(provider.strip().lower())

    def masked_status(self) -> dict[str, dict[str, Any]]:
        """Return provider configuration status without ever exposing raw keys."""
        keys = self.load_all()
        status: dict[str, dict[str, Any]] = {}
        for provider in ("gemini", "groq", "openrouter", "openai_compat"):
            val = keys.get(provider, "")
            masked = f"{val[:4]}...{val[-4:]}" if len(val) >= 10 else ("***" if val else "")
            status[provider] = {
                "configured": bool(val),
                "masked": masked,
                "backend": self.backend_name,
            }
        return status
