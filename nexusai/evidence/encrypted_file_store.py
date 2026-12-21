"""AES-256-GCM encrypted local evidence blob storage.

The encryption key is supplied by the caller and is never written by this
backend. Keep it in an OS credential store or external secret manager, not
beside the encrypted evidence directory.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import struct
import tempfile
import uuid
from pathlib import Path

_MAGIC = b"NXEV1"
_NONCE_BYTES = 12
_MAX_MEDIA_TYPE_BYTES = 255
_MEDIA_TYPE = re.compile(r"[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+")
_HEADER = struct.Struct(">5sB")


class EncryptedFileBlobStore:
    """Atomic local blob store using AES-256-GCM and caller-managed key material."""

    encrypted_at_rest = True
    access_controlled = True

    def __init__(
        self,
        root: str | Path,
        key: bytes,
        *,
        max_bytes: int = 1_073_741_824,
    ) -> None:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            from cryptography.exceptions import InvalidTag
        except ImportError as exc:
            raise RuntimeError(
                "EncryptedFileBlobStore requires the 'secure-storage' extra."
            ) from exc
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("AES-256-GCM key must contain exactly 32 bytes.")
        if type(max_bytes) is not int or not 1 <= max_bytes <= 4_294_967_296:
            raise ValueError("max_bytes must be between 1 byte and 4 GiB.")
        directory = Path(root).expanduser()
        if directory.is_symlink():
            raise ValueError("Evidence storage directory must not be a symbolic link.")
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not directory.is_dir():
            raise ValueError("Evidence storage root must be a directory.")
        if os.name == "posix":
            os.chmod(directory, 0o700)
        self._root = directory.resolve()
        self._cipher = AESGCM(key)
        self._key_fingerprint = hashlib.sha256(key).digest()
        self._invalid_tag = InvalidTag
        self._max_bytes = max_bytes

    def _fsync_directory(self) -> None:
        if os.name != "posix":
            return
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        descriptor = os.open(self._root, flags)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    @staticmethod
    def _blob_path(storage_ref: str) -> str:
        if not isinstance(storage_ref, str) or len(storage_ref) != 32:
            raise ValueError("storage_ref must be a 32-character opaque identifier.")
        try:
            parsed = uuid.UUID(hex=storage_ref)
        except ValueError as exc:
            raise ValueError("storage_ref is malformed.") from exc
        if parsed.hex != storage_ref:
            raise ValueError("storage_ref is not canonical.")
        return f"{storage_ref}.blob"

    def put(self, content: bytes, *, media_type: str) -> str:
        if not isinstance(content, bytes):
            raise TypeError("Evidence content must be bytes.")
        if len(content) > self._max_bytes:
            raise ValueError("Evidence exceeds the configured encrypted-blob limit.")
        if not isinstance(media_type, str) or not _MEDIA_TYPE.fullmatch(media_type):
            raise ValueError("media_type must be a simple MIME type.")
        media_bytes = media_type.encode("ascii")
        if len(media_bytes) > _MAX_MEDIA_TYPE_BYTES:
            raise ValueError("media_type exceeds the 255-byte limit.")

        storage_ref = uuid.uuid4().hex
        nonce = os.urandom(_NONCE_BYTES)
        header = _HEADER.pack(_MAGIC, len(media_bytes)) + media_bytes + nonce
        ciphertext = self._cipher.encrypt(nonce, content, header)
        payload = header + ciphertext
        destination = self._root / self._blob_path(storage_ref)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".nexusai-", suffix=".tmp", dir=self._root
        )
        temporary = Path(temporary_name)
        try:
            if os.name == "posix":
                os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, destination)
            if os.name == "posix":
                os.chmod(destination, 0o600)
            self._fsync_directory()
            return storage_ref
        finally:
            temporary.unlink(missing_ok=True)

    def _put_with_reference(self, storage_ref: str, content: bytes, media_type: str) -> None:
        self._blob_path(storage_ref)
        if not isinstance(content, bytes) or len(content) > self._max_bytes:
            raise ValueError("Encrypted blob content exceeds the configured limit.")
        if not isinstance(media_type, str) or not _MEDIA_TYPE.fullmatch(media_type):
            raise ValueError("media_type must be a simple MIME type.")
        media_bytes = media_type.encode("ascii")
        if len(media_bytes) > _MAX_MEDIA_TYPE_BYTES:
            raise ValueError("media_type exceeds the 255-byte limit.")
        nonce = os.urandom(_NONCE_BYTES)
        header = _HEADER.pack(_MAGIC, len(media_bytes)) + media_bytes + nonce
        payload = header + self._cipher.encrypt(nonce, content, header)
        destination = self._root / self._blob_path(storage_ref)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".nexusai-rotate-", suffix=".tmp", dir=self._root,
        )
        temporary = Path(temporary_name)
        try:
            if os.name == "posix":
                os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, destination)
            if os.name == "posix":
                os.chmod(destination, 0o600)
            self._fsync_directory()
        finally:
            temporary.unlink(missing_ok=True)

    def reencrypt_to(self, destination_root: str | Path, new_key: bytes) -> "EncryptedFileBlobStore":
        """Copy every blob to a fresh store under a new key, preserving opaque refs.

        The source is never modified. Callers switch their configured root only
        after the returned store has been verified and durably backed up.
        """
        if not isinstance(new_key, bytes) or len(new_key) != 32:
            raise ValueError("New AES-256-GCM key must contain exactly 32 bytes.")
        if hashlib.sha256(new_key).digest() == self._key_fingerprint:
            raise ValueError("New encryption key must differ from the current key.")
        destination = Path(destination_root).expanduser()
        if destination.exists():
            raise ValueError("Re-encryption destination must not already exist.")
        resolved = destination.resolve(strict=False)
        if resolved == self._root or resolved.is_relative_to(self._root) or self._root.is_relative_to(resolved):
            raise ValueError("Re-encryption destination must not overlap the source store.")
        new_store = EncryptedFileBlobStore(destination, new_key, max_bytes=self._max_bytes)
        try:
            for source_path in self._root.glob("*.blob"):
                if source_path.is_symlink() or not source_path.is_file():
                    raise ValueError("Encrypted blob directory contains an unsafe entry.")
                storage_ref = source_path.stem
                flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
                if os.name == "posix":
                    flags |= getattr(os, "O_NOFOLLOW", 0)
                descriptor = os.open(source_path, flags)
                if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                    os.close(descriptor)
                    raise ValueError("Encrypted blob must be a regular file.")
                with os.fdopen(descriptor, "rb") as stream:
                    payload = stream.read(self._max_bytes + 1025)
                if len(payload) > self._max_bytes + 1024 or len(payload) < _HEADER.size + _NONCE_BYTES + 16:
                    raise ValueError("Encrypted blob is outside the configured size bounds.")
                magic, media_length = _HEADER.unpack(payload[:_HEADER.size])
                if magic != _MAGIC or not 1 <= media_length <= _MAX_MEDIA_TYPE_BYTES:
                    raise ValueError("Encrypted blob header is invalid.")
                header_end = _HEADER.size + media_length + _NONCE_BYTES
                header = payload[:header_end]
                media_type = payload[_HEADER.size:_HEADER.size + media_length].decode("ascii")
                if not _MEDIA_TYPE.fullmatch(media_type):
                    raise ValueError("Encrypted blob media type is invalid.")
                nonce = payload[header_end - _NONCE_BYTES:header_end]
                plaintext = self._cipher.decrypt(nonce, payload[header_end:], header)
                new_store._put_with_reference(storage_ref, plaintext, media_type)
                if new_store.get(storage_ref) != plaintext:
                    raise ValueError("Re-encrypted blob verification failed.")
            return new_store
        except Exception:
            shutil.rmtree(new_store._root, ignore_errors=True)
            raise

    def get(self, storage_ref: str) -> bytes:
        path = self._root / self._blob_path(storage_ref)
        if path.is_symlink():
            raise ValueError("Evidence blob path must not be a symbolic link.")
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        if os.name == "posix":
            flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(path, flags)
        except FileNotFoundError as exc:
            raise KeyError(storage_ref) from exc
        except OSError as exc:
            raise ValueError("Evidence blob could not be opened safely.") from exc
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            os.close(descriptor)
            raise ValueError("Evidence blob must be a regular file.")
        with os.fdopen(descriptor, "rb") as stream:
            payload = stream.read(self._max_bytes + 1024)
        if len(payload) > self._max_bytes + 1024:
            raise ValueError("Encrypted evidence blob exceeds its configured size limit.")
        if len(payload) < _HEADER.size + _NONCE_BYTES + 16:
            raise ValueError("Encrypted evidence blob is truncated.")
        magic, media_length = _HEADER.unpack(payload[:_HEADER.size])
        if magic != _MAGIC or not 1 <= media_length <= _MAX_MEDIA_TYPE_BYTES:
            raise ValueError("Encrypted evidence blob header is invalid.")
        header_end = _HEADER.size + media_length + _NONCE_BYTES
        if len(payload) < header_end + 16:
            raise ValueError("Encrypted evidence blob is truncated.")
        header = payload[:header_end]
        try:
            media_type = payload[_HEADER.size: _HEADER.size + media_length].decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("Encrypted evidence blob media type is invalid.") from exc
        if not _MEDIA_TYPE.fullmatch(media_type):
            raise ValueError("Encrypted evidence blob media type is invalid.")
        nonce = payload[header_end - _NONCE_BYTES:header_end]
        try:
            plaintext = self._cipher.decrypt(nonce, payload[header_end:], header)
        except self._invalid_tag as exc:
            raise ValueError("Evidence authentication failed; key or ciphertext is invalid.") from exc
        if len(plaintext) > self._max_bytes:
            raise ValueError("Decrypted evidence exceeds its configured size limit.")
        return plaintext

    def delete(self, storage_ref: str) -> None:
        path = self._root / self._blob_path(storage_ref)
        if path.is_symlink():
            raise ValueError("Evidence blob path must not be a symbolic link.")
        try:
            path.unlink()
        except FileNotFoundError as exc:
            raise KeyError(storage_ref) from exc
        self._fsync_directory()
