import os
import stat
from pathlib import Path

import pytest

from nexusai.evidence.encrypted_file_store import EncryptedFileBlobStore


def test_encrypted_blob_round_trip_and_owner_only_permissions(tmp_path: Path):
    root = tmp_path / "evidence"
    key = b"K" * 32
    store = EncryptedFileBlobStore(root, key)
    plaintext = b"highly sensitive scanner evidence"
    reference = store.put(plaintext, media_type="text/plain")

    blob = root / f"{reference}.blob"
    ciphertext = blob.read_bytes()
    assert plaintext not in ciphertext
    assert store.get(reference) == plaintext
    assert store.encrypted_at_rest is True
    assert store.access_controlled is True
    if os.name == "posix":
        assert stat.S_IMODE(root.stat().st_mode) == 0o700
        assert stat.S_IMODE(blob.stat().st_mode) == 0o600


def test_wrong_key_and_modified_ciphertext_fail_authentication(tmp_path: Path):
    root = tmp_path / "encrypted"
    writer = EncryptedFileBlobStore(root, b"A" * 32)
    reference = writer.put(b"secret evidence", media_type="application/octet-stream")

    reader = EncryptedFileBlobStore(root, b"B" * 32)
    with pytest.raises(ValueError, match="authentication failed"):
        reader.get(reference)

    blob = root / f"{reference}.blob"
    modified = bytearray(blob.read_bytes())
    modified[-1] ^= 0x01
    blob.write_bytes(modified)
    with pytest.raises(ValueError, match="authentication failed"):
        writer.get(reference)


def test_encrypted_store_rejects_invalid_keys_types_and_size(tmp_path: Path):
    with pytest.raises(ValueError, match="exactly 32 bytes"):
        EncryptedFileBlobStore(tmp_path / "bad-key", b"short")
    store = EncryptedFileBlobStore(tmp_path / "limited", b"C" * 32, max_bytes=4)
    with pytest.raises(ValueError, match="blob limit"):
        store.put(b"12345", media_type="text/plain")
    with pytest.raises(ValueError, match="MIME type"):
        store.put(b"ok", media_type="text/plain\\nX-Injected: yes")
    with pytest.raises(TypeError, match="bytes"):
        store.put("not bytes", media_type="text/plain")


def test_encrypted_store_rejects_traversal_and_symlink_blob(tmp_path: Path):
    root = tmp_path / "evidence"
    store = EncryptedFileBlobStore(root, b"D" * 32)
    with pytest.raises(ValueError, match="opaque identifier"):
        store.get("../outside")

    outside = tmp_path / "outside.txt"
    outside.write_text("do not touch", encoding="utf-8")
    reference = "a" * 32
    link = root / f"{reference}.blob"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("Symlink creation is unavailable on this platform.")
    with pytest.raises(ValueError, match="symbolic link"):
        store.get(reference)
    with pytest.raises(ValueError, match="symbolic link"):
        store.delete(reference)
    assert outside.read_text(encoding="utf-8") == "do not touch"
