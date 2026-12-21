import io
import json
import zipfile

import pytest

from nexusai.intelligence.sharphound import parse_sharphound_zip


def archive(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zipped:
        for name, content in entries:
            zipped.writestr(name, content)
    return buffer.getvalue()


def test_imports_sharphound_json_files_from_zip_without_extraction():
    users = json.dumps({
        "data": [{"ObjectIdentifier": "S-1-5-21-1-1001", "Properties": {"name": "alice"}}],
        "meta": {"count": 1, "dataType": "users", "version": 6},
    })
    groups = json.dumps({
        "data": [{
            "ObjectIdentifier": "S-1-5-21-1-2001",
            "Properties": {"name": "admins"},
            "Members": [{"ObjectIdentifier": "S-1-5-21-1-1001", "ObjectType": "User"}],
        }],
        "meta": {"count": 1, "dataType": "groups", "version": 6},
    })
    signals = parse_sharphound_zip(archive([
        ("collection/users.json", users),
        ("collection/groups.json", groups),
        ("collection/compstatus.csv", "ignored"),
    ]))
    assert len(signals) == 3


def test_rejects_bad_zip_traversal_nested_zip_and_empty_archive():
    with pytest.raises(ValueError, match="valid ZIP"):
        parse_sharphound_zip(b"not a zip")
    with pytest.raises(ValueError, match="unsafe entry path"):
        parse_sharphound_zip(archive([("../users.json", "{}")]))
    with pytest.raises(ValueError, match="Nested ZIP"):
        parse_sharphound_zip(archive([("nested.zip", b"nested")]))
    with pytest.raises(ValueError, match="no JSON"):
        parse_sharphound_zip(archive([("readme.txt", "nothing")] ))
    with pytest.raises(TypeError):
        parse_sharphound_zip("not bytes")
