import json
import pytest

from nexusai.adapters.normalizers import OutputParseError
from nexusai.adapters.normalizers_additional import (
    normalize_generic_json,
    normalize_generic_jsonl,
    normalize_projectdiscovery_jsonl,
    normalize_sbom_json,
    normalize_text_lines,
)


@pytest.mark.parametrize("tool_id", [
    "amass", "subfinder", "naabu", "dnsx", "katana", "tlsx", "gau",
    "whatweb", "owasp-zap", "nikto", "testssl", "ffuf", "feroxbuster",
    "schemathesis", "wafw00f", "syft",
])
def test_generic_json_import_preserves_untrusted_status(tool_id):
    result = normalize_generic_json(tool_id, json.dumps({
        "results": [{"name": "sample", "target": "example.test", "severity": "high"}]
    }))
    assert len(result) == 1
    assert result[0].tool_id == tool_id
    assert result[0].trust == "tool_reported"


def test_projectdiscovery_jsonl_is_discovery_not_vulnerability():
    result = normalize_projectdiscovery_jsonl(
        "naabu", '{"host":"192.0.2.10","port":443}'
    )
    assert result[0].severity.value == "informational"
    assert result[0].target == "192.0.2.10:443"


def test_generic_jsonl_is_bounded_and_untrusted():
    result = normalize_generic_jsonl("feroxbuster", '{"url":"https://example.test"}')
    assert result[0].trust == "tool_reported"
    with pytest.raises(OutputParseError):
        normalize_generic_jsonl("feroxbuster", '{"url":"x"}\n{"url":"y"}', max_records=1)


def test_text_lines_are_imported_as_informational():
    result = normalize_text_lines("gau", "https://example.test/a\nhttps://example.test/b")
    assert len(result) == 2
    assert all(item.severity.value == "informational" for item in result)


def test_syft_cyclonedx_and_spdx_are_inventory_not_vulnerability():
    cyclonedx = normalize_sbom_json("syft", json.dumps({
        "components": [{"name": "libdemo", "version": "1.2"}]
    }))
    spdx = normalize_sbom_json("syft", json.dumps({
        "packages": [{"name": "libdemo", "versionInfo": "1.2", "SPDXID": "SPDXRef-1"}]
    }))
    assert len(cyclonedx) == len(spdx) == 1
    assert all(item.severity.value == "informational" for item in cyclonedx + spdx)


def test_generic_import_rejects_unknown_tool_and_oversize():
    with pytest.raises(ValueError):
        normalize_generic_json("unknown-tool", "{}")
    with pytest.raises(OutputParseError):
        normalize_generic_json("amass", "{}", max_bytes=1)


def test_generic_xml_import_and_entity_rejection():
    from nexusai.adapters.normalizers_additional import normalize_generic_xml
    xml = '<OWASPZAPReport><site><alerts><alertitem><pluginid>100</pluginid><alert>Example alert</alert><riskdesc>High</riskdesc><desc>Details</desc><uri>https://example.test</uri></alertitem></alerts></site></OWASPZAPReport>'
    result = normalize_generic_xml("owasp-zap", xml)
    assert len(result) == 1 and result[0].tool_id == "owasp-zap"
    with pytest.raises(OutputParseError):
        normalize_generic_xml("owasp-zap", '<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x/>')


def test_cli_imports_additional_formats(tmp_path, capsys):
    from nexusai.cli.main import main
    source = tmp_path / "subdomains.jsonl"
    source.write_text('{"host":"example.test"}\\n', encoding="utf-8")
    assert main([
        "import-output", "--tool", "subfinder", "--format", "projectdiscovery-jsonl",
        "--input", str(source), "--output", "-"
    ]) == 0
    output = capsys.readouterr().out
    assert '"tool_id": "subfinder"' in output
    assert '"trust": "tool_reported"' in output

    sbom = tmp_path / "sbom.json"
    sbom.write_text('{"components":[{"name":"demo","version":"1.0"}]}', encoding="utf-8")
    assert main([
        "import-output", "--tool", "syft", "--format", "sbom-json",
        "--input", str(sbom), "--output", "-"
    ]) == 0
    assert '"Software inventory component' in capsys.readouterr().out
