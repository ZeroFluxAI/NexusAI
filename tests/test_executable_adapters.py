import pytest

from nexusai.adapters.catalog import TOOL_CATALOG
from nexusai.adapters.executable import (
    AdapterInputError,
    EXECUTABLE_ADAPTERS,
)


def _parameters(tool_id: str) -> dict[str, str]:
    if tool_id in {"httpx", "katana", "whatweb", "nuclei", "owasp-zap", "nikto", "feroxbuster", "wafw00f"}:
        return {"url": "https://example.org"}
    if tool_id == "schemathesis":
        return {"schema_url": "https://example.org/openapi.json"}
    if tool_id in {"semgrep", "gitleaks", "trufflehog", "bandit", "osv-scanner", "trivy", "checkov", "syft", "grype"}:
        return {"input_path": "/workspace/source"}
    if tool_id == "ffuf":
        return {"url": "https://example.org", "wordlist": "/workspace/wordlist.txt"}
    return {"target": "example.org"}


def test_executable_registry_covers_catalog_exactly():
    assert set(EXECUTABLE_ADAPTERS.tool_ids) == {item.tool_id for item in TOOL_CATALOG}
    assert len(EXECUTABLE_ADAPTERS.tool_ids) == 27


@pytest.mark.parametrize("tool_id", [item.tool_id for item in TOOL_CATALOG])
def test_every_catalog_adapter_builds_a_valid_shell_free_command(tool_id):
    command = EXECUTABLE_ADAPTERS.build(tool_id, _parameters(tool_id))
    assert command.tool_id == tool_id
    assert command.argv[0] == command.executable
    assert command.executable.startswith("/")
    assert command.output_format in next(
        item.output_formats for item in TOOL_CATALOG if item.tool_id == tool_id
    )
    assert all("\\x00" not in arg for arg in command.argv)
    assert all(arg not in {";", "&&", "||", "|"} for arg in command.argv)


@pytest.mark.parametrize("parameters", [
    {"target": "example.org;id"},
    {"target": "-o/tmp/pwned"},
    {"target": "127.0.0.1/../../etc"},
    {"target": "169.254.169.254"},
    {"target": "example.org", "extra": "arbitrary-flag"},
])
def test_target_adapters_reject_shell_syntax_options_and_unexpected_fields(parameters):
    with pytest.raises(AdapterInputError):
        EXECUTABLE_ADAPTERS.build("nmap", parameters)


def test_web_adapters_reject_credentials_and_non_http_schemes():
    with pytest.raises(AdapterInputError):
        EXECUTABLE_ADAPTERS.build("httpx", {"url": "https://user:pass@example.org"})
    with pytest.raises(AdapterInputError):
        EXECUTABLE_ADAPTERS.build("httpx", {"url": "file:///etc/passwd"})


def test_local_adapters_reject_path_traversal_and_relative_paths():
    with pytest.raises(AdapterInputError):
        EXECUTABLE_ADAPTERS.build("semgrep", {"input_path": "/workspace/../etc"})
    with pytest.raises(AdapterInputError):
        EXECUTABLE_ADAPTERS.build("semgrep", {"input_path": "workspace/source"})


def test_nmap_port_parser_rejects_invalid_or_out_of_range_ports():
    for value in ("0", "65536", "80-", "90-10", "80,,443", "1,2," + "3," * 100):
        with pytest.raises(AdapterInputError):
            EXECUTABLE_ADAPTERS.build("nmap", {"target": "example.org", "ports": value})


def test_command_builder_does_not_execute_processes(monkeypatch):
    import subprocess

    def forbidden(*args, **kwargs):
        raise AssertionError("Adapter argv construction must never execute a process.")

    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    command = EXECUTABLE_ADAPTERS.build("nmap", {"target": "example.org"})
    assert command.argv[-1] == "example.org"



def test_web_adapters_reject_paths_queries_nonstandard_ports_and_metadata_hosts():
    for value in (
        "https://example.org/admin",
        "https://example.org/?token=secret",
        "https://example.org:8443",
        "https://169.254.169.254",
    ):
        with pytest.raises(AdapterInputError):
            EXECUTABLE_ADAPTERS.build("httpx", {"url": value})


def test_schemathesis_accepts_safe_schema_path_and_emits_collected_junit_file():
    command = EXECUTABLE_ADAPTERS.build(
        "schemathesis", {"schema_url": "https://example.org/openapi.json"}
    )
    assert "--report-junit-path" in command.argv
    assert "/output/schemathesis.xml" in command.argv
    with pytest.raises(AdapterInputError):
        EXECUTABLE_ADAPTERS.build(
            "schemathesis", {"schema_url": "https://example.org/../private.yaml"}
        )


def test_nmap_explicit_port_range_is_capped():
    with pytest.raises(AdapterInputError, match="1000 explicit ports"):
        EXECUTABLE_ADAPTERS.build("nmap", {"target": "example.org", "ports": "1-1001"})
