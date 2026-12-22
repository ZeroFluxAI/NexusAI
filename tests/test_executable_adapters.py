import pytest

from nexusai.adapters.catalog import TOOL_CATALOG
from nexusai.adapters.executable import (
    AdapterCommand,
    AdapterInputError,
    ToolCommandPolicy,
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
    assert "https://example.org/openapi.json" in command.argv
    assert "--report-junit-path" in command.argv
    assert "/output/schemathesis.xml" in command.argv
    with pytest.raises(AdapterInputError):
        EXECUTABLE_ADAPTERS.build(
            "schemathesis", {"schema_url": "https://example.org/../private.yaml"}
        )


def test_nmap_explicit_port_range_is_capped():
    with pytest.raises(AdapterInputError, match="1000 explicit ports"):
        EXECUTABLE_ADAPTERS.build("nmap", {"target": "example.org", "ports": "1-1001"})



@pytest.mark.parametrize("target", [
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "168.63.129.16",
    "fd00:ec2::254",
    "::ffff:169.254.169.254",
])
def test_target_adapter_rejects_cloud_metadata_addresses(target):
    with pytest.raises(AdapterInputError, match="metadata"):
        EXECUTABLE_ADAPTERS.build("nmap", {"target": target})


def test_target_adapter_accepts_valid_ipv4_ipv6_and_idna_hostname():
    assert EXECUTABLE_ADAPTERS.build("nmap", {"target": "192.0.2.10"}).argv[-1] == "192.0.2.10"
    assert EXECUTABLE_ADAPTERS.build("nmap", {"target": "2001:db8::1"}).argv[-1] == "2001:db8::1"
    assert EXECUTABLE_ADAPTERS.build("nmap", {"target": "xn--bcher-kva.example"}).argv[-1] == "xn--bcher-kva.example"



@pytest.mark.parametrize("url", [
    "https://example.org/%2e%2e/private.yaml",
    "https://example.org/%252e%252e/private.yaml",
    "https://metadata.google.internal/openapi.json",
])
def test_schema_url_rejects_encoded_traversal_and_metadata_hostnames(url):
    with pytest.raises(AdapterInputError):
        EXECUTABLE_ADAPTERS.build("schemathesis", {"schema_url": url})


def test_target_adapter_rejects_scoped_ipv6_address():
    with pytest.raises(AdapterInputError, match="Scoped IPv6"):
        EXECUTABLE_ADAPTERS.build("nmap", {"target": "fe80::1%eth0"})



def test_adapter_command_rejects_mutable_or_malformed_command_contracts():
    with pytest.raises(AdapterInputError, match="immutable tuple"):
        AdapterCommand("nmap", "/usr/bin/nmap", ["/usr/bin/nmap", "-n"], "xml")
    with pytest.raises(AdapterInputError, match="absolute path"):
        ToolCommandPolicy("nmap", lambda _data: ((), "json"), frozenset({"target"}))
    with pytest.raises(AdapterInputError, match="must not overlap"):
        ToolCommandPolicy(
            "/usr/bin/nmap", lambda _data: ((), "xml"),
            frozenset({"target"}), frozenset({"target"}),
        )



def test_adapter_command_rejects_actual_nul_bytes():
    with pytest.raises(AdapterInputError, match="arguments"):
        AdapterCommand("nmap", "/usr/bin/nmap", ("/usr/bin/nmap", "bad\x00arg"), "xml")
