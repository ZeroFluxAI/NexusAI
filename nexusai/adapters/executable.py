"""Strict, shell-free executable command adapters for the curated tool catalog.

These adapters only validate input and construct argv. They never spawn a
process. A trusted isolated WorkerSupervisor is the only supported execution
path; the control plane must not call subprocess from this module.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Callable, Mapping
from urllib.parse import unquote, urlsplit

from nexusai.adapters.catalog import TOOL_CATALOG, ToolDefinition


class AdapterInputError(ValueError):
    """Raised when adapter input does not match its narrow command contract."""


@dataclass(frozen=True, slots=True)
class AdapterCommand:
    tool_id: str
    executable: str
    argv: tuple[str, ...]
    output_format: str

    def __post_init__(self) -> None:
        if (
            not isinstance(self.tool_id, str) or not self.tool_id.strip()
            or not isinstance(self.executable, str) or not self.executable.startswith("/")
        ):
            raise AdapterInputError("Adapter command identity and absolute executable are required.")
        if not isinstance(self.argv, tuple) or not self.argv or self.argv[0] != self.executable:
            raise AdapterInputError("argv must be an immutable tuple beginning with the absolute executable.")
        if (
            not isinstance(self.output_format, str) or not self.output_format.strip()
            or any(not isinstance(arg, str) or not arg or "\\x00" in arg or len(arg) > 4096 for arg in self.argv)
        ):
            raise AdapterInputError("Command output format and arguments must be non-empty bounded strings.")


@dataclass(frozen=True, slots=True)
class ToolCommandPolicy:
    executable: str
    build: Callable[[Mapping[str, object]], tuple[tuple[str, ...], str]]
    required: frozenset[str]
    optional: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not isinstance(self.executable, str) or not self.executable.startswith("/"):
            raise AdapterInputError("Tool policy executable must be an absolute path.")
        if not callable(self.build):
            raise AdapterInputError("Tool policy builder must be callable.")
        for field_name, fields in (("required", self.required), ("optional", self.optional)):
            if (
                not isinstance(fields, frozenset)
                or any(not isinstance(item, str) or not item.strip() for item in fields)
            ):
                raise AdapterInputError(f"Tool policy {field_name} fields must be immutable non-empty strings.")
        if self.required & self.optional:
            raise AdapterInputError("Tool policy required and optional fields must not overlap.")


def _target(value: object) -> str:
    if not isinstance(value, str) or not value or value != value.strip() or len(value) > 253:
        raise AdapterInputError("target must be a bounded, trimmed hostname or IP address.")
    if any(ord(ch) < 33 for ch in value) or any(ch in value for ch in "/\\@?#"):
        raise AdapterInputError("target contains URL syntax, whitespace or control characters.")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        address = None
    if address is not None:
        metadata_addresses = {
            ipaddress.ip_address("169.254.169.254"),
            ipaddress.ip_address("169.254.170.2"),
            ipaddress.ip_address("100.100.100.200"),
            ipaddress.ip_address("168.63.129.16"),
            ipaddress.ip_address("fd00:ec2::254"),
        }
        if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None:
            raise AdapterInputError("Scoped IPv6 addresses are not valid tool targets.")
        mapped = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) else None
        if address in metadata_addresses or mapped in metadata_addresses:
            raise AdapterInputError("Cloud metadata service addresses are never valid tool targets.")
        return address.compressed
    try:
        host = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise AdapterInputError("target is not a valid IDNA hostname.") from exc
    if len(host) > 253 or not host or any(
        not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
        or not re.fullmatch(r"[a-z0-9-]+", label)
        for label in host.split(".")
    ):
        raise AdapterInputError("target is not a valid DNS hostname or IP literal.")
    if host.split(".")[-1].isdigit():
        raise AdapterInputError("ambiguous numeric hostname is not permitted.")
    if host in {"metadata", "metadata.google.internal", "metadata.google", "instance-data"}:
        raise AdapterInputError("Cloud metadata hostnames are never valid tool targets.")
    return host


def _url(value: object, *, allow_path: bool = False) -> str:
    if not isinstance(value, str) or len(value) > 2048 or value != value.strip():
        raise AdapterInputError("url must be a bounded, trimmed HTTP(S) URL.")
    parsed = urlsplit(value)
    if (
        parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname
        or parsed.username is not None or parsed.password is not None
        or "@" in parsed.netloc or "\\" in value
    ):
        raise AdapterInputError("Only credential-free HTTP(S) URLs are accepted.")
    decoded_path = unquote(parsed.path)
    repeatedly_decoded_path = unquote(decoded_path)
    if (
        parsed.fragment or parsed.query or any(ord(ch) < 33 for ch in value)
        or any(ord(ch) < 32 for ch in decoded_path)
        or (not allow_path and parsed.path not in {"", "/"})
        or (allow_path and (
            not parsed.path.startswith("/") or parsed.path.startswith("//")
            or "\\" in decoded_path or "\\" in repeatedly_decoded_path
            or any(part in {".", ".."} for part in decoded_path.split("/"))
            or any(part in {".", ".."} for part in repeatedly_decoded_path.split("/"))
        ))
    ):
        raise AdapterInputError("URL path/query/fragment is outside the adapter's allowed origin/schema contract.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise AdapterInputError("URL port is invalid.") from exc
    expected_port = 443 if parsed.scheme.lower() == "https" else 80
    if port is not None and port != expected_port:
        raise AdapterInputError("Only default HTTP/HTTPS ports are accepted.")
    host = _target(parsed.hostname)
    authority = f"[{host}]" if ":" in host else host
    origin = f"{parsed.scheme.lower()}://{authority}"
    return origin + parsed.path if allow_path else origin


def _ports(value: object) -> str:
    if not isinstance(value, str) or len(value) > 128 or not re.fullmatch(r"[0-9, -]+", value):
        raise AdapterInputError("ports must be a bounded numeric port/range expression.")
    items = value.split(",")
    if len(items) > 64:
        raise AdapterInputError("Too many port entries.")
    total_ports = 0
    for item in items:
        part = item.strip()
        if not part:
            raise AdapterInputError("Empty port entry.")
        bounds = part.split("-")
        if len(bounds) > 2 or any(not x.isdigit() for x in bounds):
            raise AdapterInputError("Invalid port range.")
        nums = [int(x) for x in bounds]
        if any(n < 1 or n > 65535 for n in nums) or (len(nums) == 2 and nums[0] > nums[1]):
            raise AdapterInputError("Port is outside 1..65535 or range is reversed.")
        total_ports += nums[-1] - nums[0] + 1 if len(nums) == 2 else 1
        if total_ports > 1000:
            raise AdapterInputError("At most 1000 explicit ports may be requested per adapter invocation.")
    return value


def _path(value: object) -> str:
    if not isinstance(value, str) or not value.startswith("/") or len(value) > 512:
        raise AdapterInputError("input_path must be an absolute worker-local path.")
    path = PurePosixPath(value)
    if str(path) != value or ".." in path.parts or path == PurePosixPath("/"):
        raise AdapterInputError("input_path must be normalized and non-root.")
    return value


def _one_target(flag: str, *, extra: tuple[str, ...] = (), url: bool = False):
    def build(data: Mapping[str, object]):
        value = _url(data["url"]) if url else _target(data["target"])
        return (extra + (flag, value), "jsonl")
    return build


def _domain_flag(flag: str, *extra: str):
    def build(data: Mapping[str, object]):
        value = _target(data["target"])
        return (extra + (flag, value), "jsonl")
    return build


def _nmap(data: Mapping[str, object]):
    target = _target(data["target"])
    if "ports" in data:
        return (("-n", "-Pn", "-sV", "-p", _ports(data["ports"]), "-oX", "-", target), "xml")
    return (("-n", "-Pn", "-sV", "--top-ports", "1000", "-oX", "-", target), "xml")


def _builders() -> dict[str, ToolCommandPolicy]:
    policies: dict[str, ToolCommandPolicy] = {}
    def add(tool: str, binary: str, builder, required=("target",), optional=()):
        policies[tool] = ToolCommandPolicy(binary, builder, frozenset(required), frozenset(optional))
    add("nmap", "/usr/bin/nmap", _nmap, optional=("ports",))
    add("amass", "/usr/local/bin/amass", lambda d: (("enum", "-d", _target(d["target"]), "-json", "/output/amass.json"), "json"))
    add("subfinder", "/usr/local/bin/subfinder", lambda d: (("-d", _target(d["target"]), "-json", "-o", "/output/subfinder.jsonl"), "jsonl"))
    add("httpx", "/usr/local/bin/httpx", lambda d: (("-u", _url(d["url"]), "-json", "-silent", "-o", "/output/httpx.jsonl"), "jsonl"), required=("url",))
    add("naabu", "/usr/local/bin/naabu", lambda d: (("-host", _target(d["target"]), "-json", "-o", "/output/naabu.json"), "json"))
    add("dnsx", "/usr/local/bin/dnsx", lambda d: (("-d", _target(d["target"]), "-json"), "jsonl"))
    add("katana", "/usr/local/bin/katana", lambda d: (("-u", _url(d["url"]), "-jsonl", "-o", "/output/katana.jsonl"), "jsonl"), required=("url",))
    add("tlsx", "/usr/local/bin/tlsx", lambda d: (("-u", _target(d["target"]), "-json", "-o", "/output/tlsx.jsonl"), "jsonl"))
    add("gau", "/usr/local/bin/gau", lambda d: (("--subs", _target(d["target"])), "text"))
    add("whatweb", "/usr/bin/whatweb", lambda d: (("--log-json=-", _url(d["url"])), "json"), required=("url",))
    add("nuclei", "/usr/local/bin/nuclei", lambda d: (("-target", _url(d["url"]), "-jsonl", "-no-color", "-output", "/output/nuclei.jsonl"), "jsonl"), required=("url",))
    add("owasp-zap", "/usr/local/bin/zap-baseline.py", lambda d: (("-t", _url(d["url"]), "-J", "/output/zap.json", "-I"), "json"), required=("url",))
    add("nikto", "/usr/bin/nikto", lambda d: (("-host", _url(d["url"]), "-Format", "json", "-output", "/output/nikto.json"), "json"), required=("url",))
    add("testssl", "/usr/local/bin/testssl.sh", lambda d: (("--jsonfile", "/output/testssl.json", "--quiet", _target(d["target"])), "json"), required=("target",))
    add("ffuf", "/usr/local/bin/ffuf", lambda d: (("-u", _url(d["url"]), "-w", _path(d["wordlist"]), "-of", "json", "-o", "/output/ffuf.json"), "json"), required=("url","wordlist"))
    add("feroxbuster", "/usr/local/bin/feroxbuster", lambda d: (("-u", _url(d["url"]), "--json", "--output", "/output/ferox.json"), "json"), required=("url",))
    add("schemathesis", "/usr/local/bin/schemathesis", lambda d: (("run", _url(d["schema_url"], allow_path=True), "--report", "junit", "--report-junit-path", "/output/schemathesis.xml"), "junit"), required=("schema_url",))
    add("wafw00f", "/usr/local/bin/wafw00f", lambda d: (("-a", "-o", "/output/waf.json", "-f", "json", _url(d["url"])), "json"), required=("url",))
    add("semgrep", "/usr/local/bin/semgrep", lambda d: (("scan", "--json", "--metrics=off", "--output", "/output/semgrep.json", _path(d["input_path"])), "json"), required=("input_path",))
    add("gitleaks", "/usr/local/bin/gitleaks", lambda d: (("dir", _path(d["input_path"]), "--report-format", "json", "--report-path", "/output/gitleaks.json", "--no-banner"), "json"), required=("input_path",))
    add("trufflehog", "/usr/local/bin/trufflehog", lambda d: (("filesystem", _path(d["input_path"]), "--json", "--no-verification"), "jsonl"), required=("input_path",))
    add("bandit", "/usr/local/bin/bandit", lambda d: (("-r", _path(d["input_path"]), "-f", "json", "-o", "/output/bandit.json"), "json"), required=("input_path",))
    add("osv-scanner", "/usr/local/bin/osv-scanner", lambda d: (("scan", "source", "-r", _path(d["input_path"]), "--format", "json"), "json"), required=("input_path",))
    add("trivy", "/usr/local/bin/trivy", lambda d: (("fs", "--format", "json", "--output", "/output/trivy.json", _path(d["input_path"])), "json"), required=("input_path",))
    add("checkov", "/usr/local/bin/checkov", lambda d: (("-d", _path(d["input_path"]), "-o", "json", "--output-file-path", "/output", "--output-file-name", "checkov.json"), "json"), required=("input_path",))
    add("syft", "/usr/local/bin/syft", lambda d: ((_path(d["input_path"]), "-o", "cyclonedx-json=/output/syft.json"), "cyclonedx-json"), required=("input_path",))
    add("grype", "/usr/local/bin/grype", lambda d: ((_path(d["input_path"]), "-o", "json"), "json"), required=("input_path",))
    return policies


class ExecutableAdapterRegistry:
    """Build exact argv for every catalog tool; no shell or process execution."""

    def __init__(self, policies: Mapping[str, ToolCommandPolicy] | None = None) -> None:
        self._catalog = {item.tool_id: item for item in TOOL_CATALOG}
        self._policies = dict(policies or _builders())
        if set(self._policies) != set(self._catalog):
            raise ValueError("Executable adapter policies must cover the complete tool catalog exactly.")
        for tool_id, policy in self._policies.items():
            if not isinstance(policy, ToolCommandPolicy) or not policy.executable.startswith("/"):
                raise ValueError(f"Invalid executable adapter policy: {tool_id}")

    @property
    def tool_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._policies))

    def executable_for(self, tool_id: str) -> str:
        """Return the only executable permitted for a catalog tool."""
        try:
            return self._policies[tool_id].executable
        except KeyError as exc:
            raise KeyError(f"Unknown tool: {tool_id}") from exc

    def build(self, tool_id: str, parameters: Mapping[str, object]) -> AdapterCommand:
        if tool_id not in self._catalog:
            raise KeyError(f"Unknown tool: {tool_id}")
        if not isinstance(parameters, Mapping):
            raise AdapterInputError("parameters must be a mapping.")
        policy = self._policies[tool_id]
        keys = set(parameters)
        if keys - policy.required - policy.optional or policy.required - keys:
            raise AdapterInputError("Parameters do not match this adapter's declared input contract.")
        args, output_format = policy.build(parameters)
        definition: ToolDefinition = self._catalog[tool_id]
        if output_format not in definition.output_formats:
            raise AdapterInputError("Adapter output format is not declared by the tool catalog.")
        argv = (policy.executable, *args)
        return AdapterCommand(tool_id, policy.executable, argv, output_format)


EXECUTABLE_ADAPTERS = ExecutableAdapterRegistry()
