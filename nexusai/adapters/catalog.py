"""Curated Phase 1 tool catalog; entries are metadata, never executable authority."""
from __future__ import annotations
from dataclasses import dataclass
from nexusai.core.models import RiskLevel

@dataclass(frozen=True, slots=True)
class ToolDefinition:
    tool_id: str
    name: str
    category: str
    repository: str
    execution_mode: str
    risk_level: RiskLevel
    output_formats: tuple[str, ...]
    status: str = "catalog_only"

    def __post_init__(self) -> None:
        for field in ("tool_id", "name", "category", "repository", "execution_mode"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} is required.")
        if self.tool_id != self.tool_id.lower() or not all(c.isalnum() or c in "-_" for c in self.tool_id):
            raise ValueError("tool_id must be a lowercase slug.")
        if not self.repository.startswith("https://github.com/"):
            raise ValueError("repository must be a canonical GitHub URL.")
        if self.execution_mode not in {"passive", "active", "local", "hybrid"}:
            raise ValueError("Unsupported execution mode.")
        if not isinstance(self.risk_level, RiskLevel):
            raise TypeError("risk_level must be a RiskLevel.")
        if not self.output_formats or any(not isinstance(x, str) or not x.strip() for x in self.output_formats):
            raise ValueError("At least one output format is required.")
        if self.status != "catalog_only":
            raise ValueError("Catalog entries cannot declare themselves enabled.")

# Risk is a maximum planned operation class, not a permission grant.
TOOL_CATALOG = (
    ToolDefinition("nmap","Nmap","network-discovery","https://github.com/nmap/nmap","active",RiskLevel.HIGH,("text","xml")),
    ToolDefinition("amass","OWASP Amass","attack-surface","https://github.com/owasp-amass/amass","hybrid",RiskLevel.MODERATE,("json","text")),
    ToolDefinition("subfinder","Subfinder","attack-surface","https://github.com/projectdiscovery/subfinder","passive",RiskLevel.READ_ONLY,("jsonl","text")),
    ToolDefinition("httpx","ProjectDiscovery httpx","http-probing","https://github.com/projectdiscovery/httpx","active",RiskLevel.MODERATE,("jsonl","text")),
    ToolDefinition("naabu","Naabu","network-discovery","https://github.com/projectdiscovery/naabu","active",RiskLevel.HIGH,("json","text")),
    ToolDefinition("dnsx","dnsx","dns","https://github.com/projectdiscovery/dnsx","active",RiskLevel.LOW,("jsonl","text")),
    ToolDefinition("katana","Katana","web-crawling","https://github.com/projectdiscovery/katana","active",RiskLevel.MODERATE,("jsonl","text")),
    ToolDefinition("tlsx","tlsx","tls","https://github.com/projectdiscovery/tlsx","active",RiskLevel.LOW,("jsonl","text")),
    ToolDefinition("gau","GetAllURLs","url-discovery","https://github.com/lc/gau","passive",RiskLevel.READ_ONLY,("text",)),
    ToolDefinition("whatweb","WhatWeb","web-fingerprinting","https://github.com/urbanadventurer/WhatWeb","active",RiskLevel.LOW,("json","text")),
    ToolDefinition("nuclei","Nuclei","vulnerability-detection","https://github.com/projectdiscovery/nuclei","active",RiskLevel.HIGH,("jsonl","text")),
    ToolDefinition("owasp-zap","OWASP ZAP","web-dast","https://github.com/zaproxy/zaproxy","active",RiskLevel.HIGH,("json","xml","html")),
    ToolDefinition("nikto","Nikto","web-dast","https://github.com/sullo/nikto","active",RiskLevel.HIGH,("json","text")),
    ToolDefinition("testssl","testssl.sh","tls","https://github.com/testssl/testssl.sh","active",RiskLevel.MODERATE,("json","text")),
    ToolDefinition("ffuf","ffuf","web-content-discovery","https://github.com/ffuf/ffuf","active",RiskLevel.HIGH,("json","csv")),
    ToolDefinition("feroxbuster","feroxbuster","web-content-discovery","https://github.com/epi052/feroxbuster","active",RiskLevel.HIGH,("json","text")),
    ToolDefinition("schemathesis","Schemathesis","api-testing","https://github.com/schemathesis/schemathesis","active",RiskLevel.HIGH,("junit","json")),
    ToolDefinition("wafw00f","WAFW00F","web-fingerprinting","https://github.com/EnableSecurity/wafw00f","active",RiskLevel.LOW,("json","text")),
    ToolDefinition("semgrep","Semgrep","sast","https://github.com/semgrep/semgrep","local",RiskLevel.LOW,("sarif","json")),
    ToolDefinition("gitleaks","Gitleaks","secret-detection","https://github.com/gitleaks/gitleaks","local",RiskLevel.LOW,("json","sarif")),
    ToolDefinition("trufflehog","TruffleHog","secret-detection","https://github.com/trufflesecurity/trufflehog","local",RiskLevel.LOW,("jsonl",)),
    ToolDefinition("bandit","Bandit","sast","https://github.com/PyCQA/bandit","local",RiskLevel.LOW,("json",)),
    ToolDefinition("osv-scanner","OSV-Scanner","dependency-security","https://github.com/google/osv-scanner","local",RiskLevel.LOW,("json",)),
    ToolDefinition("trivy","Trivy","supply-chain-and-iac","https://github.com/aquasecurity/trivy","local",RiskLevel.LOW,("json","sarif")),
    ToolDefinition("checkov","Checkov","iac-security","https://github.com/bridgecrewio/checkov","local",RiskLevel.LOW,("json","sarif")),
    ToolDefinition("syft","Syft","sbom","https://github.com/anchore/syft","local",RiskLevel.READ_ONLY,("cyclonedx-json","spdx-json")),
    ToolDefinition("grype","Grype","dependency-security","https://github.com/anchore/grype","local",RiskLevel.LOW,("json","sarif")),
)

def get_tool(tool_id: str) -> ToolDefinition:
    for item in TOOL_CATALOG:
        if item.tool_id == tool_id:
            return item
    raise KeyError(f"Unknown tool: {tool_id}")

def list_tools(*, category: str | None = None, execution_mode: str | None = None) -> tuple[ToolDefinition, ...]:
    if category is not None and (not isinstance(category, str) or not category.strip()):
        raise ValueError("category must be a non-empty string or None.")
    if execution_mode is not None and execution_mode not in {"passive","active","local","hybrid"}:
        raise ValueError("Unsupported execution_mode.")
    return tuple(x for x in TOOL_CATALOG if (category is None or x.category == category) and (execution_mode is None or x.execution_mode == execution_mode))

def catalog_categories() -> tuple[str, ...]:
    return tuple(sorted({x.category for x in TOOL_CATALOG}))
