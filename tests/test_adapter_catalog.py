from nexusai.adapters.catalog import TOOL_CATALOG, catalog_categories, get_tool, list_tools
from nexusai.core.models import RiskLevel

def test_catalog_has_unique_ids_and_catalog_only_status():
    ids=[x.tool_id for x in TOOL_CATALOG]
    assert len(ids)>=25 and len(ids)==len(set(ids))
    assert all(x.status=="catalog_only" for x in TOOL_CATALOG)

def test_phase_one_coverage():
    expected={"nmap","amass","subfinder","httpx","naabu","dnsx","katana","tlsx","gau","nuclei","owasp-zap","ffuf","semgrep","gitleaks","trufflehog","bandit","osv-scanner","trivy","checkov","syft","grype"}
    assert expected.issubset({x.tool_id for x in TOOL_CATALOG})
    assert {"network-discovery","web-dast","sast","secret-detection","dependency-security","sbom"}.issubset(set(catalog_categories()))

def test_catalog_filters_and_risk():
    assert get_tool("nuclei").risk_level == RiskLevel.HIGH
    assert all(x.execution_mode=="passive" for x in list_tools(execution_mode="passive"))
    assert all(x.category=="sast" for x in list_tools(category="sast"))

def test_unknown_tool_is_not_loaded():
    try: get_tool("not-present")
    except KeyError: pass
    else: raise AssertionError("Unknown tools must not be dynamically loaded.")
