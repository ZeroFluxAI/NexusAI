import pytest

from nexusai.web.dashboard import import_report, serve


def test_dashboard_import_report_uses_existing_bounded_parser():
    report = import_report(
        "subfinder", "projectdiscovery-jsonl",
        '{"host":"example.test"}',
    )
    assert '"tool_id": "subfinder"' in report
    assert '"trust": "tool_reported"' in report


def test_dashboard_import_report_rejects_tool_format_mismatch():
    with pytest.raises(ValueError):
        import_report("nmap", "nuclei-jsonl", '{"host":"example.test"}')


def test_dashboard_refuses_non_loopback_binding():
    with pytest.raises(ValueError):
        serve("0.0.0.0", 8766)
    with pytest.raises(ValueError):
        serve("192.0.2.1", 8766)


def test_dashboard_rejects_invalid_port():
    with pytest.raises(ValueError):
        serve("127.0.0.1", 0)
