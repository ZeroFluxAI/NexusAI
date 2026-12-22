import pytest

from nexusai.intelligence.domain_signals import relationship_from_signal
from nexusai.intelligence.tshark import parse_tshark_fields_tsv

HEADER = "\t".join((
    "frame.number", "frame.time_epoch", "ip.src", "ipv6.src",
    "tcp.srcport", "udp.srcport", "ip.dst", "ipv6.dst",
    "tcp.dstport", "udp.dstport", "_ws.col.Protocol",
))


def row(frame="1", src="192.0.2.10", dst="198.51.100.20", protocol="TCP"):
    return "\t".join((frame, "1766320000.25", src, "", "49152", "", dst, "", "443", "", protocol))


def test_tshark_tsv_import_preserves_explicit_packet_edge():
    signals = parse_tshark_fields_tsv(HEADER + "\n" + row(), capture_id="pcap-01")
    assert len(signals) == 1
    signal = signals[0]
    assert signal.source == "tshark.fields"
    assert signal.asset_key == "ip:192.0.2.10"
    edge = relationship_from_signal(signal)
    assert edge.target_asset == "ip:198.51.100.20"
    assert edge.evidence_ids == ("tshark-capture:pcap-01",)


def test_tshark_supports_ipv6_and_non_tcp_ports():
    line = row(src="", dst="", protocol="ICMPv6").split("\t")
    line[3] = "2001:db8::1"
    line[7] = "2001:db8::2"
    line[4] = line[8] = ""
    signals = parse_tshark_fields_tsv(HEADER + "\n" + "\t".join(line), capture_id="v6")
    assert signals[0].asset_key == "ip:2001:db8::1"
    assert dict(signals[0].attributes)["target_asset"] == "ip:2001:db8::2"


@pytest.mark.parametrize("bad_row", [
    row(frame="0"),
    row(src="invalid"),
    row(dst="invalid"),
    row(protocol=""),
    row().replace("1766320000.25", "-1"),
])
def test_tshark_rejects_invalid_packet_fields(bad_row):
    with pytest.raises(ValueError):
        parse_tshark_fields_tsv(HEADER + "\n" + bad_row, capture_id="bad")


def test_tshark_rejects_missing_or_duplicate_headers_and_duplicate_frames():
    with pytest.raises(ValueError, match="missing required"):
        parse_tshark_fields_tsv("frame.number\n1", capture_id="x")
    with pytest.raises(ValueError, match="duplicate column"):
        parse_tshark_fields_tsv(HEADER + "\tframe.number\n" + row() + "\t1", capture_id="x")
    with pytest.raises(ValueError, match="Duplicate frame"):
        parse_tshark_fields_tsv(HEADER + "\n" + row() + "\n" + row(), capture_id="x")


def test_tshark_enforces_record_and_capture_bounds():
    with pytest.raises(ValueError, match="max_records"):
        parse_tshark_fields_tsv(HEADER + "\n" + row(), capture_id="x", max_records=0)
    with pytest.raises(ValueError, match="max_records"):
        parse_tshark_fields_tsv(HEADER + "\n" + row() + "\n" + row(frame="2"), capture_id="x", max_records=1)
