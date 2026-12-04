"""Tests for target, port, and flag validation."""

from netvision.validation import parse_extra_flags, parse_ports, parse_targets


def test_parse_targets_single_types():
    assert parse_targets("127.0.0.1").targets == ["127.0.0.1"]
    assert parse_targets("localhost").targets == ["localhost"]
    assert parse_targets("example.com").targets == ["example.com"]
    assert parse_targets("::1").targets == ["::1"]


def test_parse_targets_cidr_and_ranges():
    res_cidr = parse_targets("192.168.1.0/24", "Subnet Scan")
    assert res_cidr.valid and res_cidr.targets == ["192.168.1.0/24"]

    res_range = parse_targets("192.168.1.1-50", "Range of IPs Scan")
    assert res_range.valid and res_range.targets == ["192.168.1.1-50"]

    res_full_range = parse_targets("10.0.0.1-10.0.0.25", "Range of IPs Scan")
    assert res_full_range.valid and res_full_range.targets == ["10.0.0.1-25"]

    res_multi = parse_targets("127.0.0.1, localhost", "Multiple Targets Scan")
    assert res_multi.valid and res_multi.targets == ["127.0.0.1", "localhost"]


def test_parse_targets_rejects_invalid_inputs():
    assert not parse_targets("").valid
    assert not parse_targets("-sV").valid
    assert not parse_targets("999.999.999.999").valid
    assert not parse_targets("192.168.1.1", "Subnet Scan").valid
    assert not parse_targets("192.168.1.1", "Multiple Targets Scan").valid
    assert not parse_targets("192.168.1.1", "Range of IPs Scan").valid


def test_parse_ports_single_and_ranges():
    ok, plist, spec, err = parse_ports("22, 80, 8000-8002")
    assert ok and err == ""
    assert plist == [22, 80, 8000, 8001, 8002]
    assert spec == "22,80,8000-8002"


def test_parse_ports_rejects_bad_input():
    assert not parse_ports("")[0]
    assert not parse_ports("0")[0]
    assert not parse_ports("70000")[0]
    assert not parse_ports("9000-8000")[0]
    assert not parse_ports("http")[0]


def test_parse_extra_flags():
    ok, toks, _ = parse_extra_flags("-Pn --top-ports 50")
    assert ok and toks == ["-Pn", "--top-ports", "50"]

    ok_bad, _, _ = parse_extra_flags("-oX out.xml")
    assert not ok_bad
