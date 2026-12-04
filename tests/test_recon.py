"""Tests for Network Recon Toolkit helpers."""

from netvision import recon


def test_dns_lookup_localhost():
    out = recon.dns_lookup("localhost")
    assert "127.0.0.1" in out or "::1" in out


def test_geoip_loopback_guard():
    out = recon.geoip_lookup("127.0.0.1")
    assert "private/loopback" in out.lower()


def test_mocked_rdap_and_geoip(monkeypatch):
    def fake_fetch_json(url, timeout=6.0):
        if "rdap.org" in url:
            return {
                "handle": "NET-8-8-8-0-1",
                "name": "LVLT-GOGL-8-8-8",
                "country": "US",
                "status": ["active"],
                "events": [{"eventAction": "registration", "eventDate": "2014-03-14"}],
                "entities": [{"handle": "GOGL", "roles": ["registrant"]}],
            }
        return {
            "status": "success",
            "query": "8.8.8.8",
            "country": "United States",
            "regionName": "Virginia",
            "city": "Ashburn",
            "lat": 39.03,
            "lon": -77.5,
            "timezone": "America/New_York",
            "isp": "Google LLC",
            "org": "Google Public DNS",
            "as": "AS15169 Google LLC",
        }

    monkeypatch.setattr(recon, "_fetch_json", fake_fetch_json)
    rdap_out = recon.rdap_whois_lookup("8.8.8.8")
    assert "LVLT-GOGL-8-8-8" in rdap_out

    geo_out = recon.geoip_lookup("8.8.8.8")
    assert "Google Public DNS" in geo_out
    assert "AS15169" in geo_out
