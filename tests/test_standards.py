"""Unit tests behind the registry, WebRTC, STIR/SHAKEN and Q.850 checks.

The scenarios in tests/scenarios_standards.py prove each check fires where planted
and nowhere else; these pin the tables and parsers the checks rely on.
"""
from __future__ import annotations

import base64
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "ingest"))

from analyzer import registry  # noqa: E402
from analyzer.checks import identity, interworking  # noqa: E402
from analyzer.checks.registered import uri_params  # noqa: E402


def _section(rfc: int, start: str, stop: str) -> str:
    text = (ROOT / "rfc" / f"rfc{rfc}.txt").read_text(encoding="utf-8", errors="replace")
    begin = re.search(rf"^{re.escape(start)}\s", text, re.M).start()
    end = re.search(rf"^{re.escape(stop)}\s", text[begin:], re.M).start()
    return text[begin:begin + end]


def test_cause_to_status_table_matches_rfc_3398():
    """Section 7.2.4.1, read from the RFC itself."""
    body = _section(3398, "7.2.4.1", "7.2.5")
    table: dict[int, set[int]] = {}
    for cause, status in re.findall(r"^\s{3}(\d{1,3})\s+[a-z].*?[ ]{2,}(\d{3}) [A-Z]", body, re.M):
        table.setdefault(int(cause), set()).add(int(status))
    assert table == interworking.CAUSE_TO_STATUS


def test_status_to_cause_table_matches_rfc_3398():
    """Section 8.2.6.1. The RFC prints 505 Version Not Supported as '504'; the code uses 505."""
    body = _section(3398, "8.2.6.1", "8.2.7")
    table = {int(s): int(c) for s, c in
             re.findall(r"^\s{3}(\d{3}) [A-Z].*?[ ]{2,}(\d{1,3}) [A-Z]", body, re.M)}
    table[505] = table.pop(504) if table.get(504) == 127 else table.get(505)
    table[504] = 102
    assert table == interworking.STATUS_TO_CAUSE


def test_q850_consistency():
    assert interworking.consistent(486, 17)
    assert interworking.consistent(600, 17)           # 6xx form of 486, location 'user'
    assert interworking.consistent(603, 21)
    assert not interworking.consistent(404, 17)
    assert interworking.q850_cause('Q.850;cause=17;text="User busy"') == 17
    assert interworking.q850_cause("SIP;cause=200") is None


def test_every_vendor_value_is_documented_in_a_note():
    """An exempted value must be explained in the knowledge base, not just skipped."""
    import curated
    notes = " ".join(note for _, note, _, _ in curated.NOTES)
    values = [v for key, vals in registry.VENDOR.items() if key != "extmap_prefix" for v in vals]
    undocumented = [v for v in values if v not in notes]
    assert not undocumented, f"vendor values with no kb_note: {undocumented}"
    for prefix in registry.VENDOR["extmap_prefix"]:
        host = re.match(r"https?://([^/]+)", prefix).group(1)
        assert host.split(".")[-2] in notes or "draft" in prefix, prefix


def test_usage_overrides_name_registered_attributes():
    reg = registry.get()
    for name in registry.USAGE_OVERRIDES:
        assert reg.sdp_attribute(name) is not None, name


def test_registry_lookups():
    reg = registry.get()
    assert reg.loaded
    assert reg.sdp_attribute("rtcp-mux").usage == frozenset({"media"})
    assert reg.event_known("presence.winfo") and not reg.event_known("winfo")
    assert reg.rtcp_fb_known("nack", "pli") and not reg.rtcp_fb_known("nack", "bogus")
    assert reg.extmap_known("urn:ietf:params:rtp-hdrext:sdes:mid")


def test_uri_params_are_read_after_the_host_only():
    assert uri_params("sip:+3225551234;npdi@example.net;user=phone") == ["user"]
    assert uri_params("<sip:alice@192.0.2.1:5060;transport=tcp;lr>") == ["transport", "lr"]
    assert uri_params("sip:example.net;maddr=239.1.1.1?subject=x") == ["maddr"]
    assert uri_params("tel:+3225551234;phone-context=example.net") == []


def test_passport_and_numbers():
    payload = base64.urlsafe_b64encode(json.dumps({"iat": 1, "orig": {"tn": "1"}}).encode())
    value = f"aGVhZA.{payload.decode().rstrip('=')}.c2ln;info=<https://x>;ppt=shaken"
    assert identity.passport(value)["_ppt"] == "shaken"
    assert identity.passport("aGVhZA..c2ln;ppt=shaken") is None          # compact form
    assert identity.digits("<sip:+32 471-12.34.56@example.net;user=phone>") == "32471123456"
    assert identity.digits("sip:alice@example.net") == ""
