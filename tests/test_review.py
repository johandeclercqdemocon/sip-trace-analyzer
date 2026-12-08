"""Regressions from the 2026-12-08 logic review (tests/scenarios_review.py).

Each trace is ordinary network behaviour a check once misread: retransmissions,
forking, SBCs acting as B2BUAs, media anchoring and NAT latching, RTP sequence and
timestamp wrap, wideband clocks. The listed checks must stay silent on it; where a
check must still fire, it fires once, not once per retransmission.
"""

from __future__ import annotations

import collections

import pytest

from tests import scenarios_review
from tests.test_analyzer import analyse


@pytest.mark.parametrize("scenario", scenarios_review.ALL, ids=lambda f: f.__name__)
def test_review_regression(scenario):
    path, must_not, must = scenario()
    found = collections.Counter(f.check_id for f in analyse(path)[3])
    wrongly = sorted(c for c in must_not if c in found)
    assert not wrongly, f"still reported: {wrongly} (all: {sorted(found)})"
    for check_id in must:
        assert found[check_id] == 1, (
            f"{check_id} reported {found[check_id]} times, expected once"
        )


def test_rtp_sequence_unwraps():
    """65 300 to 65 535 and on through 0: no loss, 500 expected."""
    from analyzer.model import RtpStream
    from analyzer.readers import RtpPacket

    pkts = [
        RtpPacket(i * 0.02, "a:1", "b:2", ssrc=1, seq=(65300 + i) & 0xFFFF, rtp_ts=i * 160,
                  payload_type=0, marker=False, payload_len=172)
        for i in range(500)
    ]
    s = RtpStream("a:1", "b:2", 1, pkts)
    assert (s.lost, s.expected, s.sequence_gaps()) == (0, 500, [])


@pytest.mark.parametrize(
    "clock,step", [(8000, 160), (16000, 320), (48000, 960), (90000, 1800)]
)
def test_rtp_clock_inferred(clock, step):
    from analyzer.model import RtpStream
    from analyzer.readers import RtpPacket

    pkts = [
        RtpPacket(i * 0.02, "a:1", "b:2", ssrc=1, seq=i, rtp_ts=i * step, payload_type=111,
                  marker=False, payload_len=100)
        for i in range(100)
    ]
    s = RtpStream("a:1", "b:2", 1, pkts)
    assert s.clock_rate() == clock
    assert s.jitter() < 0.01
