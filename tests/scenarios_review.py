"""Regression traces from the 2026-12-08 logic review of every check.

Each trace is a situation a check got wrong: mostly ordinary network behaviour that
was reported as a fault (retransmissions, forking, SBCs acting as B2BUAs, media
anchoring and NAT latching, RTP sequence and timestamp wrap, wideband clocks), and
a few faults that went unreported. Each returns (path, must_not, must): the checks
that must stay silent on it, and the ones that must still fire.
"""

from __future__ import annotations

import pathlib

from .builder import CALLEE, CALLER, PROXY, Builder, invite, request, response, sdp
from .scenarios_rules import A_MEDIA, B_MEDIA, _call, _pcmu, _transaction, body
from .scenarios_standards import _call as _webrtc_call
from .scenarios_standards import answer_sdp, offer_sdp

DATA = pathlib.Path(__file__).parent / "data" / "review"
SBC = "192.0.2.50"  # an SBC anchoring signalling and media between two legs
NAT = "198.51.100.77"  # the public address a NAT gives a phone with a private one
PHONE = "10.1.2.3"


def _out(name: str) -> pathlib.Path:
    return DATA / f"{name}.pcap"


# ---------------------------------------------------------------- retransmissions
def retransmitted_491() -> tuple:
    """One 491, retransmitted because the ACK was late: one glare, no backoff fault."""
    b = Builder()
    cid = "rv-491@example.net"
    _call(b, cid, _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA), bye=False)
    br = "z9hG4bK-reinv-3"
    b.sip(
        2.0,
        CALLER,
        CALLEE,
        invite(cid, cseq=3, to_tag="bbb", branch=br,
               body=_pcmu(CALLER, A_MEDIA, version=1, direction="sendonly")),
    )
    b.sip(2.05, CALLEE, CALLER, response(491, "Request Pending", cid, cseq=3, branch=br))
    b.sip(2.55, CALLEE, CALLER, response(491, "Request Pending", cid, cseq=3, branch=br))
    b.sip(2.56, CALLER, CALLEE, request("ACK", cid, cseq=3, branch=br))
    return b.write(_out("491-retrans")), set(), {"SIP-491-GLARE"}


def retransmitted_401() -> tuple:
    """An INVITE challenged once (401 retransmitted), then accepted: no auth loop."""
    b = Builder()
    cid = "rv-401@example.net"
    chal = 'WWW-Authenticate: Digest realm="example.net", nonce="abc123", algorithm=MD5\n'
    b.sip(0.0, CALLER, CALLEE, invite(cid, body=_pcmu(CALLER, A_MEDIA)))
    b.sip(0.05, CALLEE, CALLER, response(401, "Unauthorized", cid, extra=chal))
    b.sip(0.55, CALLEE, CALLER, response(401, "Unauthorized", cid, extra=chal))
    b.sip(0.56, CALLER, CALLEE, request("ACK", cid, cseq=1, branch="z9hG4bK-inv-1"))
    cred = (
        'Authorization: Digest username="alice", realm="example.net", nonce="abc123", '
        f'uri="sip:bob@{CALLEE}", response="0123456789abcdef0123456789abcdef"\n'
    )
    b.sip(0.6, CALLER, CALLEE,
          invite(cid, cseq=2, branch="z9hG4bK-inv-2", extra=cred, body=_pcmu(CALLER, A_MEDIA)))
    b.sip(0.7, CALLEE, CALLER,
          response(200, "OK", cid, cseq=2, branch="z9hG4bK-inv-2", body=_pcmu(CALLEE, B_MEDIA),
                   contact=f"<sip:bob@{CALLEE}>"))
    b.sip(0.75, CALLER, CALLEE, request("ACK", cid, cseq=2, branch="z9hG4bK-ack-2"))
    b.rtp(0.8, CALLER, CALLEE, A_MEDIA, B_MEDIA, ssrc=0xA1, count=50)
    b.rtp(0.8, CALLEE, CALLER, B_MEDIA, A_MEDIA, ssrc=0xB2, count=50)
    return b.write(_out("401-retrans")), {"SIP-AUTH-LOOP"}, set()


def two_realms() -> tuple:
    """Two proxies each challenge once (407 then 401, two realms): no auth loop."""
    b = Builder()
    cid = "rv-realms@example.net"
    b.sip(0.0, CALLER, CALLEE, invite(cid, body=_pcmu(CALLER, A_MEDIA)))
    b.sip(
        0.05,
        CALLEE,
        CALLER,
        response(407, "Proxy Authentication Required", cid,
                 extra='Proxy-Authenticate: Digest realm="edge", nonce="n1"\n'),
    )
    b.sip(0.06, CALLER, CALLEE, request("ACK", cid, cseq=1, branch="z9hG4bK-inv-1"))
    p1 = 'Proxy-Authorization: Digest username="a", realm="edge", nonce="n1", uri="x", response="r"\n'
    b.sip(0.1, CALLER, CALLEE,
          invite(cid, cseq=2, branch="z9hG4bK-inv-2", extra=p1, body=_pcmu(CALLER, A_MEDIA)))
    b.sip(0.15, CALLEE, CALLER,
          response(401, "Unauthorized", cid, cseq=2, branch="z9hG4bK-inv-2",
                   extra='WWW-Authenticate: Digest realm="core", nonce="n2"\n'))
    b.sip(0.16, CALLER, CALLEE, request("ACK", cid, cseq=2, branch="z9hG4bK-inv-2"))
    p2 = (
        p1
        + 'Authorization: Digest username="a", realm="core", nonce="n2", uri="x", response="r"\n'
    )
    b.sip(0.2, CALLER, CALLEE,
          invite(cid, cseq=3, branch="z9hG4bK-inv-3", extra=p2, body=_pcmu(CALLER, A_MEDIA)))
    b.sip(0.3, CALLEE, CALLER,
          response(200, "OK", cid, cseq=3, branch="z9hG4bK-inv-3", body=_pcmu(CALLEE, B_MEDIA),
                   contact=f"<sip:bob@{CALLEE}>"))
    b.sip(0.35, CALLER, CALLEE, request("ACK", cid, cseq=3, branch="z9hG4bK-ack-3"))
    b.rtp(0.4, CALLER, CALLEE, A_MEDIA, B_MEDIA, ssrc=0xA1, count=50)
    b.rtp(0.4, CALLEE, CALLER, B_MEDIA, A_MEDIA, ssrc=0xB2, count=50)
    return b.write(_out("two-realms")), {"SIP-AUTH-LOOP"}, set()


def retransmitted_423() -> tuple:
    """A REGISTER refused 423 once (the 423 retransmitted), retried with the minimum."""
    b = Builder()
    cid = "rv-423@example.net"
    br = "z9hG4bK-reg-1"
    reg = {"cseq": 1, "ttag": "", "branch": br, "target": f"sip:{CALLEE}",
           "contact": f"<sip:alice@{CALLER}>"}
    b.sip(0.0, CALLER, CALLEE, request("REGISTER", cid, extra="Expires: 30\n", **reg))
    b.sip(0.05, CALLEE, CALLER,
          response(423, "Interval Too Brief", cid, method="REGISTER", branch=br, ttag="srv",
                   extra="Min-Expires: 600\n"))
    b.sip(0.5, CALLER, CALLEE, request("REGISTER", cid, extra="Expires: 30\n", **reg))
    b.sip(0.55, CALLEE, CALLER,
          response(423, "Interval Too Brief", cid, method="REGISTER", branch=br, ttag="srv",
                   extra="Min-Expires: 600\n"))
    b.sip(1.0, CALLER, CALLEE,
          request("REGISTER", cid, cseq=2, ttag="", branch="z9hG4bK-reg-2",
                  target=f"sip:{CALLEE}", contact=f"<sip:alice@{CALLER}>",
                  extra="Expires: 600\n"))
    b.sip(
        1.05,
        CALLEE,
        CALLER,
        response(200, "OK", cid, cseq=2, method="REGISTER", ttag="srv", branch="z9hG4bK-reg-2",
                 contact=f"<sip:alice@{CALLER}>;expires=600"),
    )
    return b.write(_out("423-retrans")), {"SIP-REGISTER-423-LOOP"}, set()


def unpracked_retransmitted() -> tuple:
    """A reliable 183 never PRACKed and retransmitted three times: one finding."""
    b = Builder()
    cid = "rv-prack@example.net"
    b.sip(0.0, CALLER, CALLEE,
          invite(cid, body=_pcmu(CALLER, A_MEDIA), extra="Supported: 100rel\n"))
    for t in (0.2, 0.7, 1.7):
        b.sip(t, CALLEE, CALLER,
              response(183, "Session Progress", cid, body=_pcmu(CALLEE, B_MEDIA),
                       contact=f"<sip:bob@{CALLEE}>", extra="Require: 100rel\nRSeq: 1\n"))
    b.sip(2.0, CALLEE, CALLER, response(200, "OK", cid, contact=f"<sip:bob@{CALLEE}>"))
    b.sip(2.05, CALLER, CALLEE, request("ACK", cid, cseq=1, branch="z9hG4bK-ack-1"))
    b.sip(4.0, CALLER, CALLEE, request("BYE", cid, cseq=2, branch="z9hG4bK-bye"))
    b.sip(4.05, CALLEE, CALLER,
          response(200, "OK", cid, cseq=2, method="BYE", branch="z9hG4bK-bye"))
    return b.write(_out("prack-retrans")), set(), {"SIP-PRACK-MISSING"}


# ---------------------------------------------------------------- registration
def register_refresh_with_challenges() -> tuple:
    """Hourly refreshes, each challenged and retried, each on a new Call-ID: not flapping.

    Plus a second phone on the same AOR refreshing half an hour out of step."""
    b = Builder()
    for n, t in enumerate((0.0, 3600.0, 7200.0)):
        for who, ip, off in (("a", CALLER, 0.0), ("b", PROXY, 1800.0)):
            cid = f"rv-flap-{who}{n}@example.net"
            base = {"ttag": "", "target": f"sip:{CALLEE}", "contact": f"<sip:alice@{ip}>",
                    "caller": ip, "extra": "Expires: 3600\n"}
            b.sip(t + off, ip, CALLEE,
                  request("REGISTER", cid, cseq=1, branch=f"z9hG4bK-{cid}-1", **base))
            b.sip(t + off + 0.05, CALLEE, ip,
                  response(401, "Unauthorized", cid, cseq=1, method="REGISTER", ttag="srv",
                           caller=ip, branch=f"z9hG4bK-{cid}-1",
                           extra='WWW-Authenticate: Digest realm="r", nonce="x"\n'))
            base["extra"] += (
                'Authorization: Digest username="a", realm="r", nonce="x", uri="x", response="r"\n'
            )
            b.sip(t + off + 0.1, ip, CALLEE,
                  request("REGISTER", cid, cseq=2, branch=f"z9hG4bK-{cid}-2", **base))
            b.sip(
                t + off + 0.15,
                CALLEE,
                ip,
                response(200, "OK", cid, cseq=2, method="REGISTER", ttag="srv", caller=ip,
                         branch=f"z9hG4bK-{cid}-2", contact=f"<sip:alice@{ip}>;expires=3600"),
            )
    return b.write(_out("register-refresh")), {"SIP-REGISTER-FLAPPING"}, set()


# ---------------------------------------------------------------- forking and SBCs
def forked_invite() -> tuple:
    """A proxy forks one INVITE to two phones; one answers, the other's 486 is ACKed."""
    b = Builder()
    cid = "rv-fork@example.net"
    up_via = f"Via: SIP/2.0/UDP {CALLER}:5060;branch=z9hG4bK-up;rport\n"
    b.sip(0.0, CALLER, PROXY, invite(cid, body=_pcmu(CALLER, A_MEDIA), branch="z9hG4bK-up"))
    for i, dst in enumerate((CALLEE, "198.51.100.30")):
        br = f"z9hG4bK-fork{i}"
        b.sip(0.01, PROXY, dst,
              invite(cid, body=_pcmu(CALLER, A_MEDIA), branch=br, via_host=PROXY, extra=up_via,
                     max_forwards=69))
    b.sip(0.2, "198.51.100.30", PROXY,
          response(486, "Busy Here", cid, ttag="f1", branch="z9hG4bK-fork1", via_host=PROXY,
                   extra=up_via))
    b.sip(0.21, PROXY, "198.51.100.30",
          request("ACK", cid, cseq=1, ttag="f1", branch="z9hG4bK-fork1", via_host=PROXY,
                  target=f"sip:bob@{CALLEE}"))
    b.sip(1.0, CALLEE, PROXY,
          response(200, "OK", cid, ttag="f0", branch="z9hG4bK-fork0", via_host=PROXY,
                   body=_pcmu(CALLEE, B_MEDIA), contact=f"<sip:bob@{CALLEE}>", extra=up_via))
    b.sip(1.01, PROXY, CALLER,
          response(200, "OK", cid, ttag="f0", branch="z9hG4bK-up", body=_pcmu(CALLEE, B_MEDIA),
                   contact=f"<sip:bob@{CALLEE}>"))
    b.sip(
        1.05, CALLER, CALLEE, request("ACK", cid, cseq=1, ttag="f0", branch="z9hG4bK-ack-f0")
    )
    b.rtp(1.1, CALLER, CALLEE, A_MEDIA, B_MEDIA, ssrc=0xA1, count=50)
    b.rtp(1.1, CALLEE, CALLER, B_MEDIA, A_MEDIA, ssrc=0xB2, count=50)
    return (b.write(_out("forked")), {"SIP-CSEQ-NOT-INCREMENTED", "SIP-ACK-MISMATCH"}, set())


def sbc_same_callid() -> tuple:
    """An SBC that keeps Call-ID and tags but writes its own Via stack per leg."""
    b = Builder()
    cid = "rv-sbc@example.net"
    leg_a = _pcmu(CALLER, A_MEDIA)
    leg_b = _pcmu(SBC, 30000, session_id=77)
    b.sip(0.0, CALLER, SBC, invite(cid, body=leg_a))
    b.sip(
        0.01,
        SBC,
        CALLEE,
        invite(
            cid, body=leg_b, branch="z9hG4bK-sbc-b", via_host=SBC, contact=f"<sip:sbc@{SBC}>"
        ),
    )
    b.sip(1.0, CALLEE, SBC,
          response(200, "OK", cid, body=_pcmu(CALLEE, B_MEDIA), branch="z9hG4bK-sbc-b",
                   via_host=SBC, contact=f"<sip:bob@{CALLEE}>"))
    b.sip(
        1.01,
        SBC,
        CALLER,
        response(
            200, "OK", cid, body=_pcmu(SBC, 30002, session_id=78), contact=f"<sip:sbc@{SBC}>"
        ),
    )
    b.sip(1.05, CALLER, SBC, request("ACK", cid, cseq=1, branch="z9hG4bK-ack-a"))
    b.sip(1.06, SBC, CALLEE, request("ACK", cid, cseq=1, branch="z9hG4bK-ack-b", via_host=SBC))
    for s, sp, d, dp, ssrc in ((CALLER, A_MEDIA, SBC, 30002, 1),
                               (SBC, 30002, CALLER, A_MEDIA, 2),
                               (SBC, 30000, CALLEE, B_MEDIA, 3),
                               (CALLEE, B_MEDIA, SBC, 30000, 4)):
        b.rtp(1.1, s, d, sp, dp, ssrc=ssrc, count=50)
    return (b.write(_out("sbc-same-callid")),
            {"SIP-CSEQ-NOT-INCREMENTED", "SIP-MERGED-REQUEST", "SDP-OFFER-WHILE-PENDING"},
            set())


def sbc_nat_latching() -> tuple:
    """A phone behind NAT advertises its private address; the SBC latches onto the
    NAT's public address and media flows both ways."""
    b = Builder()
    cid = "rv-latch@example.net"
    b.sip(0.0, NAT, SBC, invite(cid, body=_pcmu(PHONE, 4000), caller=PHONE, callee=SBC,
                                contact=f"<sip:alice@{PHONE}>", via_host=PHONE), sport=5060)
    b.sip(
        0.5,
        SBC,
        NAT,
        response(
            200,
            "OK",
            cid,
            body=_pcmu(SBC, 30000, session_id=9),
            caller=PHONE,
            callee=SBC,
            via_host=PHONE,
            contact=f"<sip:sbc@{SBC}>",
        ).replace(";rport", f";rport=5060;received={NAT}"),
        dport=5060,
    )
    b.sip(0.55, NAT, SBC,
          request("ACK", cid, cseq=1, branch="z9hG4bK-ack-1", caller=PHONE, callee=SBC,
                  via_host=PHONE))
    b.rtp(0.6, NAT, SBC, 41000, 30000, ssrc=0xA1, count=60)  # NAT-mapped source port
    b.rtp(0.6, SBC, NAT, 30000, 41000, ssrc=0xB2, count=60)  # the SBC latched onto it
    b.sip(3.0, SBC, NAT,
          request("BYE", cid, cseq=1, ftag="bbb", ttag="aaa", caller=SBC, callee=PHONE,
                  branch="z9hG4bK-sbcbye", target=f"sip:alice@{PHONE}"), dport=5060)
    b.sip(3.05, NAT, SBC,
          response(200, "OK", cid, cseq=1, method="BYE", ftag="bbb", ttag="aaa", caller=SBC,
                   callee=PHONE, branch="z9hG4bK-sbcbye", via_host=SBC))
    return (b.write(_out("sbc-latching")),
            {"SDP-PRIVATE-MEDIA-ADDRESS", "RTP-ONE-WAY", "SIP-CONTACT-PRIVATE-ADDRESS"}, set())


def asymmetric_rtp() -> tuple:
    """A gateway sends RTP from another port than the one it receives on."""
    b = Builder()
    _call(b, "rv-asym@example.net", _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA), pt=None)
    b.rtp(1.1, CALLER, CALLEE, A_MEDIA, B_MEDIA, ssrc=0xA1, count=50)
    b.rtp(1.1, CALLEE, CALLER, 50000, A_MEDIA, ssrc=0xB2, count=50)
    return b.write(_out("asym-rtp")), {"RTP-ONE-WAY"}, set()


def held_call_one_way() -> tuple:
    """A re-INVITE puts the call on hold (sendonly/recvonly): media one way is expected."""
    b = Builder()
    cid = "rv-hold@example.net"
    _call(b, cid, _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA), bye=False, pt=None)
    br = "z9hG4bK-hold"
    b.sip(
        1.5,
        CALLER,
        CALLEE,
        invite(cid, cseq=3, to_tag="bbb", branch=br,
               body=_pcmu(CALLER, A_MEDIA, version=1, direction="sendonly")),
    )
    b.sip(1.55, CALLEE, CALLER,
          response(200, "OK", cid, cseq=3, branch=br, contact=f"<sip:bob@{CALLEE}>",
                   body=_pcmu(CALLEE, B_MEDIA, version=1, direction="recvonly")))
    b.sip(1.6, CALLER, CALLEE, request("ACK", cid, cseq=3, branch="z9hG4bK-hack"))
    b.rtp(1.7, CALLER, CALLEE, A_MEDIA, B_MEDIA, ssrc=0xA1, count=50)  # music on hold
    return b.write(_out("hold-one-way")), {"RTP-ONE-WAY"}, set()


def sbc_rewrites_c_line() -> tuple:
    """The same offer seen either side of an SBC that rewrites c=/m= but keeps o=."""
    b = Builder()
    cid = "rv-sbcsdp@example.net"
    a = _pcmu(CALLER, A_MEDIA, session_id=4242)
    bb = a.replace(f"c=IN IP4 {CALLER}", f"c=IN IP4 {SBC}").replace(
        f"m=audio {A_MEDIA}", "m=audio 30000"
    )
    b.sip(0.0, CALLER, SBC, invite(cid, body=a))
    b.sip(
        0.01,
        SBC,
        CALLEE,
        invite(cid, body=bb, branch="z9hG4bK-sbc2", via_host=SBC,
               extra=f"Via: SIP/2.0/UDP {CALLER}:5060;branch=z9hG4bK-inv-1;rport\n"),
    )
    b.sip(1.0, CALLEE, SBC,
          response(200, "OK", cid, body=_pcmu(CALLEE, B_MEDIA), branch="z9hG4bK-sbc2",
                   via_host=SBC, contact=f"<sip:bob@{CALLEE}>",
                   extra=f"Via: SIP/2.0/UDP {CALLER}:5060;branch=z9hG4bK-inv-1;rport\n"))
    b.sip(1.01, SBC, CALLER, response(200, "OK", cid, body=_pcmu(SBC, 30002, session_id=5151),
                                      contact=f"<sip:bob@{CALLEE}>"))
    b.sip(1.05, CALLER, SBC, request("ACK", cid, cseq=1, branch="z9hG4bK-ack-1"))
    return b.write(_out("sbc-c-rewrite")), {"SDP-VERSION-NOT-INCREMENTED"}, set()


# ---------------------------------------------------------------- RTP
def rtp_sequence_wrap() -> tuple:
    """Ten seconds of perfect RTP whose sequence number wraps through 65535."""
    b = Builder()
    _call(b, "rv-seqwrap@example.net", _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA), pt=None)
    b.rtp(1.1, CALLER, CALLEE, A_MEDIA, B_MEDIA, ssrc=0xA1, count=500, start_seq=65300)
    b.rtp(1.1, CALLEE, CALLER, B_MEDIA, A_MEDIA, ssrc=0xB2, count=500, start_seq=100)
    return b.write(_out("seq-wrap")), {"RTP-SEQUENCE-GAP"}, set()


def rtp_timestamp_wrap() -> tuple:
    """RTP whose 32-bit timestamp wraps through 2^32."""
    b = Builder()
    _call(b, "rv-tswrap@example.net", _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA), pt=None)
    b.rtp(1.1, CALLER, CALLEE, A_MEDIA, B_MEDIA, ssrc=0xA1, count=100, start_ts=0xFFFFFF00)
    b.rtp(1.1, CALLEE, CALLER, B_MEDIA, A_MEDIA, ssrc=0xB2, count=100)
    return b.write(_out("ts-wrap")), {"RTP-TIMESTAMP-JUMP", "RTP-JITTER-HIGH"}, set()


def rtp_with_dtmf() -> tuple:
    """A 400 ms RFC 4733 digit in the middle of the audio, on its own payload type."""
    b = Builder()
    _call(b, "rv-dtmf@example.net", sdp(CALLER, A_MEDIA), sdp(CALLEE, B_MEDIA), pt=None)
    b.rtp(1.1, CALLER, CALLEE, A_MEDIA, B_MEDIA, ssrc=0xA1, count=150, dtmf=(60, 20, 101))
    b.rtp(1.1, CALLEE, CALLER, B_MEDIA, A_MEDIA, ssrc=0xB2, count=150)
    return b.write(_out("dtmf")), {"RTP-TIMESTAMP-JUMP", "RTP-JITTER-HIGH"}, set()


def opus_jitter() -> tuple:
    """Perfectly paced opus (48 kHz clock) from a browser: no jitter at all."""
    path = _webrtc_call(
        _out("opus-pacing"), "rv-opus@example.net", offer_sdp(), answer_sdp(), tcp=True
    )
    # _webrtc_call's RTP is 8 kHz PCMU-sized; rebuild it at the opus clock.
    b = Builder()
    from scapy.all import rdpcap

    b.packets = [
        p
        for p in rdpcap(str(path))
        if not (p.haslayer("UDP") and p["UDP"].dport in (40000, 40002))
    ]
    b.rtp(1.1, CALLER, CALLEE, 40000, 40002, ssrc=0xA1, count=250, pt=111, clock=48000)
    b.rtp(1.1, CALLEE, CALLER, 40002, 40000, ssrc=0xB2, count=250, pt=111, clock=48000)
    return b.write(path), {"RTP-JITTER-HIGH"}, set()


def different_pt_numbers() -> tuple:
    """telephone-event is 101 in the offer and 96 in the answer: each side sends the
    number the *other* side gave (RFC 3264 section 6.1)."""
    b = Builder()
    offer = body(
        CALLER,
        A_MEDIA,
        f"m=audio {A_MEDIA} RTP/AVP 0 101\na=rtpmap:0 PCMU/8000\n"
        "a=rtpmap:101 telephone-event/8000\na=sendrecv\n",
    )
    answer = body(
        CALLEE,
        B_MEDIA,
        f"m=audio {B_MEDIA} RTP/AVP 0 96\na=rtpmap:0 PCMU/8000\n"
        "a=rtpmap:96 telephone-event/8000\na=sendrecv\n",
    )
    _call(b, "rv-pts@example.net", offer, answer, pt=None)
    b.rtp(1.1, CALLER, CALLEE, A_MEDIA, B_MEDIA, ssrc=0xA1, count=100, dtmf=(40, 10, 96))
    b.rtp(1.1, CALLEE, CALLER, B_MEDIA, A_MEDIA, ssrc=0xB2, count=100, dtmf=(40, 10, 101))
    return b.write(_out("pt-numbers")), {"RTP-PAYLOAD-NOT-NEGOTIATED"}, set()


def codec_change_mid_call() -> tuple:
    """PCMU, then a re-INVITE moves the call to PCMA: the earlier PCMU is not a fault."""
    b = Builder()
    cid = "rv-recodec@example.net"
    _call(b, cid, _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA), bye=False, pt=None)
    b.rtp(1.1, CALLER, CALLEE, A_MEDIA, B_MEDIA, ssrc=0xA1, count=50, pt=0)
    br = "z9hG4bK-recodec"
    b.sip(2.2, CALLER, CALLEE, invite(cid, cseq=3, to_tag="bbb", branch=br,
                                      body=sdp(CALLER, A_MEDIA, codecs="8", version=1)))
    b.sip(2.25, CALLEE, CALLER,
          response(200, "OK", cid, cseq=3, branch=br, contact=f"<sip:bob@{CALLEE}>",
                   body=sdp(CALLEE, B_MEDIA, codecs="8", version=1)))
    b.sip(2.3, CALLER, CALLEE, request("ACK", cid, cseq=3, branch="z9hG4bK-rack"))
    b.rtp(2.35, CALLER, CALLEE, A_MEDIA, B_MEDIA, ssrc=0xA1, count=50, pt=8, start_seq=1050)
    b.rtp(1.1, CALLEE, CALLER, B_MEDIA, A_MEDIA, ssrc=0xB2, count=110, pt=0)
    return b.write(_out("codec-change")), {"RTP-PAYLOAD-NOT-NEGOTIATED"}, set()


def two_calls_same_ports() -> tuple:
    """Two consecutive calls between the same two hosts and ports, new SSRCs each."""
    b = Builder()
    for n, t in enumerate((0.0, 20.0)):
        cid = f"rv-ports{n}@example.net"
        _call(b, cid, _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA), t=t, pt=None)
        b.rtp(t + 1.1, CALLER, CALLEE, A_MEDIA, B_MEDIA, ssrc=0xA100 + n, count=50)
        b.rtp(t + 1.1, CALLEE, CALLER, B_MEDIA, A_MEDIA, ssrc=0xB200 + n, count=50)
    return b.write(_out("ports-reused")), {"RTP-SSRC-CHANGE"}, set()


def bundled_audio_video() -> tuple:
    """Audio and video bundled on one 5-tuple: two SSRCs at once is multiplexing."""
    path = _webrtc_call(
        _out("bundle-ssrc"), "rv-bundle@example.net", offer_sdp(), answer_sdp(), tcp=True
    )
    b = Builder()
    from scapy.all import rdpcap

    b.packets = list(rdpcap(str(path)))
    b.rtp(1.1, CALLER, CALLEE, 40000, 40002, ssrc=0xC3, count=250, pt=96, clock=90000)
    return b.write(path), {"RTP-SSRC-CHANGE"}, set()


# ---------------------------------------------------------------- SDP
def sendonly_answered_inactive() -> tuple:
    """RFC 3264 section 6.1: a sendonly offer may be answered inactive."""
    b = Builder()
    _call(b, "rv-inactive@example.net", _pcmu(CALLER, A_MEDIA, direction="sendonly"),
          _pcmu(CALLEE, B_MEDIA, direction="inactive"), pt=None)
    return b.write(_out("sendonly-inactive")), {"SDP-DIRECTION-MISMATCH"}, set()


def legacy_hold_answered_inactive() -> tuple:
    """Hold offered the RFC 2543 way (c=0.0.0.0), answered a=inactive: one style only."""
    b = Builder()
    cid = "rv-legacyhold@example.net"
    _call(b, cid, _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA), bye=False)
    hold = _pcmu(CALLER, A_MEDIA, version=1).replace(f"c=IN IP4 {CALLER}", "c=IN IP4 0.0.0.0")
    _reinvite_here(b, 2.5, cid, hold, _pcmu(CALLEE, B_MEDIA, version=1, direction="inactive"))
    return b.write(_out("legacy-hold")), {"SDP-HOLD-INCONSISTENT"}, set()


def _reinvite_here(
    b: Builder, t: float, cid: str, offer: str, answer: str, cseq: int = 3
) -> None:
    br = f"z9hG4bK-rv-{cseq}"
    b.sip(t, CALLER, CALLEE, invite(cid, cseq=cseq, to_tag="bbb", branch=br, body=offer))
    b.sip(
        t + 0.05,
        CALLEE,
        CALLER,
        response(
            200, "OK", cid, cseq=cseq, branch=br, body=answer, contact=f"<sip:bob@{CALLEE}>"
        ),
    )
    b.sip(
        t + 0.1, CALLER, CALLEE, request("ACK", cid, cseq=cseq, branch=f"z9hG4bK-rva-{cseq}")
    )


def offerless_with_prack() -> tuple:
    """Offerless INVITE: offer in the reliable 183, answer in the PRACK, 200 repeats the
    offer, ACK carries nothing - all correct (RFC 3262 section 5)."""
    b = Builder()
    cid = "rv-offerless@example.net"
    b.sip(0.0, CALLER, CALLEE, invite(cid, extra="Supported: 100rel\n"))
    b.sip(0.2, CALLEE, CALLER,
          response(183, "Session Progress", cid, body=_pcmu(CALLEE, B_MEDIA),
                   contact=f"<sip:bob@{CALLEE}>", extra="Require: 100rel\nRSeq: 1\n"))
    b.sip(0.25, CALLER, CALLEE,
          request("PRACK", cid, cseq=2, branch="z9hG4bK-prack", body=_pcmu(CALLER, A_MEDIA),
                  extra="RAck: 1 1 INVITE\n"))
    b.sip(0.3, CALLEE, CALLER,
          response(200, "OK", cid, cseq=2, method="PRACK", branch="z9hG4bK-prack"))
    b.sip(1.0, CALLEE, CALLER,
          response(200, "OK", cid, body=_pcmu(CALLEE, B_MEDIA), contact=f"<sip:bob@{CALLEE}>"))
    b.sip(1.05, CALLER, CALLEE, request("ACK", cid, cseq=1, branch="z9hG4bK-ack"))
    b.rtp(1.1, CALLER, CALLEE, A_MEDIA, B_MEDIA, ssrc=0xA1, count=50)
    b.rtp(1.1, CALLEE, CALLER, B_MEDIA, A_MEDIA, ssrc=0xB2, count=50)
    return b.write(_out("offerless-prack")), {"SDP-OFFERLESS-INVITE-NO-ACK-ANSWER"}, set()


def amr_declarative_params() -> tuple:
    """AMR answered with its own mode-change-capability and max-red: both declarative."""
    b = Builder()
    offer = body(
        CALLER,
        A_MEDIA,
        f"m=audio {A_MEDIA} RTP/AVP 97\na=rtpmap:97 AMR/8000\n"
        "a=fmtp:97 octet-align=1;mode-change-capability=2;max-red=0\na=sendrecv\n",
    )
    answer = body(
        CALLEE,
        B_MEDIA,
        f"m=audio {B_MEDIA} RTP/AVP 97\na=rtpmap:97 AMR/8000\n"
        "a=fmtp:97 octet-align=1;mode-change-capability=1;max-red=220\na=sendrecv\n",
    )
    _call(b, "rv-amr@example.net", offer, answer, pt=97)
    return b.write(_out("amr-declarative")), {"SDP-AMR-PARAMS-CHANGED"}, set()


def crypto_offer_with_keymgt() -> tuple:
    """An offer carrying both SDES and MIKEY (a=keymgt) as alternatives; the answer picks one."""
    b = Builder()
    key = "inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz"
    offer = body(
        CALLER,
        A_MEDIA,
        f"m=audio {A_MEDIA} RTP/SAVP 0\na=rtpmap:0 PCMU/8000\n"
        f"a=crypto:1 AES_CM_128_HMAC_SHA1_80 {key}\na=keymgt:mikey AQAFgM0\na=sendrecv\n",
    )
    answer = body(
        CALLEE,
        B_MEDIA,
        f"m=audio {B_MEDIA} RTP/SAVP 0\na=rtpmap:0 PCMU/8000\n"
        f"a=crypto:1 AES_CM_128_HMAC_SHA1_80 {key}\na=sendrecv\n",
    )
    _call(b, "rv-keymgt@example.net", offer, answer)
    return b.write(_out("crypto-keymgt")), {"SDP-CRYPTO-INVALID"}, set()


def g7221_32k() -> tuple:
    """G.722.1C at 32000 Hz is valid (RFC 5577); the registry's 16000 is only the usual rate."""
    b = Builder()
    offer = body(
        CALLER,
        A_MEDIA,
        f"m=audio {A_MEDIA} RTP/AVP 115 0\na=rtpmap:115 G7221/32000\n"
        "a=fmtp:115 bitrate=48000\na=rtpmap:0 PCMU/8000\na=sendrecv\n",
    )
    _call(b, "rv-g7221@example.net", offer, _pcmu(CALLEE, B_MEDIA))
    return b.write(_out("g7221-32k")), {"SDP-CODEC-UNREGISTERED"}, set()


def precondition_in_prack() -> tuple:
    """Preconditions: the offer has Require: precondition; the PRACK answer repeats des."""
    b = Builder()
    cid = "rv-precond@example.net"
    pre = "a=curr:qos local none\na=curr:qos remote none\na=des:qos mandatory local sendrecv\n"
    b.sip(0.0, CALLER, CALLEE, invite(cid, extra="Supported: 100rel\nRequire: precondition\n",
                                      body=_pcmu(CALLER, A_MEDIA, extra=pre)))
    b.sip(0.2, CALLEE, CALLER,
          response(183, "Session Progress", cid, body=_pcmu(CALLEE, B_MEDIA, extra=pre),
                   contact=f"<sip:bob@{CALLEE}>", extra="Require: 100rel\nRSeq: 1\n"))
    b.sip(0.25, CALLER, CALLEE,
          request("PRACK", cid, cseq=2, branch="z9hG4bK-prack", extra="RAck: 1 1 INVITE\n"))
    b.sip(0.3, CALLEE, CALLER,
          response(200, "OK", cid, cseq=2, method="PRACK", branch="z9hG4bK-prack"))
    b.sip(
        0.4,
        CALLER,
        CALLEE,
        request(
            "UPDATE",
            cid,
            cseq=3,
            branch="z9hG4bK-upd",
            contact=f"<sip:alice@{CALLER}>",
            body=_pcmu(
                CALLER,
                A_MEDIA,
                version=1,
                extra=pre.replace(
                    "local none\na=curr:qos remote", "local sendrecv\na=curr:qos remote"
                ),
            ),
            extra="Require: precondition\n",
        ),
    )
    b.sip(0.45, CALLEE, CALLER,
          response(200, "OK", cid, cseq=3, method="UPDATE", branch="z9hG4bK-upd",
                   contact=f"<sip:bob@{CALLEE}>",
                   body=_pcmu(CALLEE, B_MEDIA, version=1, extra=pre)))
    b.sip(1.0, CALLEE, CALLER, response(200, "OK", cid, contact=f"<sip:bob@{CALLEE}>"))
    b.sip(1.05, CALLER, CALLEE, request("ACK", cid, cseq=1, branch="z9hG4bK-ack"))
    b.rtp(1.1, CALLER, CALLEE, A_MEDIA, B_MEDIA, ssrc=0xA1, count=50)
    b.rtp(1.1, CALLEE, CALLER, B_MEDIA, A_MEDIA, ssrc=0xB2, count=50)
    return b.write(_out("precond-prack")), {"SDP-PRECONDITION-NO-REQUIRE"}, set()


# ---------------------------------------------------------------- SIP rules
def register_sips_bindings() -> tuple:
    """REGISTER to a SIPS registrar binding a sip: Contact (a binding, not a dialog)."""
    b = Builder()
    b.sip = b.sip_tcp  # type: ignore[method-assign]
    _transaction(b, 0.0, "rv-regsips@example.net", "REGISTER", target=f"sips:{CALLEE}",
                 contact=f"<sip:alice@{CALLER}>", req_extra="Expires: 600\n",
                 rsp_contact=f"<sip:alice@{CALLER}>;expires=600")
    return b.write(_out("register-sips")), {"SIP-SIPS-CONTACT-DOWNGRADE"}, set()


def register_remove_binding() -> tuple:
    """REGISTER removing a binding with Contact;expires=0 and no Expires header."""
    b = Builder()
    _transaction(b, 0.0, "rv-unreg@example.net", "REGISTER", target=f"sip:{CALLEE}",
                 contact=f"<sip:alice@{CALLER}>;expires=0")
    return b.write(_out("register-remove")), {"SIP-REGISTER-MALFORMED"}, set()


def bnc_valid() -> tuple:
    """A SIP-PBX bulk-number registration done right: sip:host;bnc, no user part."""
    b = Builder()
    _transaction(b, 0.0, "rv-bnc@example.net", "REGISTER", target=f"sip:{CALLEE}",
                 contact=f"<sip:{CALLER};bnc>", req_extra="Expires: 600\n",
                 rsp_contact=f"<sip:{CALLER};bnc>;expires=600")
    return b.write(_out("bnc-valid")), {"SIP-BNC-MISUSE"}, set()


def update_without_sdp_during_reinvite() -> tuple:
    """A session-timer UPDATE (no SDP) during a re-INVITE is legal; its 500 is not an
    overlap refusal, so no Retry-After is owed."""
    b = Builder()
    cid = "rv-upd500@example.net"
    _call(b, cid, _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA), bye=False)
    b.sip(2.0, CALLER, CALLEE, invite(cid, cseq=3, to_tag="bbb", branch="z9hG4bK-ri",
                                      body=_pcmu(CALLER, A_MEDIA, version=1)))
    b.sip(2.1, CALLEE, CALLER,
          request("UPDATE", cid, cseq=10, ftag="bbb", ttag="aaa", caller=CALLEE, callee=CALLER,
                  branch="z9hG4bK-up", contact=f"<sip:bob@{CALLEE}>",
                  target=f"sip:alice@{CALLER}"))
    b.sip(2.15, CALLER, CALLEE,
          response(500, "Server Internal Error", cid, cseq=10, method="UPDATE", ftag="bbb",
                   ttag="aaa", caller=CALLEE, callee=CALLER, branch="z9hG4bK-up",
                   via_host=CALLEE))
    b.sip(
        2.5,
        CALLEE,
        CALLER,
        response(200, "OK", cid, cseq=3, branch="z9hG4bK-ri",
                 body=_pcmu(CALLEE, B_MEDIA, version=1), contact=f"<sip:bob@{CALLEE}>"),
    )
    b.sip(2.55, CALLER, CALLEE, request("ACK", cid, cseq=3, branch="z9hG4bK-ria"))
    return b.write(_out("update-500")), {"SIP-OVERLAP-500-NO-RETRY-AFTER"}, set()


def in_dialog_refer() -> tuple:
    """A transfer: in-dialog REFER answered 202 without Contact (no dialog is formed)."""
    b = Builder()
    cid = "rv-refer@example.net"
    _call(b, cid, _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA), bye=False)
    b.sip(2.0, CALLER, CALLEE,
          request("REFER", cid, cseq=3, branch="z9hG4bK-ref", contact=f"<sip:alice@{CALLER}>",
                  extra=f"Refer-To: <sip:carol@{CALLEE}>\n"))
    b.sip(2.05, CALLEE, CALLER,
          response(202, "Accepted", cid, cseq=3, method="REFER", branch="z9hG4bK-ref"))
    b.sip(2.1, CALLEE, CALLER,
          request("NOTIFY", cid, cseq=20, ftag="bbb", ttag="aaa", caller=CALLEE, callee=CALLER,
                  branch="z9hG4bK-not", target=f"sip:alice@{CALLER}",
                  contact=f"<sip:bob@{CALLEE}>",
                  extra="Event: refer\nSubscription-State: terminated;reason=noresource\n",
                  body="SIP/2.0 200 OK\n"))
    b.sip(2.15, CALLER, CALLEE,
          response(200, "OK", cid, cseq=20, method="NOTIFY", ftag="bbb", ttag="aaa",
                   caller=CALLEE, callee=CALLER, branch="z9hG4bK-not", via_host=CALLEE))
    return b.write(_out("refer-in-dialog")), {"SIP-RESPONSE-HEADER-MISSING"}, set()


def refer_no_subscription() -> tuple:
    """REFER with Refer-Sub: false accepted with Refer-Sub: false: no NOTIFY is owed."""
    b = Builder()
    cid = "rv-refersub@example.net"
    _call(b, cid, _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA), bye=False)
    b.sip(
        2.0,
        CALLER,
        CALLEE,
        request(
            "REFER",
            cid,
            cseq=3,
            branch="z9hG4bK-ref",
            contact=f"<sip:alice@{CALLER}>",
            extra=f"Refer-To: <sip:carol@{CALLEE}>\nRefer-Sub: false\nSupported: norefersub\n",
        ),
    )
    b.sip(2.05, CALLEE, CALLER,
          response(200, "OK", cid, cseq=3, method="REFER", branch="z9hG4bK-ref",
                   contact=f"<sip:bob@{CALLEE}>", extra="Refer-Sub: false\n"))
    b.sip(10.0, CALLER, CALLEE, request("BYE", cid, cseq=4, branch="z9hG4bK-bye"))
    b.sip(10.05, CALLEE, CALLER,
          response(200, "OK", cid, cseq=4, method="BYE", branch="z9hG4bK-bye"))
    return b.write(_out("refer-nosub")), {"SIP-REFER-NO-NOTIFY"}, set()


def reinvite_overlap_confirmed() -> tuple:
    """Two re-INVITEs overlapping in a confirmed dialog: glare/overlap, not an early dialog."""
    b = Builder()
    cid = "rv-overlap@example.net"
    _call(b, cid, _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA), bye=False)
    b.sip(2.0, CALLER, CALLEE, invite(cid, cseq=3, to_tag="bbb", branch="z9hG4bK-r1"))
    b.sip(2.1, CALLER, CALLEE, invite(cid, cseq=4, to_tag="bbb", branch="z9hG4bK-r2"))
    b.sip(2.15, CALLEE, CALLER,
          response(500, "Server Internal Error", cid, cseq=4, branch="z9hG4bK-r2",
                   extra="Retry-After: 3\n"))
    b.sip(2.16, CALLER, CALLEE, request("ACK", cid, cseq=4, branch="z9hG4bK-r2"))
    b.sip(2.5, CALLEE, CALLER,
          response(200, "OK", cid, cseq=3, branch="z9hG4bK-r1", body=_pcmu(CALLEE, B_MEDIA),
                   contact=f"<sip:bob@{CALLEE}>"))
    b.sip(
        2.55,
        CALLER,
        CALLEE,
        request(
            "ACK", cid, cseq=3, branch="z9hG4bK-r1a", body=_pcmu(CALLER, A_MEDIA, version=1)
        ),
    )
    return b.write(_out("reinvite-overlap")), {"SIP-REINVITE-IN-EARLY-DIALOG"}, set()


def forked_reliable_provisionals() -> tuple:
    """A forking proxy relays reliable 183s from two phones on one branch, each phone
    numbering its own RSeq."""
    b = Builder()
    cid = "rv-forkrseq@example.net"
    b.sip(0.0, CALLER, PROXY,
          invite(cid, body=_pcmu(CALLER, A_MEDIA), extra="Supported: 100rel\n"))
    for tag, rseq, t in (("f0", 1, 0.2), ("f1", 734, 0.3)):
        b.sip(
            t,
            PROXY,
            CALLER,
            response(183, "Session Progress", cid, ttag=tag, body=_pcmu(CALLEE, B_MEDIA),
                     contact=f"<sip:bob@{CALLEE}>", extra=f"Require: 100rel\nRSeq: {rseq}\n"),
        )
        b.sip(t + 0.05, CALLER, PROXY,
              request("PRACK", cid, cseq=2 + rseq % 2, ttag=tag, branch=f"z9hG4bK-pr-{tag}",
                      extra=f"RAck: {rseq} 1 INVITE\n"))
        b.sip(t + 0.1, PROXY, CALLER,
              response(200, "OK", cid, cseq=2 + rseq % 2, method="PRACK", ttag=tag,
                       branch=f"z9hG4bK-pr-{tag}"))
    b.sip(1.0, PROXY, CALLER, response(486, "Busy Here", cid, ttag="f0"))
    b.sip(1.01, CALLER, PROXY, request("ACK", cid, cseq=1, ttag="f0", branch="z9hG4bK-inv-1"))
    return b.write(_out("fork-rseq")), {"SIP-RSEQ-NOT-SEQUENTIAL"}, set()


def bad_extension_100rel() -> tuple:
    """A 420 rejecting 100rel: reported once, by the 100rel check."""
    b = Builder()
    cid = "rv-420@example.net"
    b.sip(0.0, CALLER, CALLEE,
          invite(cid, body=_pcmu(CALLER, A_MEDIA), extra="Require: 100rel\n"))
    b.sip(0.05, CALLEE, CALLER,
          response(420, "Bad Extension", cid, extra="Unsupported: 100rel\n"))
    b.sip(0.06, CALLER, CALLEE, request("ACK", cid, cseq=1, branch="z9hG4bK-inv-1"))
    return b.write(_out("420-100rel")), {"SIP-REQUIRE-UNSUPPORTED"}, {"SIP-100REL-UNSUPPORTED"}


def tcp_without_rport() -> tuple:
    """A NATed phone over TCP without rport: responses come back on the connection."""
    b = Builder()
    b.sip = b.sip_tcp  # type: ignore[method-assign]
    cid = "rv-tcp@example.net"
    b.sip(
        0.0,
        NAT,
        SBC,
        request(
            "OPTIONS", cid, cseq=1, ttag="", branch="z9hG4bK-o", caller=PHONE, callee=SBC
        ).replace(";rport", ""),
    )
    b.sip(
        0.05,
        SBC,
        NAT,
        response(
            200,
            "OK",
            cid,
            method="OPTIONS",
            ttag="s",
            caller=PHONE,
            callee=SBC,
            branch="z9hG4bK-o",
        ).replace(";rport", f";received={NAT}"),
    )
    return b.write(_out("tcp-no-rport")), {"SIP-NO-RPORT"}, set()


def options_ping_mf0() -> tuple:
    """An SBC's OPTIONS ping with Max-Forwards: 0 (RFC 3261 section 11)."""
    b = Builder()
    cid = "rv-ping@example.net"
    b.sip(
        0.0,
        SBC,
        CALLEE,
        request(
            "OPTIONS", cid, cseq=1, ttag="", branch="z9hG4bK-ping", caller=SBC, max_forwards=0
        ),
    )
    b.sip(
        0.05,
        CALLEE,
        SBC,
        response(
            200, "OK", cid, method="OPTIONS", ttag="s", caller=SBC, branch="z9hG4bK-ping"
        ),
    )
    return b.write(_out("options-mf0")), {"SIP-MAX-FORWARDS-LOW"}, set()


def large_response_udp() -> tuple:
    """A 1400-byte 200 OK over UDP to a small INVITE: RFC 3261 18.1.1 binds requests."""
    b = Builder()
    big = _pcmu(CALLEE, B_MEDIA, extra="".join(f"a=x-pad{i}:{'z' * 40}\n" for i in range(25)))
    _call(b, "rv-bigresp@example.net", _pcmu(CALLER, A_MEDIA), big)
    return b.write(_out("big-response")), {"SIP-UDP-OVERSIZE"}, set()


def spiral() -> tuple:
    """A request spiralling through the same proxy with a new Request-URI (RFC 3261 16.3)."""
    b = Builder()
    cid = "rv-spiral@example.net"
    v1 = f"Via: SIP/2.0/UDP {CALLER}:5060;branch=z9hG4bK-inv-1;rport\n"
    b.sip(0.0, CALLER, PROXY,
          invite(cid, body=_pcmu(CALLER, A_MEDIA), ruri="sip:bob@example.net"))
    b.sip(
        0.01,
        PROXY,
        PROXY,
        invite(cid, body=_pcmu(CALLER, A_MEDIA), branch="z9hG4bK-p1", via_host=PROXY, extra=v1,
               ruri="sip:bob@pbx.example.net", max_forwards=69),
        dport=5070,
    )
    v2 = f"Via: SIP/2.0/UDP {PROXY}:5060;branch=z9hG4bK-p1\n" + v1
    b.sip(
        0.02,
        PROXY,
        CALLEE,
        invite(cid, body=_pcmu(CALLER, A_MEDIA), branch="z9hG4bK-p2", via_host=PROXY, extra=v2,
               ruri=f"sip:bob@{CALLEE}", max_forwards=68),
        sport=5070,
    )
    return b.write(_out("spiral")), {"SIP-VIA-LOOP"}, set()


def contact_private_handled_by_sbc() -> tuple:
    """A NATed phone's private Contact; the SBC sends the in-dialog BYE to the NAT address."""
    path, _, _ = sbc_nat_latching()
    return path, {"SIP-CONTACT-PRIVATE-ADDRESS"}, set()


def via_mismatch_unanswered() -> tuple:
    """A request whose sent-by differs from the source, with no response in the capture."""
    b = Builder()
    b.sip(0.0, NAT, SBC,
          request("OPTIONS", "rv-via@example.net", cseq=1, ttag="", branch="z9hG4bK-v",
                  caller=PHONE, callee=SBC))
    return b.write(_out("via-unanswered")), {"SIP-VIA-RECEIVED-MISMATCH"}, set()


def register_nat_short_capture() -> tuple:
    """A NATed REGISTER granted 3600 s, in a capture that ends 30 s later."""
    b = Builder()
    cid = "rv-natreg@example.net"
    b.sip(0.0, NAT, SBC,
          request("REGISTER", cid, cseq=1, ttag="", branch="z9hG4bK-nr", caller=PHONE,
                  callee=SBC, target=f"sip:{SBC}", contact=f"<sip:alice@{PHONE}>",
                  extra="Expires: 3600\n"))
    b.sip(0.05, SBC, NAT,
          response(200, "OK", cid, method="REGISTER", ttag="s", caller=PHONE, callee=SBC,
                   branch="z9hG4bK-nr", contact=f"<sip:alice@{PHONE}>;expires=3600"))
    b.sip(30.0, NAT, SBC,
          request("OPTIONS", "rv-natreg-2@example.net", cseq=1, ttag="", branch="z9hG4bK-nr2",
                  caller=PHONE, callee=SBC))
    b.sip(30.05, SBC, NAT,
          response(200, "OK", "rv-natreg-2@example.net", method="OPTIONS", ttag="s",
                   caller=PHONE, callee=SBC, branch="z9hG4bK-nr2"))
    return b.write(_out("natreg-short")), {"SIP-REGISTER-EXPIRY-EXCEEDS-NAT"}, set()


def bundled_setup_in_tagged_only() -> tuple:
    """BUNDLE offer with a=setup only in the tagged m= section (RFC 9143), answer repeats it."""
    offer = offer_sdp()
    first = offer.index("a=setup:actpass\n") + len("a=setup:actpass\n")
    offer = offer[:first] + offer[first:].replace("a=setup:actpass\n", "")
    return (
        _webrtc_call(
            _out("bundle-setup"), "rv-setup@example.net", offer, answer_sdp(), tcp=True
        ),
        {"SDP-DTLS-SETUP-INVALID"},
        set(),
    )


def relayed_488() -> tuple:
    """A 488 from the callee relayed back through an SBC: one codec mismatch, not two."""
    b = Builder()
    cid = "rv-488@example.net"
    g729 = sdp(CALLER, A_MEDIA, codecs="18")
    up, down = "z9hG4bK-488-up", "z9hG4bK-488-down"
    b.sip(0.0, CALLER, SBC, invite(cid, body=g729, callee=SBC, branch=up))
    b.sip(0.02, SBC, CALLEE, invite(cid, body=g729, caller=SBC, branch=down))
    b.sip(0.30, CALLEE, SBC, response(488, "Not Acceptable Here", cid, caller=SBC,
                                      branch=down))
    b.sip(0.31, SBC, CALLEE, request("ACK", cid, cseq=1, branch=down, caller=SBC))
    b.sip(0.32, SBC, CALLER, response(488, "Not Acceptable Here", cid, callee=SBC,
                                      branch=up))
    b.sip(0.33, CALLER, SBC, request("ACK", cid, cseq=1, branch=up))
    return b.write(_out("488-relayed")), set(), {"SDP-CODEC-MISMATCH"}


ALL = [relayed_488, retransmitted_491, retransmitted_401, two_realms, retransmitted_423,
       unpracked_retransmitted, register_refresh_with_challenges, forked_invite,
       sbc_same_callid, sbc_nat_latching, asymmetric_rtp, held_call_one_way,
       sbc_rewrites_c_line, rtp_sequence_wrap, rtp_timestamp_wrap, rtp_with_dtmf, opus_jitter,
       different_pt_numbers, codec_change_mid_call, two_calls_same_ports, bundled_audio_video,
       sendonly_answered_inactive, legacy_hold_answered_inactive, offerless_with_prack,
       amr_declarative_params, crypto_offer_with_keymgt, g7221_32k, precondition_in_prack,
       register_sips_bindings, register_remove_binding, bnc_valid,
       update_without_sdp_during_reinvite, in_dialog_refer, refer_no_subscription,
       reinvite_overlap_confirmed, forked_reliable_provisionals, bad_extension_100rel,
       tcp_without_rport, options_ping_mf0, large_response_udp, spiral,
       contact_private_handled_by_sbc, via_mismatch_unanswered, register_nat_short_capture,
       bundled_setup_in_tagged_only]
