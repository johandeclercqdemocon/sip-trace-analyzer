"""Synthetic traces for the registry, WebRTC, STIR/SHAKEN and Q.850 checks.

Each returns (path, expected_check_ids), like tests/scenarios.py, and is added to
scenarios.ALL there. webrtc_clean is the one that matters most: a browser-like
call with every WebRTC feature and the vendor values real stacks send must
produce no finding at all.
"""
from __future__ import annotations

import base64
import json
import pathlib

from .builder import CALLEE, CALLER, Builder, invite, request, response, sdp

DATA = pathlib.Path(__file__).parent / "data"
PORT_A, PORT_B = 40000, 40002
FP_A = "sha-256 " + ":".join(["AB"] * 32)
FP_B = "sha-256 " + ":".join(["CD"] * 32)


def webrtc_sdp(addr: str, port: int, *, offer: bool, ufrag: str, pwd: str, fp: str | None,
               setup: str, bundle: str = "0 1 2", direction_rid: str = "send",
               legacy_sctp: bool = False, extra_audio: str = "", extra_video: str = "",
               video_port: int | None = None) -> str:
    """A Chrome-shaped SDP: BUNDLE of audio, video and a data channel over DTLS-SRTP."""
    ice = (f"a=candidate:1 1 udp 2122260223 {addr} {port} typ host generation 0\n"
           f"a=ice-ufrag:{ufrag}\na=ice-pwd:{pwd}\na=ice-options:trickle\n"
           + (f"a=fingerprint:{fp}\n" if fp else "") + f"a=setup:{setup}\n")
    exts = ("a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level\n"
            "a=extmap:2 http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time\n"
            "a=extmap:3 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01\n"
            "a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid\n")
    rid_dir = direction_rid if offer else ("recv" if direction_rid == "send" else "send")
    vport = port if video_port is None else video_port
    data = (f"m=application {port} DTLS/SCTP 5000\nc=IN IP4 {addr}\n{ice}a=mid:2\n"
            "a=sctpmap:5000 webrtc-datachannel 1024\n"
            if legacy_sctp else
            f"m=application {port} UDP/DTLS/SCTP webrtc-datachannel\nc=IN IP4 {addr}\n{ice}"
            "a=mid:2\na=sctp-port:5000\na=max-message-size:262144\n")
    return (
        "v=0\n"
        f"o=- {4611731400 + port} 2 IN IP4 {addr}\n"
        "s=-\nt=0 0\n"
        + (f"a=group:BUNDLE {bundle}\n" if bundle else "")
        + "a=extmap-allow-mixed\na=msid-semantic: WMS stream1\n"
        f"m=audio {port} UDP/TLS/RTP/SAVPF 111 0 126\nc=IN IP4 {addr}\n{ice}a=mid:0\n{exts}"
        "a=sendrecv\na=msid:stream1 audio1\na=rtcp-mux\na=rtcp-rsize\n"
        "a=rtpmap:111 opus/48000/2\na=rtcp-fb:111 transport-cc\n"
        "a=fmtp:111 minptime=10;useinbandfec=1\na=rtpmap:0 PCMU/8000\n"
        "a=rtpmap:126 telephone-event/8000\na=ssrc:1001 cname:caller-cname\n" + extra_audio
        + f"m=video {vport} UDP/TLS/RTP/SAVPF 96 97\nc=IN IP4 {addr}\n{ice}a=mid:1\n{exts}"
        "a=extmap:5 urn:ietf:params:rtp-hdrext:toffset\n"
        "a=sendrecv\na=msid:stream1 video1\na=rtcp-mux\na=rtcp-rsize\n"
        "a=rtpmap:96 VP8/90000\na=rtcp-fb:96 goog-remb\na=rtcp-fb:96 transport-cc\n"
        "a=rtcp-fb:96 ccm fir\na=rtcp-fb:96 nack\na=rtcp-fb:96 nack pli\n"
        "a=rtpmap:97 rtx/90000\na=fmtp:97 apt=96\n"
        f"a=rid:h {rid_dir}\na=rid:l {rid_dir}\na=simulcast:{rid_dir} h;l\n" + extra_video
        + data)


def offer_sdp(**kw) -> str:
    args = {"offer": True, "ufrag": "F7gI", "pwd": "x9cml8YJ2kRVcFHB0v8Ttj2X", "fp": FP_A,
            "setup": "actpass"}
    args.update(kw)
    return webrtc_sdp(CALLER, PORT_A, **args)


def answer_sdp(**kw) -> str:
    args = {"offer": False, "ufrag": "Ab3d", "pwd": "Qm5rT8vW2yZc4eG6hJ8kL0nP", "fp": FP_B,
            "setup": "active"}
    args.update(kw)
    return webrtc_sdp(CALLEE, PORT_B, **args)


def _call(path: pathlib.Path, cid: str, offer: str, answer: str, *,
          invite_extra: str = "", answer_extra: str = "", contact: str | None = None,
          ruri: str | None = None, tcp: bool = False) -> pathlib.Path:
    """INVITE with offer, 200 with answer, ACK, five seconds of audio both ways, BYE.

    tcp: carry the SIP over TCP, as WebRTC gateways do; browser SDP is far too large for UDP.
    """
    b = Builder()
    if tcp:
        b.sip = b.sip_tcp                                            # type: ignore[method-assign]
    b.sip(0.0, CALLER, CALLEE, invite(cid, body=offer, extra=invite_extra, contact=contact, ruri=ruri))
    b.sip(0.05, CALLEE, CALLER, response(100, "Trying", cid, ttag=""))
    b.sip(0.20, CALLEE, CALLER, response(180, "Ringing", cid))
    b.sip(1.00, CALLEE, CALLER, response(200, "OK", cid, body=answer, extra=answer_extra,
                                         contact=f"<sip:bob@{CALLEE}>"))
    b.sip(1.05, CALLER, CALLEE, request("ACK", cid, cseq=1, branch="z9hG4bK-ack-1"))
    b.rtp(1.10, CALLER, CALLEE, PORT_A, PORT_B, ssrc=0xAAAA, count=250)
    b.rtp(1.10, CALLEE, CALLER, PORT_B, PORT_A, ssrc=0xBBBB, count=250)
    b.sip(6.20, CALLER, CALLEE, request("BYE", cid, cseq=2, branch="z9hG4bK-bye-1"))
    b.sip(6.25, CALLEE, CALLER, response(200, "OK", cid, cseq=2, method="BYE",
                                         branch="z9hG4bK-bye-1"))
    return b.write(path)


def _rejected(b: Builder, t: float, cid: str, status: int, reason: str, extra: str = "",
              invite_extra: str = "", body: str = "", branch: str = "z9hG4bK-inv-1") -> None:
    b.sip(t, CALLER, CALLEE, invite(cid, body=body, extra=invite_extra, branch=branch))
    b.sip(t + 0.05, CALLEE, CALLER, response(100, "Trying", cid, ttag="", branch=branch))
    b.sip(t + 0.30, CALLEE, CALLER, response(status, reason, cid, extra=extra, branch=branch))
    b.sip(t + 0.32, CALLER, CALLEE, request("ACK", cid, cseq=1, branch=branch))


# ---------------------------------------------------------------- WebRTC
def webrtc_clean(path: pathlib.Path = DATA / "webrtc-clean.pcap") -> tuple[pathlib.Path, set[str]]:
    """A browser offer answered by a gateway: ICE, DTLS, BUNDLE, simulcast, RTX, data
    channel, and the unregistered values browsers send. Nothing may be reported."""
    return _call(path, "webrtc-clean@example.net", offer_sdp(), answer_sdp(), tcp=True), set()


def webrtc_ice_dtls(path: pathlib.Path = DATA / "webrtc-dtls.pcap") -> tuple[pathlib.Path, set[str]]:
    """The answer has a 3-character ice-ufrag, echoes actpass, and carries no fingerprint."""
    answer = answer_sdp(ufrag="Ab3", setup="actpass", fp=None)
    return (_call(path, "webrtc-dtls@example.net", offer_sdp(), answer, tcp=True),
            {"SDP-ICE-CREDENTIALS-MISSING", "SDP-DTLS-SETUP-INVALID", "SDP-DTLS-FINGERPRINT-MISSING"})


def webrtc_holdconn(path: pathlib.Path = DATA / "webrtc-holdconn.pcap") -> tuple[pathlib.Path, set[str]]:
    """The answer says a=setup:holdconn, valid for TCP (RFC 4145) but forbidden for a
    DTLS association by RFC 8842 section 5.1."""
    return (_call(path, "webrtc-holdconn@example.net", offer_sdp(), answer_sdp(setup="holdconn"),
                  tcp=True),
            {"SDP-DTLS-SETUP-INVALID"})


def webrtc_placeholder_address(path: pathlib.Path = DATA / "webrtc-placeholder.pcap"
                               ) -> tuple[pathlib.Path, set[str]]:
    """A trickle-ICE offer with the c=IN IP4 0.0.0.0 placeholder of RFC 9429 section
    5.2.1, answered sendonly. With ICE, 0.0.0.0 is not legacy hold, so this is not
    hold signalled two ways. Nothing may be reported."""
    offer = offer_sdp().replace(f"c=IN IP4 {CALLER}", "c=IN IP4 0.0.0.0")
    answer = answer_sdp().replace("a=sendrecv\na=msid:stream1 audio1",
                                  "a=sendonly\na=msid:stream1 audio1", 1)
    return _call(path, "webrtc-placeholder@example.net", offer, answer, tcp=True), set()


def webrtc_bundle(path: pathlib.Path = DATA / "webrtc-bundle.pcap") -> tuple[pathlib.Path, set[str]]:
    """Offer: BUNDLE names a mid that does not exist, audio requires rtcp-mux, tls-id
    differs across bundled media. Answer: keeps rejected video in its BUNDLE group and
    accepts audio without rtcp-mux."""
    offer = offer_sdp(bundle="0 1 2 3",
                      extra_audio="a=rtcp-mux-only\na=tls-id:abc123\n",
                      extra_video="a=tls-id:def456\n")
    answer = answer_sdp(video_port=0).replace("a=rtcp-mux\na=rtcp-rsize\na=rtpmap:111",
                                              "a=rtcp-rsize\na=rtpmap:111", 1)
    return (_call(path, "webrtc-bundle@example.net", offer, answer, tcp=True),
            {"SDP-BUNDLE-MID-MISSING", "SDP-BUNDLE-MUX-VIOLATION",
             "SDP-BUNDLE-ANSWER-INCONSISTENT", "SDP-RTCP-MUX-ONLY-REJECTED",
             "SDP-PORT-ZERO",                     # the declined video, correctly reported too
             "SDP-PORT-ZERO-CANDIDATES"})         # and it still lists its ICE candidates


def webrtc_rtp_details(path: pathlib.Path = DATA / "webrtc-rtp.pcap") -> tuple[pathlib.Path, set[str]]:
    """Offer: extmap id 5 reused for a second URI, rtx repairing a payload type that is
    not offered, simulcast naming an undeclared layer."""
    offer = offer_sdp(extra_video="a=extmap:5 urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id\n"
                                  "a=rtpmap:98 rtx/90000\na=fmtp:98 apt=99\n")
    offer = offer.replace("a=simulcast:send h;l", "a=simulcast:send h;m;l")
    return (_call(path, "webrtc-rtp@example.net", offer, answer_sdp(), tcp=True),
            {"SDP-EXTMAP-ID-CONFLICT", "SDP-RTX-APT-INVALID", "SDP-SIMULCAST-RID-UNDECLARED"})


def webrtc_datachannel(path: pathlib.Path = DATA / "webrtc-sctp.pcap") -> tuple[pathlib.Path, set[str]]:
    """A legacy-syntax data channel (sctpmap, DTLS/SCTP) answered in RFC 8841 syntax.
    DTLS/SCTP itself was never registered, so the protocol check fires too."""
    return (_call(path, "webrtc-sctp@example.net", offer_sdp(legacy_sctp=True), answer_sdp(), tcp=True),
            {"SDP-SCTP-SYNTAX-MISMATCH", "SDP-PROTO-UNREGISTERED"})


# ---------------------------------------------------------------- registry
def registry_values(path: pathlib.Path = DATA / "registry.pcap") -> tuple[pathlib.Path, set[str]]:
    """A plain SIP call carrying one unregistered value of every kind the registry checks know."""
    extra = ("a=x-frobnicate:1\nb=FOO:64\na=rtcp-fb:0 nack bogus\n"
             "a=extmap:1 urn:example:not-registered\na=mid:0\n")
    offer = sdp(CALLER, PORT_A, codecs="0 101", proto="RTP/AVPZ", extra=extra)
    offer = offer.replace("t=0 0\n", "t=0 0\na=group:FRAME 0\na=rtcp-mux\n")
    answer = sdp(CALLEE, PORT_B, codecs="0 101", proto="RTP/AVPZ", extra="a=mid:0\n")
    path = _call(path, "registry@example.net", offer, answer,
                 invite_extra="Supported: timer, frobnicate-ext\nAllow-Events: talk, frobnicate\n",
                 contact=f"<sip:alice@{CALLER};frob=1;rinstance=8a7b>")
    return path, {"SDP-ATTR-UNREGISTERED", "SDP-ATTR-WRONG-LEVEL", "SDP-PROTO-UNREGISTERED",
                  "SDP-BWTYPE-UNREGISTERED", "SDP-RTCP-FB-UNKNOWN", "SDP-EXTMAP-URI-UNKNOWN",
                  "SDP-GROUP-SEMANTICS-UNKNOWN", "SIP-OPTION-TAG-UNKNOWN",
                  "SIP-EVENT-PACKAGE-UNKNOWN", "SIP-URI-PARAM-UNREGISTERED"}


# ---------------------------------------------------------------- STIR/SHAKEN
def _b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def identity(orig: str, dest: str, iat: int, attest: str) -> str:
    header = _b64({"alg": "ES256", "ppt": "shaken", "typ": "passport",
                   "x5u": "https://cert.example.net/sp.pem"})
    payload = _b64({"attest": attest, "dest": {"tn": [dest]}, "iat": iat,
                    "orig": {"tn": orig}, "origid": "de305d54-75b4-431b-adb2-eb6b9e546014"})
    return (f"Identity: {header}.{payload}.c2lnbmF0dXJl;info=<https://cert.example.net/sp.pem>;"
            "alg=ES256;ppt=shaken\n")


DATE = "Tue, 08 Dec 2026 15:00:00 GMT"
DATE_EPOCH = 1796742000


def stir(path: pathlib.Path = DATA / "stir.pcap") -> tuple[pathlib.Path, set[str]]:
    """Call 1 is signed correctly (attestation A only). Call 2 was signed an hour before
    its Date, for a national number that is not the E.164 From, and is rejected with 438."""
    b = Builder()
    good = (f"Date: {DATE}\n" + identity("32471123456", "3225551234", DATE_EPOCH, "A")
            + "P-Asserted-Identity: <sip:+32471123456@example.net;user=phone>\n")
    cid = "stir-good@example.net"
    b.sip(0.0, CALLER, CALLEE, invite(cid, body=sdp(CALLER, PORT_A), extra=good,
                                      ruri=f"sip:+3225551234@{CALLEE};user=phone"))
    b.sip(0.05, CALLEE, CALLER, response(100, "Trying", cid, ttag=""))
    b.sip(1.00, CALLEE, CALLER, response(200, "OK", cid, body=sdp(CALLEE, PORT_B),
                                         contact=f"<sip:bob@{CALLEE}>"))
    b.sip(1.05, CALLER, CALLEE, request("ACK", cid, cseq=1, branch="z9hG4bK-ack-1"))
    b.rtp(1.10, CALLER, CALLEE, PORT_A, PORT_B, ssrc=0xAAAA, count=250)
    b.rtp(1.10, CALLEE, CALLER, PORT_B, PORT_A, ssrc=0xBBBB, count=250)
    b.sip(6.20, CALLER, CALLEE, request("BYE", cid, cseq=2, branch="z9hG4bK-bye-1"))
    b.sip(6.25, CALLEE, CALLER, response(200, "OK", cid, cseq=2, method="BYE",
                                         branch="z9hG4bK-bye-1"))
    bad = (f"Date: {DATE}\n" + identity("0471123456", "3225551234", DATE_EPOCH - 3600, "C")
           + "P-Asserted-Identity: <sip:+32471123456@example.net;user=phone>\n")
    _rejected(b, 10.0, "stir-bad@example.net", 438, "Invalid Identity Header",
              invite_extra=bad, body=sdp(CALLER, PORT_A), branch="z9hG4bK-inv-2")
    return b.write(path), {"SIP-IDENTITY-ATTESTATION", "SIP-IDENTITY-STALE",
                           "SIP-IDENTITY-TN-MISMATCH", "SIP-IDENTITY-REJECTED"}


# ---------------------------------------------------------------- Q.850
def q850(path: pathlib.Path = DATA / "q850.pcap") -> tuple[pathlib.Path, set[str]]:
    """486 with cause 17 and 603 with cause 21 agree with RFC 3398; 404 with cause 17
    (user busy) does not."""
    b = Builder()
    _rejected(b, 0.0, "q850-busy@example.net", 486, "Busy Here",
              extra='Reason: Q.850;cause=17;text="User busy"\n')
    _rejected(b, 1.0, "q850-decline@example.net", 603, "Decline",
              extra='Reason: Q.850;cause=21;text="Call rejected"\n', branch="z9hG4bK-inv-2")
    _rejected(b, 2.0, "q850-wrong@example.net", 404, "Not Found",
              extra='Reason: Q.850;cause=17;text="User busy"\n', branch="z9hG4bK-inv-3")
    return b.write(path), {"SIP-REASON-CAUSE-MISMATCH"}


ALL = [webrtc_clean, webrtc_ice_dtls, webrtc_holdconn, webrtc_placeholder_address, webrtc_bundle, webrtc_rtp_details, webrtc_datachannel,
       registry_values, stir, q850]
