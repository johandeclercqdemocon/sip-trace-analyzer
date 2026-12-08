"""Synthetic traces for the checks built from the 2026-12-08 rule review.

One small trace per check (ingest/candidates.py names the rules behind each). Like
the other scenario modules, each returns (path, expected_check_ids) and is added to
scenarios.ALL, so every check must fire where it is planted and nowhere else.
Traces carry no RTP unless the check is about media: the faults are in signalling.
"""
from __future__ import annotations

import pathlib

from .builder import CALLEE, CALLER, Builder, invite, request, response, sdp
from .scenarios_standards import _call as _webrtc_call
from .scenarios_standards import answer_sdp, offer_sdp

DATA = pathlib.Path(__file__).parent / "data"
A_MEDIA, B_MEDIA = 40000, 40002


def body(addr: str, port: int, media: str, *, version: int = 0, session: str = "s=-",
         extra_session: str = "", sid: int | None = None) -> str:
    """A hand-written SDP: `media` is everything from the m= line on."""
    return (f"v=0\no=- {sid or 1000 + port} {version} IN IP4 {addr}\n{session}\n"
            f"c=IN IP4 {addr}\nt=0 0\n{extra_session}{media}")


def _call(b: Builder, cid: str, offer: str = "", answer: str = "", *, t: float = 0.0,
          invite_extra: str = "", ok_extra: str = "", contact: str | None = None,
          ruri: str | None = None, ok_contact: str | None = None, bye: bool = True,
          pt: int | None = 0) -> None:
    """INVITE, 100, 180, 200, ACK, a second of RTP each way and (optionally) BYE.

    pt=None sends no RTP, for media other than audio.
    """
    b.sip(t, CALLER, CALLEE, invite(cid, body=offer, extra=invite_extra, contact=contact,
                                    ruri=ruri))
    b.sip(t + 0.05, CALLEE, CALLER, response(100, "Trying", cid, ttag=""))
    b.sip(t + 0.20, CALLEE, CALLER, response(180, "Ringing", cid))
    b.sip(t + 1.00, CALLEE, CALLER, response(200, "OK", cid, body=answer, extra=ok_extra,
                                             contact=ok_contact or f"<sip:bob@{CALLEE}>"))
    b.sip(t + 1.05, CALLER, CALLEE, request("ACK", cid, cseq=1, branch="z9hG4bK-ack-1",
                                            target=ok_contact and ok_contact.strip("<>")))
    if pt is not None:
        b.rtp(t + 1.10, CALLER, CALLEE, A_MEDIA, B_MEDIA, ssrc=0xA1A1, count=50, pt=pt)
        b.rtp(t + 1.10, CALLEE, CALLER, B_MEDIA, A_MEDIA, ssrc=0xB2B2, count=50, pt=pt)
    if bye:
        b.sip(t + 3.00, CALLER, CALLEE, request("BYE", cid, cseq=2, branch="z9hG4bK-bye-1"))
        b.sip(t + 3.05, CALLEE, CALLER, response(200, "OK", cid, cseq=2, method="BYE",
                                                 branch="z9hG4bK-bye-1"))


def _transaction(b: Builder, t: float, cid: str, method: str, status: int = 200,
                 reason: str = "OK", *, req_extra: str = "", rsp_extra: str = "",
                 target: str | None = None, contact: str | None = None,
                 rsp_contact: str | None = None, ttag: str = "", req_body: str = "",
                 branch: str | None = None) -> None:
    """One non-INVITE request and its final response, outside any dialog."""
    br = branch or f"z9hG4bK-{method.lower()}-{cid[:6]}"
    b.sip(t, CALLER, CALLEE, request(method, cid, cseq=1, ttag=ttag, branch=br, target=target,
                                     contact=contact, extra=req_extra, body=req_body))
    b.sip(t + 0.05, CALLEE, CALLER, response(status, reason, cid, cseq=1, method=method,
                                             ttag=ttag or "srv", branch=br, extra=rsp_extra,
                                             contact=rsp_contact))


def _pcmu(addr: str, port: int, **kw) -> str:
    return sdp(addr, port, codecs="0", **kw)


# ---------------------------------------------------------------- tier A
def ack_mismatch(path: pathlib.Path = DATA / "rule-ack.pcap") -> tuple[pathlib.Path, set[str]]:
    """A 486 acknowledged with the wrong CSeq number (RFC 3261 section 17.1.1.3)."""
    b = Builder()
    cid = "rule-ack@example.net"
    b.sip(0.0, CALLER, CALLEE, invite(cid, body=_pcmu(CALLER, A_MEDIA)))
    b.sip(0.05, CALLEE, CALLER, response(100, "Trying", cid, ttag=""))
    b.sip(0.30, CALLEE, CALLER, response(486, "Busy Here", cid))
    b.sip(0.32, CALLER, CALLEE, request("ACK", cid, cseq=2, branch="z9hG4bK-inv-1"))
    return b.write(path), {"SIP-ACK-MISMATCH"}


def cancel_mismatch(path: pathlib.Path = DATA / "rule-cancel.pcap") -> tuple[pathlib.Path, set[str]]:
    """A CANCEL to another Request-URI, carrying Require (RFC 3261 section 9.1)."""
    b = Builder()
    cid = "rule-cancel@example.net"
    b.sip(0.0, CALLER, CALLEE, invite(cid, body=_pcmu(CALLER, A_MEDIA)))
    b.sip(0.05, CALLEE, CALLER, response(100, "Trying", cid, ttag=""))
    b.sip(0.20, CALLEE, CALLER, response(180, "Ringing", cid))
    b.sip(2.00, CALLER, CALLEE, request("CANCEL", cid, cseq=1, ttag="", branch="z9hG4bK-inv-1",
                                        target=f"sip:robert@{CALLEE}",
                                        extra="Require: timer\n"))
    b.sip(2.05, CALLEE, CALLER, response(200, "OK", cid, method="CANCEL", ttag="bbb"))
    b.sip(2.06, CALLEE, CALLER, response(487, "Request Terminated", cid))
    b.sip(2.08, CALLER, CALLEE, request("ACK", cid, cseq=1, branch="z9hG4bK-inv-1"))
    return b.write(path), {"SIP-CANCEL-MISMATCH"}


def sips_downgrade(path: pathlib.Path = DATA / "rule-sips.pcap") -> tuple[pathlib.Path, set[str]]:
    """A SIPS call whose INVITE gives a plain sip: Contact (RFC 3261 section 8.1.1.8)."""
    b = Builder()
    b.sip = b.sip_tcp                                               # type: ignore[method-assign]
    _call(b, "rule-sips@example.net", _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA),
          ruri=f"sips:bob@{CALLEE}", ok_contact=f"<sips:bob@{CALLEE}>")
    return b.write(path), {"SIP-SIPS-CONTACT-DOWNGRADE"}


def register_malformed(path: pathlib.Path = DATA / "rule-register.pcap"
                       ) -> tuple[pathlib.Path, set[str]]:
    """REGISTER to a URI with a user part, Contact: * with Expires 3600, and a 200
    that carries Record-Route (RFC 3261 sections 10.2, 10.2.2, 10.3)."""
    b = Builder()
    _transaction(b, 0.0, "rule-reg@example.net", "REGISTER", target=f"sip:alice@{CALLEE}",
                 contact="*", req_extra="Expires: 3600\n",
                 rsp_extra=f"Record-Route: <sip:{CALLEE};lr>\n")
    return b.write(path), {"SIP-REGISTER-MALFORMED"}


def duplicate_parameter(path: pathlib.Path = DATA / "rule-dupparam.pcap"
                        ) -> tuple[pathlib.Path, set[str]]:
    """An OPTIONS whose Request-URI says transport twice (RFC 3261 section 19.1.1)."""
    b = Builder()
    _transaction(b, 0.0, "rule-dup@example.net", "OPTIONS",
                 target=f"sip:bob@{CALLEE};transport=udp;transport=tcp")
    return b.write(path), {"SIP-DUPLICATE-PARAMETER"}


def amr_params_changed(path: pathlib.Path = DATA / "rule-amr.pcap") -> tuple[pathlib.Path, set[str]]:
    """AMR offered octet-aligned, answered bandwidth-efficient (RFC 4867 section 8.3.1)."""
    b = Builder()
    offer = body(CALLER, A_MEDIA, f"m=audio {A_MEDIA} RTP/AVP 97\na=rtpmap:97 AMR/8000\n"
                 "a=fmtp:97 octet-align=1;mode-set=7\na=sendrecv\n")
    answer = body(CALLEE, B_MEDIA, f"m=audio {B_MEDIA} RTP/AVP 97\na=rtpmap:97 AMR/8000\n"
                  "a=fmtp:97 mode-set=7\na=sendrecv\n")
    _call(b, "rule-amr@example.net", offer, answer, pt=97)
    return b.write(path), {"SDP-AMR-PARAMS-CHANGED"}


def crypto_invalid(path: pathlib.Path = DATA / "rule-crypto.pcap") -> tuple[pathlib.Path, set[str]]:
    """An SDES offer with crypto tag 1 twice, answered with tag 3 (RFC 4568 section 5.1)."""
    b = Builder()
    key = "inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz"
    offer = body(CALLER, A_MEDIA, f"m=audio {A_MEDIA} RTP/SAVP 0\na=rtpmap:0 PCMU/8000\n"
                 f"a=crypto:1 AES_CM_128_HMAC_SHA1_80 {key}\n"
                 f"a=crypto:1 AES_CM_128_HMAC_SHA1_32 {key}\na=sendrecv\n")
    answer = body(CALLEE, B_MEDIA, f"m=audio {B_MEDIA} RTP/SAVP 0\na=rtpmap:0 PCMU/8000\n"
                  f"a=crypto:3 AES_CM_128_HMAC_SHA1_80 {key}\na=sendrecv\n")
    _call(b, "rule-crypto@example.net", offer, answer)
    return b.write(path), {"SDP-CRYPTO-INVALID"}


def codec_unregistered(path: pathlib.Path = DATA / "rule-codec.pcap") -> tuple[pathlib.Path, set[str]]:
    """Opus at 16000 Hz (registered at 48000), and 'G729a', which is no media type."""
    b = Builder()
    offer = body(CALLER, A_MEDIA, f"m=audio {A_MEDIA} RTP/AVP 96 97 0\n"
                 "a=rtpmap:96 opus/16000\na=rtpmap:97 G729a/8000\na=rtpmap:0 PCMU/8000\n"
                 "a=sendrecv\n")
    _call(b, "rule-codec@example.net", offer, _pcmu(CALLEE, B_MEDIA))
    return b.write(path), {"SDP-CODEC-UNREGISTERED"}


# ---------------------------------------------------------------- tier B
def _reinvite(b: Builder, t: float, cid: str, offer: str, answer: str, cseq: int = 3) -> None:
    br = f"z9hG4bK-reinv-{cseq}"
    b.sip(t, CALLER, CALLEE, invite(cid, cseq=cseq, to_tag="bbb", branch=br, body=offer))
    b.sip(t + 0.05, CALLEE, CALLER, response(200, "OK", cid, cseq=cseq, branch=br, body=answer,
                                             contact=f"<sip:bob@{CALLEE}>"))
    b.sip(t + 0.10, CALLER, CALLEE, request("ACK", cid, cseq=cseq, branch=f"z9hG4bK-ack-{cseq}"))


def payload_mapping_changed(path: pathlib.Path = DATA / "rule-ptmap.pcap"
                            ) -> tuple[pathlib.Path, set[str]]:
    """Payload type 96 is iLBC, then opus in a re-INVITE (RFC 3264 section 8.3.2)."""
    b = Builder()
    cid = "rule-ptmap@example.net"
    m1 = f"m=audio {A_MEDIA} RTP/AVP 96 0\na=rtpmap:96 iLBC/8000\na=rtpmap:0 PCMU/8000\na=sendrecv\n"
    m2 = (f"m=audio {A_MEDIA} RTP/AVP 96 0\na=rtpmap:96 opus/48000/2\na=rtpmap:0 PCMU/8000\n"
          "a=sendrecv\n")
    _call(b, cid, body(CALLER, A_MEDIA, m1), _pcmu(CALLEE, B_MEDIA), bye=False)
    _reinvite(b, 2.0, cid, body(CALLER, A_MEDIA, m2, version=1), _pcmu(CALLEE, B_MEDIA, version=1))
    return b.write(path), {"SDP-PAYLOAD-MAPPING-CHANGED"}


def mline_removed(path: pathlib.Path = DATA / "rule-mline.pcap") -> tuple[pathlib.Path, set[str]]:
    """Audio and video, then a re-INVITE that drops the video m= line (RFC 3264 section 8)."""
    b = Builder()
    cid = "rule-mline@example.net"
    av = (f"m=audio {A_MEDIA} RTP/AVP 0\na=rtpmap:0 PCMU/8000\na=sendrecv\n"
          f"m=video {A_MEDIA + 2} RTP/AVP 34\na=rtpmap:34 H263/90000\na=sendrecv\n")
    av_answer = (f"m=audio {B_MEDIA} RTP/AVP 0\na=rtpmap:0 PCMU/8000\na=sendrecv\n"
                 f"m=video {B_MEDIA + 2} RTP/AVP 34\na=rtpmap:34 H263/90000\na=sendrecv\n")
    _call(b, cid, body(CALLER, A_MEDIA, av), body(CALLEE, B_MEDIA, av_answer), bye=False)
    _reinvite(b, 2.0, cid, _pcmu(CALLER, A_MEDIA, version=1, session_id=1000 + A_MEDIA),
              body(CALLEE, B_MEDIA, av_answer.split("m=video")[0], version=1))
    return b.write(path), {"SDP-MLINE-REMOVED"}


def answer_format_not_offered(path: pathlib.Path = DATA / "rule-answerfmt.pcap"
                              ) -> tuple[pathlib.Path, set[str]]:
    """PCMU offered; the answer adds PCMA (RFC 3264 section 6.1)."""
    b = Builder()
    _call(b, "rule-fmt@example.net", _pcmu(CALLER, A_MEDIA), sdp(CALLEE, B_MEDIA, codecs="0 8"))
    return b.write(path), {"SDP-ANSWER-FORMAT-NOT-OFFERED"}


def rtcp_mux_unoffered(path: pathlib.Path = DATA / "rule-rtcpmux.pcap"
                       ) -> tuple[pathlib.Path, set[str]]:
    """The answer multiplexes RTCP the offer never asked to (RFC 8035 section 3.1)."""
    b = Builder()
    _call(b, "rule-mux@example.net", _pcmu(CALLER, A_MEDIA),
          _pcmu(CALLEE, B_MEDIA, extra="a=rtcp-mux\n"))
    return b.write(path), {"SDP-RTCP-MUX-UNOFFERED"}


def simulcast_answer_invalid(path: pathlib.Path = DATA / "rule-simulcast.pcap"
                             ) -> tuple[pathlib.Path, set[str]]:
    """The browser offers to send simulcast; the answer also says send (RFC 8853 5.3.2)."""
    answer = answer_sdp(direction_rid="recv")       # answer-side flip makes it 'send'
    return (_webrtc_call(path, "rule-simulcast@example.net", offer_sdp(), answer, tcp=True),
            {"SDP-SIMULCAST-ANSWER-INVALID"})


def session_timer_invalid(path: pathlib.Path = DATA / "rule-sesstimer.pcap"
                          ) -> tuple[pathlib.Path, set[str]]:
    """The 200 raises Session-Expires and names no refresher (RFC 4028 section 9)."""
    b = Builder()
    _call(b, "rule-st@example.net", _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA),
          invite_extra="Supported: timer\nSession-Expires: 1800\n",
          ok_extra="Require: timer\nSession-Expires: 3600\n")
    return b.write(path), {"SIP-SESSION-TIMER-INVALID"}


def bye_state_invalid(path: pathlib.Path = DATA / "rule-bye.pcap") -> tuple[pathlib.Path, set[str]]:
    """The callee hangs up 20 ms after its 200, before the ACK arrives (RFC 3261 15)."""
    b = Builder()
    cid = "rule-bye@example.net"
    _call(b, cid, _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA), bye=False)
    # Re-time: the BYE goes out between the 200 (1.00) and the ACK (1.05).
    b.sip(1.02, CALLEE, CALLER, request("BYE", cid, cseq=1, ftag="bbb", ttag="aaa",
                                        caller=CALLEE, callee=CALLER, branch="z9hG4bK-cbye-1",
                                        target=f"sip:alice@{CALLER}"))
    b.sip(1.10, CALLER, CALLEE, response(200, "OK", cid, cseq=1, method="BYE", ftag="bbb",
                                         ttag="aaa", caller=CALLEE, callee=CALLER,
                                         branch="z9hG4bK-cbye-1", via_host=CALLEE))
    return b.write(path), {"SIP-BYE-STATE-INVALID"}


def non_invite_provisional(path: pathlib.Path = DATA / "rule-nonprov.pcap"
                           ) -> tuple[pathlib.Path, set[str]]:
    """An OPTIONS answered 180 Ringing before its 200 (RFC 4320 section 4.1)."""
    b = Builder()
    cid = "rule-np@example.net"
    br = "z9hG4bK-np-1"
    b.sip(0.0, CALLER, CALLEE, request("OPTIONS", cid, cseq=1, ttag="", branch=br))
    b.sip(0.02, CALLEE, CALLER, response(180, "Ringing", cid, method="OPTIONS", branch=br))
    b.sip(0.05, CALLEE, CALLER, response(200, "OK", cid, method="OPTIONS", branch=br))
    return b.write(path), {"SIP-NON-INVITE-PROVISIONAL"}


def rel100_unsolicited(path: pathlib.Path = DATA / "rule-100rel.pcap"
                       ) -> tuple[pathlib.Path, set[str]]:
    """A reliable 183 to an INVITE that never mentioned 100rel (RFC 3262 section 3)."""
    b = Builder()
    cid = "rule-100rel@example.net"
    b.sip(0.0, CALLER, CALLEE, invite(cid, body=_pcmu(CALLER, A_MEDIA)))
    b.sip(0.05, CALLEE, CALLER, response(100, "Trying", cid, ttag=""))
    b.sip(0.20, CALLEE, CALLER, response(183, "Session Progress", cid,
                                         body=_pcmu(CALLEE, B_MEDIA),
                                         contact=f"<sip:bob@{CALLEE}>",
                                         extra="Require: 100rel\nRSeq: 1\n"))
    b.sip(0.25, CALLER, CALLEE, request("PRACK", cid, cseq=2, branch="z9hG4bK-prack-1",
                                        extra="RAck: 1 1 INVITE\n"))
    b.sip(0.30, CALLEE, CALLER, response(200, "OK", cid, cseq=2, method="PRACK",
                                         branch="z9hG4bK-prack-1"))
    b.sip(1.00, CALLEE, CALLER, response(200, "OK", cid, body=_pcmu(CALLEE, B_MEDIA),
                                         contact=f"<sip:bob@{CALLEE}>"))
    b.sip(1.05, CALLER, CALLEE, request("ACK", cid, cseq=1, branch="z9hG4bK-ack-1"))
    b.rtp(1.10, CALLER, CALLEE, A_MEDIA, B_MEDIA, ssrc=0xA1A1, count=50)
    b.rtp(1.10, CALLEE, CALLER, B_MEDIA, A_MEDIA, ssrc=0xB2B2, count=50)
    b.sip(3.00, CALLER, CALLEE, request("BYE", cid, cseq=3, branch="z9hG4bK-bye-1"))
    b.sip(3.05, CALLEE, CALLER, response(200, "OK", cid, cseq=3, method="BYE",
                                         branch="z9hG4bK-bye-1"))
    return b.write(path), {"SIP-100REL-UNSOLICITED"}


def option_tag_misplaced(path: pathlib.Path = DATA / "rule-optiontag.pcap"
                         ) -> tuple[pathlib.Path, set[str]]:
    """An OPTIONS with Require: 100rel, which only INVITE may carry (RFC 3262 section 4)."""
    b = Builder()
    _transaction(b, 0.0, "rule-tag@example.net", "OPTIONS", req_extra="Require: 100rel\n")
    return b.write(path), {"SIP-OPTION-TAG-MISPLACED"}


def overlap_500(path: pathlib.Path = DATA / "rule-overlap.pcap") -> tuple[pathlib.Path, set[str]]:
    """An UPDATE overlapping a pending re-INVITE, refused 500 with no Retry-After."""
    b = Builder()
    cid = "rule-overlap@example.net"
    _call(b, cid, _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA), bye=False)
    b.sip(2.0, CALLER, CALLEE, invite(cid, cseq=3, to_tag="bbb", branch="z9hG4bK-reinv-3",
                                      body=_pcmu(CALLER, A_MEDIA, version=1,
                                                 direction="sendonly")))
    b.sip(2.1, CALLER, CALLEE, request("UPDATE", cid, cseq=4, branch="z9hG4bK-upd-4",
                                       contact=f"<sip:alice@{CALLER}>"))
    b.sip(2.15, CALLEE, CALLER, response(500, "Server Internal Error", cid, cseq=4,
                                         method="UPDATE", branch="z9hG4bK-upd-4"))
    b.sip(2.5, CALLEE, CALLER, response(200, "OK", cid, cseq=3, branch="z9hG4bK-reinv-3",
                                        body=_pcmu(CALLEE, B_MEDIA, version=1,
                                                   direction="recvonly"),
                                        contact=f"<sip:bob@{CALLEE}>"))
    b.sip(2.55, CALLER, CALLEE, request("ACK", cid, cseq=3, branch="z9hG4bK-ack-3"))
    return b.write(path), {"SIP-OVERLAP-500-NO-RETRY-AFTER", "SIP-NON-INVITE-FAILED"}


def publish_invalid(path: pathlib.Path = DATA / "rule-publish.pcap") -> tuple[pathlib.Path, set[str]]:
    """An initial PUBLISH (no SIP-If-Match) with no body (RFC 3903 section 4.2)."""
    b = Builder()
    _transaction(b, 0.0, "rule-pub@example.net", "PUBLISH", req_extra="Event: presence\n",
                 rsp_extra="SIP-ETag: dx200xyz\nExpires: 3600\n")
    return b.write(path), {"SIP-PUBLISH-INVALID"}


def replaces_invalid(path: pathlib.Path = DATA / "rule-replaces.pcap"
                     ) -> tuple[pathlib.Path, set[str]]:
    """Replaces in an OPTIONS, with no from-tag (RFC 3891 sections 3 and 6.1)."""
    b = Builder()
    _transaction(b, 0.0, "rule-repl@example.net", "OPTIONS",
                 req_extra="Replaces: other-call@example.net;to-tag=7743\n")
    return b.write(path), {"SIP-REPLACES-INVALID"}


def ice_zero_address_hold(path: pathlib.Path = DATA / "rule-icehold.pcap"
                          ) -> tuple[pathlib.Path, set[str]]:
    """A browser call held by moving the ICE streams to c=0.0.0.0 (RFC 8839 4.4.1.1.1)."""
    cid = "rule-icehold@example.net"
    b = Builder()
    b.sip = b.sip_tcp                                               # type: ignore[method-assign]
    _call(b, cid, offer_sdp(), answer_sdp(), bye=False, pt=111)
    hold = offer_sdp().replace(f"c=IN IP4 {CALLER}", "c=IN IP4 0.0.0.0").replace(
        " 2 IN IP4 ", " 3 IN IP4 ", 1)
    _reinvite(b, 3.0, cid, hold, answer_sdp().replace(" 2 IN IP4 ", " 3 IN IP4 ", 1))
    return b.write(path), {"SDP-ICE-ZERO-ADDRESS-HOLD"}


def precondition_no_require(path: pathlib.Path = DATA / "rule-precond.pcap"
                            ) -> tuple[pathlib.Path, set[str]]:
    """A mandatory QoS precondition with no Require: precondition (RFC 3312 section 11)."""
    b = Builder()
    pre = ("a=curr:qos local none\na=curr:qos remote none\n"
           "a=des:qos mandatory local sendrecv\na=des:qos none remote sendrecv\n")
    _call(b, "rule-pre@example.net", _pcmu(CALLER, A_MEDIA, extra=pre), _pcmu(CALLEE, B_MEDIA),
          invite_extra="Supported: 100rel\n")
    return b.write(path), {"SDP-PRECONDITION-NO-REQUIRE"}


def group_port_zero(path: pathlib.Path = DATA / "rule-groupzero.pcap"
                    ) -> tuple[pathlib.Path, set[str]]:
    """Lip-sync group LS naming a video m= line whose port is 0 (RFC 5888 section 9.2)."""
    b = Builder()
    media = (f"m=audio {A_MEDIA} RTP/AVP 0\na=mid:1\na=rtpmap:0 PCMU/8000\na=sendrecv\n"
             "m=video 0 RTP/AVP 34\na=mid:2\na=rtpmap:34 H263/90000\n")
    answer = (f"m=audio {B_MEDIA} RTP/AVP 0\na=mid:1\na=rtpmap:0 PCMU/8000\na=sendrecv\n"
              "m=video 0 RTP/AVP 34\na=mid:2\n")
    _call(b, "rule-group@example.net", body(CALLER, A_MEDIA, media, extra_session="a=group:LS 1 2\n"),
          body(CALLEE, B_MEDIA, answer))
    return b.write(path), {"SDP-GROUP-PORT-ZERO"}


def obsolete_fields(path: pathlib.Path = DATA / "rule-obsolete.pcap") -> tuple[pathlib.Path, set[str]]:
    """An offer with an empty s= line and a k= line (RFC 8866 sections 5.3 and 5.12)."""
    b = Builder()
    offer = body(CALLER, A_MEDIA, f"m=audio {A_MEDIA} RTP/AVP 0\nk=clear:secret\n"
                 "a=rtpmap:0 PCMU/8000\na=sendrecv\n", session="s=")
    _call(b, "rule-obs@example.net", offer, _pcmu(CALLEE, B_MEDIA))
    return b.write(path), {"SDP-OBSOLETE-FIELDS"}


# ---------------------------------------------------------------- tier C
def info_package_invalid(path: pathlib.Path = DATA / "rule-info.pcap") -> tuple[pathlib.Path, set[str]]:
    """INFO for package 'dtmf' when the callee only listed 'g.3gpp.state' (RFC 6086)."""
    b = Builder()
    cid = "rule-info@example.net"
    _call(b, cid, _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA), bye=False,
          invite_extra="Recv-Info: dtmf\n", ok_extra="Recv-Info: g.3gpp.state\n")
    b.sip(2.0, CALLER, CALLEE, request("INFO", cid, cseq=3, branch="z9hG4bK-info-3",
                                       extra="Info-Package: dtmf\n"))
    b.sip(2.05, CALLEE, CALLER, response(200, "OK", cid, cseq=3, method="INFO",
                                         branch="z9hG4bK-info-3"))
    return b.write(path), {"SIP-INFO-PACKAGE-INVALID"}


def message_invalid(path: pathlib.Path = DATA / "rule-message.pcap") -> tuple[pathlib.Path, set[str]]:
    """A MESSAGE carrying Contact (RFC 3428 section 4), and a 200 with Contact (section 7)."""
    b = Builder()
    _transaction(b, 0.0, "rule-msg@example.net", "MESSAGE", contact=f"<sip:alice@{CALLER}>",
                 rsp_contact=f"<sip:bob@{CALLEE}>")
    return b.write(path), {"SIP-MESSAGE-INVALID"}


def subscribe_202(path: pathlib.Path = DATA / "rule-sub202.pcap") -> tuple[pathlib.Path, set[str]]:
    """A SUBSCRIBE answered 202 Accepted (RFC 6665 section 8.3.1)."""
    b = Builder()
    _transaction(b, 0.0, "rule-sub@example.net", "SUBSCRIBE", 202, "Accepted",
                 contact=f"<sip:alice@{CALLER}>", rsp_contact=f"<sip:bob@{CALLEE}>",
                 req_extra="Event: presence\nExpires: 3600\n", rsp_extra="Expires: 3600\n")
    return b.write(path), {"SIP-SUBSCRIBE-202"}


def pn_param_misplaced(path: pathlib.Path = DATA / "rule-pn.pcap") -> tuple[pathlib.Path, set[str]]:
    """An INVITE whose Contact leaks pn-provider and pn-prid (RFC 8599 section 4.1)."""
    b = Builder()
    _call(b, "rule-pn@example.net", _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA),
          contact=f"<sip:alice@{CALLER};pn-provider=apns;pn-prid=00fc13adff78512>")
    return b.write(path), {"SIP-PN-PARAM-MISPLACED"}


def bnc_misuse(path: pathlib.Path = DATA / "rule-bnc.pcap") -> tuple[pathlib.Path, set[str]]:
    """A SIP-PBX registering a bnc Contact that has a user part (RFC 6140 section 5.1)."""
    b = Builder()
    _transaction(b, 0.0, "rule-bnc@example.net", "REGISTER", target=f"sip:{CALLEE}",
                 contact=f"<sip:pbx@{CALLER};bnc>", req_extra="Expires: 600\n",
                 rsp_contact=f"<sip:pbx@{CALLER};bnc>;expires=600")
    return b.write(path), {"SIP-BNC-MISUSE"}


def transport_tls_param(path: pathlib.Path = DATA / "rule-tlsparam.pcap"
                        ) -> tuple[pathlib.Path, set[str]]:
    """An OPTIONS to a URI with transport=tls (RFC 5630 section 5)."""
    b = Builder()
    _transaction(b, 0.0, "rule-tls@example.net", "OPTIONS",
                 target=f"sip:bob@{CALLEE};transport=tls")
    return b.write(path), {"SIP-TRANSPORT-TLS-PARAM"}


def ims_header_misuse(path: pathlib.Path = DATA / "rule-ims.pcap") -> tuple[pathlib.Path, set[str]]:
    """A REGISTER carrying P-Called-Party-ID (RFC 7315 section 4.2.2.2)."""
    b = Builder()
    _transaction(b, 0.0, "rule-ims@example.net", "REGISTER", target=f"sip:{CALLEE}",
                 contact=f"<sip:alice@{CALLER}>",
                 req_extra=f"Expires: 600\nP-Called-Party-ID: <sip:alice@{CALLEE}>\n",
                 rsp_contact=f"<sip:alice@{CALLER}>;expires=600")
    return b.write(path), {"SIP-IMS-HEADER-MISUSE"}


def geolocation_routing_invalid(path: pathlib.Path = DATA / "rule-georouting.pcap"
                                ) -> tuple[pathlib.Path, set[str]]:
    """Geolocation-Routing twice in one request (RFC 6442 section 4.2.1)."""
    b = Builder()
    _transaction(b, 0.0, "rule-geo@example.net", "OPTIONS",
                 req_extra="Geolocation-Routing: yes\nGeolocation-Routing: no\n")
    return b.write(path), {"SIP-GEOLOCATION-ROUTING-INVALID"}


def dcmap_invalid(path: pathlib.Path = DATA / "rule-dcmap.pcap") -> tuple[pathlib.Path, set[str]]:
    """A data channel mapped with both max-retr and max-time (RFC 8864 section 6.2)."""
    offer = offer_sdp().replace("a=sctp-port:5000\n",
                                'a=sctp-port:5000\na=dcmap:2 label="chat";max-retr=3;max-time=500\n')
    return (_webrtc_call(path, "rule-dcmap@example.net", offer, answer_sdp(), tcp=True),
            {"SDP-DCMAP-INVALID"})


def rtt_mixer_unoffered(path: pathlib.Path = DATA / "rule-rttmixer.pcap"
                        ) -> tuple[pathlib.Path, set[str]]:
    """Real-time text answered with a=rtt-mixer that the offer never had (RFC 9071)."""
    b = Builder()
    offer = body(CALLER, A_MEDIA, f"m=text {A_MEDIA} RTP/AVP 98\na=rtpmap:98 t140/1000\n"
                 "a=sendrecv\n")
    answer = body(CALLEE, B_MEDIA, f"m=text {B_MEDIA} RTP/AVP 98\na=rtpmap:98 t140/1000\n"
                  "a=rtt-mixer\na=sendrecv\n")
    _call(b, "rule-rtt@example.net", offer, answer, pt=None)
    return b.write(path), {"SDP-RTT-MIXER-UNOFFERED"}


def cseq_not_contiguous(path: pathlib.Path = DATA / "rule-cseq.pcap") -> tuple[pathlib.Path, set[str]]:
    """In-dialog requests numbered 2 and then 5 (RFC 3261 section 12.2.1.1)."""
    b = Builder()
    cid = "rule-cseq@example.net"
    _call(b, cid, _pcmu(CALLER, A_MEDIA), _pcmu(CALLEE, B_MEDIA), bye=False)
    b.sip(2.0, CALLER, CALLEE, request("OPTIONS", cid, cseq=2, branch="z9hG4bK-opt-2"))
    b.sip(2.05, CALLEE, CALLER, response(200, "OK", cid, cseq=2, method="OPTIONS",
                                         branch="z9hG4bK-opt-2"))
    b.sip(3.0, CALLER, CALLEE, request("BYE", cid, cseq=5, branch="z9hG4bK-bye-5"))
    b.sip(3.05, CALLEE, CALLER, response(200, "OK", cid, cseq=5, method="BYE",
                                         branch="z9hG4bK-bye-5"))
    return b.write(path), {"SIP-CSEQ-NOT-CONTIGUOUS"}


def bundle_answer_rules(path: pathlib.Path = DATA / "rule-bundle.pcap"
                        ) -> tuple[pathlib.Path, set[str]]:
    """The offer puts mid 0 in two BUNDLE groups (RFC 9143 section 5); the answer keeps
    a=rtcp in a bundled m= section (RFC 9143 section 9.3.1.2)."""
    offer = offer_sdp().replace("a=group:BUNDLE 0 1 2\n", "a=group:BUNDLE 0 1 2\na=group:BUNDLE 0\n")
    answer = answer_sdp().replace("a=rtcp-mux\na=rtcp-rsize\na=rtpmap:111",
                                  f"a=rtcp:9 IN IP4 {CALLEE}\na=rtcp-mux\na=rtcp-rsize\na=rtpmap:111", 1)
    return (_webrtc_call(path, "rule-bundle@example.net", offer, answer, tcp=True),
            {"SDP-BUNDLE-MID-MISSING", "SDP-BUNDLE-ANSWER-INCONSISTENT"})


ALL = [ack_mismatch, cancel_mismatch, sips_downgrade, register_malformed, duplicate_parameter,
       amr_params_changed, crypto_invalid, codec_unregistered,
       payload_mapping_changed, mline_removed, answer_format_not_offered, rtcp_mux_unoffered,
       simulcast_answer_invalid, session_timer_invalid, bye_state_invalid,
       non_invite_provisional, rel100_unsolicited, option_tag_misplaced, overlap_500,
       publish_invalid, replaces_invalid, ice_zero_address_hold, precondition_no_require,
       group_port_zero, obsolete_fields,
       info_package_invalid, message_invalid, subscribe_202, pn_param_misplaced, bnc_misuse,
       transport_tls_param, ims_header_misuse, geolocation_routing_invalid, dcmap_invalid,
       rtt_mixer_unoffered, cseq_not_contiguous, bundle_answer_rules]
