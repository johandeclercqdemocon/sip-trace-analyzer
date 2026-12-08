"""Where checks come from: the rule reviews, and every candidate check they produced.

ingest/mine_rules.py narrows the corpus to the required rules a capture can show.
A person then reads those rules and writes down here which ones could become
checks, why, how risky they are, and what was decided. Nothing in this file is
generated: it is the record of a review, kept in git like the checks themselves
and copied into the knowledge base at every load (tables review, check_candidate,
check_candidate_rule), so the reasoning can be found next to the rules and checks.

Each candidate names the rules it rests on as (RFC, section, quote). The quote is
a phrase of the rule as normative_rule holds it; the loader looks it up and links
the candidate to that rule, and `make load` reports any quote it cannot find, the
same way it reports a check citing a section that does not exist.

kind:   new       a check that does not exist yet
        fix       a change to an existing check (check_ids names it)
        excluded  a group of rules deliberately not turned into checks, and why
status: proposed     on the list, not decided yet
        accepted     agreed, not built yet
        implemented  built; check_ids names the checks
        rejected     decided against (every 'excluded' entry)
tier:   A deterministic, almost no false positives; B needs offer/answer or
        dialog state, small false-positive risk; C valid but rarely seen.

To record a decision, change status, decided_on and decision here and run
`make load`. To add a review, add an entry to REVIEWS and point candidates at it.
"""
from __future__ import annotations

REVIEWS = [
    {
        "id": "2026-12-08-observable-rules",
        "held_on": "2026-12-08",
        "run_name": "observable-required",
        "requested": "now reread thoroughly all rfc's and see if you can add more checks.",
        "scope": (
            "All 1,981 rules that ingest/mine_rules.py kept, read area by area (core, sdp, "
            "call-control, events, registration-routing, transport-nat, security-identity, ims, "
            "pstn, emergency, messaging, rtp, srtp, webrtc): first the prohibitions (MUST NOT) "
            "and the rules about which response to send, then the rules about what a message "
            "must include or contain. Rules in a section an existing check already cites were "
            "read for gaps in that check. Candidates were then compared with the 97 checks "
            "that existed, so that nothing already detected was proposed twice."),
        "outcome": (
            "About 40 new checks in three tiers, three fixes to existing checks, and three "
            "groups of rules left out on purpose. The candidate list was presented for a "
            "decision on which tiers to build. During the review the user asked for a check "
            "on all mandatory header fields of requests and responses, which was built at "
            "once and replaces the narrower header candidates; and a question about "
            "a=inactive and c=0.0.0.0 led to a fix of SDP-HOLD-INCONSISTENT. The user then "
            "chose to build all three tiers, plus a codec registry check raised by a question "
            "about dynamic codecs: 38 new checks, 97 to 137 in this review."),
        "counts": [
            {"step": "required rules (MUST, MUST NOT, SHALL, REQUIRED)", "remaining": 10405},
            {"step": "outside the RTSP/MRCP area", "remaining": 9074},
            {"step": "outside IANA, security, grammar and similar sections", "remaining": 8059},
            {"step": "say what a message must carry or do", "remaining": 3016},
            {"step": "name something a capture shows", "remaining": 1981},
            {"step": "existing checks at the time", "remaining": 97},
        ],
    },
    {
        "id": "2026-12-08-logic-review",
        "held_on": "2026-12-08",
        "run_name": None,
        "requested": "now for every check, check it thoroughly for logic bugs. I insist on "
                     "doing this thoroughly. Also a lot of components are SBC's, this means "
                     "that they behave as a b2bua. Also for rtp.",
        "scope": (
            "Every check's code reread against the RFC sections it cites, module by module "
            "(signalling, media, offer/answer, conformance, headers, dialogs, routing, "
            "WebRTC, identity) and the model beneath them (transactions, dialogs, offer/"
            "answer pairing, RTP streams). For each, the question was which ordinary network "
            "behaviour it would misread: retransmissions, forking and spirals, an SBC acting "
            "as a B2BUA that keeps Call-ID and tags on both legs, NAT traversal by latching, "
            "rport and outbound, captures that start late or end early, RTP sequence and "
            "timestamp wrap, clocks other than 8 kHz, RFC 4733 events. Most suspicions were "
            "then tried with a trace built for them."),
        "outcome": (
            "Of 49 suspected bugs, 46 were fixed. 44 regression traces in "
            "tests/scenarios_review.py cover most of them, each failing on the code before "
            "the review; a few small fixes have no trace of their own (one finding per "
            "retransmission in some checks, a capture ending right after a final, a 415 "
            "refusing an encoding, a BYE whose dialog started before the capture). The worst: RTP sequence "
            "numbers not unwrapped (any stream passing 65535 showed a gap of about 65,000 "
            "packets), jitter computed at a fixed 8 kHz (opus, video and wideband all looked "
            "broken), and SIP-BNC-MISUSE reporting every valid bnc Contact. Most of the rest "
            "were SBC, NAT and retransmission cases reported as faults. Two were left open "
            "and one could not be reproduced; they are the candidates below. No check was added or removed; the "
            "catalog text of the changed checks was rewritten to match."),
        "counts": [
            {"step": "checks reread", "remaining": 137},
            {"step": "suspected logic bugs written down", "remaining": 49},
            {"step": "fixed", "remaining": 46},
            {"step": "regression traces that fail on the code before the review",
             "remaining": 44},
        ],
    },
]

R = "2026-12-08-observable-rules"


def C(id, kind, tier, status, category, severity, title, catches, rules, *,
      rationale="", false_positives="", check_ids=(), decided_on=None, decision=""):
    return {"id": id, "review_id": R, "kind": kind, "tier": tier, "status": status,
            "category": category, "severity": severity, "title": title, "catches": catches,
            "rationale": rationale, "false_positives": false_positives,
            "check_ids": list(check_ids), "decided_on": decided_on, "decision": decision,
            "rules": list(rules)}


ASKED_HEADERS = ("The user asked on 2026-12-08: 'also make sure that there is a check for all "
                 "required headers for requests and responses.' Built table-driven: the 'm' rows "
                 "of the header applicability tables in the RFC texts (analyzer/headertables.py) "
                 "plus the MUST sentences no table states.")

CANDIDATES = [
    # ------------------------------------------------------------------ tier A
    C("SIP-REQUEST-HEADER-MISSING", "new", "A", "implemented", "signalling", "major",
      "Request without a header field its method makes mandatory",
      "SUBSCRIBE without exactly one Event, NOTIFY without Subscription-State, REFER without "
      "Refer-To, PUBLISH without Event, a body without Content-Type, a dialog-creating request "
      "without Contact; extended on request to every 'm' row of every method's table.",
      [(3261, "8.1.1", "MUST, at a minimum, contain the following header fields"),
       (3261, "8.1.1.8", "The Contact header field MUST be present"),
       (3261, "20.15", "The Content-Type header field MUST be present if the body is not empty"),
       (3261, "20.14", "If a stream-based protocol (such as TCP) is used as transport"),
       (3265, "3.1.2", "MUST include exactly one \"Event\" header in SUBSCRIBE requests"),
       (3265, "3.2.2", "NOTIFY requests MUST contain a \"Subscription-State\" header"),
       (3515, "2.4.1", "A REFER request MUST contain exactly one Refer-To header field value"),
       (3515, "2", "hence MUST contain a single Contact header field value"),
       (3903, "4.1", "the EPA MUST include a single Event header field in PUBLISH requests")],
      rationale="A missing mandatory header is unambiguous in a capture and explains a whole "
                "class of 400s, 481s and silent drops.",
      false_positives="Low: only 'm' rows count, not 'm*', 'c' or 'o'. Extension rows a header-"
                      "defining RFC adds to other methods (Recv-Info in INVITE) are not applied, "
                      "because they bind only when that extension is in use.",
      check_ids=["SIP-REQUEST-HEADER-MISSING"], decided_on="2026-12-08", decision=ASKED_HEADERS),

    C("SIP-RESPONSE-HEADER-MISSING", "new", "A", "implemented", "signalling", "major",
      "Response without a header field its status code or method makes mandatory",
      "401 without WWW-Authenticate, 407 without Proxy-Authenticate, 405 without Allow, 415 "
      "without Accept, 420 without Unsupported, 421 without Require, 422 without Min-SE, 423 "
      "without Min-Expires, 494 without Security-Server, 2xx to SUBSCRIBE without Expires, 2xx "
      "to PUBLISH without SIP-ETag or Expires; extended on request to every table row.",
      [(3261, "8.2.1", "The UAS MUST also add an Allow header field to the 405"),
       (3261, "21.4.6", "The response MUST include an Allow header field"),
       (3261, "8.2.3", "The response MUST contain an Accept header field"),
       (3261, "21.4.15", "in an Unsupported header field in the response"),
       (3261, "21.4.16", "MUST contain a Require header field listing the required extensions"),
       (3261, "10.3", "This response MUST contain a Min-Expires header field"),
       (3261, "22.2", "MUST be included in 401 (Unauthorized) response messages"),
       (4028, "6", "The 422 response MUST contain a Min-SE header field"),
       (3329, "2.3.1", "The server MUST add a Security-Server header field to this response"),
       (6665, "3.1.1", "200-class responses to SUBSCRIBE requests also MUST contain"),
       (3903, "6", "The response MUST also contain a SIP-ETag header field"),
       (3903, "6", "The response MUST contain an Expires header field")],
      rationale="Each of these leaves the client without the value it needs to retry or "
                "refresh, which shows up as a retry loop or a subscription that lapses.",
      false_positives="Low, same rules as the request check. Contact in a 2xx to INVITE stays "
                      "with SIP-2XX-NO-CONTACT.",
      check_ids=["SIP-RESPONSE-HEADER-MISSING"], decided_on="2026-12-08", decision=ASKED_HEADERS),

    C("SIP-ACK-MISMATCH", "new", "A", "proposed", "signalling", "major",
      "ACK for a non-2xx that does not match its INVITE",
      "Call-ID, From, Request-URI, CSeq number or the single Via differ from the INVITE; or an "
      "ACK for a 2xx adds Require values the INVITE did not have.",
      [(3261, "17.1.1.3", "MUST contain values for the Call-ID, From, and Request-URI"),
       (3261, "17.1.1.3", "The ACK MUST contain a single Via header field"),
       (3261, "17.1.1.3", "MUST contain the same value for the sequence number"),
       (3261, "8.2.2.3", "An ACK request for a 2xx response MUST contain only those Require")],
      rationale="An unmatched ACK leaves the server retransmitting the error response until "
                "Timer H, which looks like a hung call.",
      false_positives="Low; a B2BUA's ACK on its own leg is matched against that leg's INVITE."),

    C("SIP-CANCEL-MISMATCH", "new", "A", "proposed", "signalling", "major",
      "CANCEL that differs from the INVITE it cancels",
      "Request-URI, Call-ID, To, From, CSeq number, top Via or Route differ; or the CANCEL "
      "carries Require or Proxy-Require.",
      [(3261, "9.1", "MUST be identical to those in the request being cancelled"),
       (3261, "9.1", "MUST have only a single Via header field value matching the top Via"),
       (3261, "9.1", "the CANCEL request MUST include that Route header field's values"),
       (3261, "9.1", "The CANCEL request MUST NOT contain any Require or Proxy-Require")],
      rationale="The server cannot match it, answers 481, and the call keeps ringing.",
      false_positives="Low."),

    C("SIP-SIPS-CONTACT-DOWNGRADE", "new", "A", "proposed", "signalling", "major",
      "Plain sip: Contact on a SIPS request or dialog",
      "A request with a SIPS Request-URI or top Route, or its 2xx, whose Contact is sip:.",
      [(3261, "8.1.1.8", "the Contact header field MUST contain a SIPS URI as well"),
       (3261, "12.1.2", "the Contact header field MUST contain a SIPS URI")],
      rationale="The dialog's later requests leave TLS without anyone noticing.",
      false_positives="Low."),

    C("SIP-REGISTER-MALFORMED", "new", "A", "proposed", "registration", "major",
      "REGISTER that the registrar must reject or mishandle",
      "Request-URI with user@, Contact * mixed with other contacts or with expires other than "
      "0, Record-Route in a REGISTER response, a 200 that does not list the bindings.",
      [(3261, "10.2", "components of the SIP URI MUST NOT be present"),
       (3261, "10.2.2", "it MUST NOT be used unless the Expires header field is present"),
       (3261, "10.3", "Registrars MUST NOT include a Record-Route header field"),
       (3261, "10.3", "The response MUST contain Contact header field values enumerating")],
      false_positives="The 200-lists-bindings part needs care: a query REGISTER with no "
                      "bindings legitimately has no Contact."),

    C("SDP-AMR-PARAMS-CHANGED", "new", "A", "proposed", "media", "major",
      "AMR or AMR-WB answer changes parameters the offer fixed",
      "octet-align, mode-change-period/capability/neighbor, crc, robust-sorting, interleaving "
      "or mode-set differ between offer and answer for the same payload type.",
      [(4867, "8.3.1", "the following parameters unmodified from the SDP offer"),
       (4867, "8.3.1", "the answerer SHALL return the mode-set unmodified")],
      rationale="Bandwidth-efficient against octet-aligned is a classic cause of one-way or "
                "garbled audio on mobile interconnects.",
      false_positives="Low."),

    C("SDP-CRYPTO-INVALID", "new", "A", "proposed", "media", "major",
      "SDES a=crypto lines that cannot be negotiated",
      "Duplicate crypto tags in one m= section of an offer; an answer with several crypto "
      "lines or a tag the offer did not have; crypto together with k= or keymgt.",
      [(4568, "5.1.1", "Each crypto attribute for a given media stream MUST contain a unique tag"),
       (4568, "5.1.2", "the answerer MUST either accept exactly one of the offer"),
       (4568, "7.5", "but not both, as including both is undefined")],
      false_positives="Low."),

    C("SIP-DUPLICATE-PARAMETER", "new", "A", "proposed", "signalling", "minor",
      "The same parameter twice in one URI or header value",
      "tag, branch, expires, transport ... repeated within one value.",
      [(3261, "19.1.1", "any given parameter-name MUST NOT appear more than once"),
       (3261, "7.3.1", "any given parameter-name MUST NOT appear more than once")],
      rationale="Which copy wins is implementation-defined, so two boxes can disagree on "
                "the dialog's tags.",
      false_positives="Low."),

    C("SDP-CODEC-UNREGISTERED", "new", "A", "proposed", "registry", "minor",
      "Codec name in a=rtpmap that is not a registered media type, or at the wrong rate",
      "An a=rtpmap encoding name that no IANA media type registers (G729a, typos), a clock rate "
      "other than the registered one, or opus written other than opus/48000/2.",
      [(8866, "6.6", "MUST define the set of valid encoding names"),
       (7587, "7", "The RTP clock rate in \"a=rtpmap\" MUST be 48000")],
      rationale="Raised by the user's question whether the knowledge base has dynamic codecs: "
                "it holds the IANA payload type and media type registries, but nothing checked "
                "rtpmap names against them.",
      false_positives="Low once iana/media-types.xml is fetched; until then EVS, H265 and H266 "
                      "are listed by hand, and vendor codecs (iSAC, SILK, multiopus) are exempt."),

    # ------------------------------------------------------------------ tier B
    C("SDP-OFFER-WHILE-PENDING", "new", "B", "proposed", "media", "major",
      "New offer before the previous one was answered",
      "An offer in a re-INVITE, UPDATE or PRACK while an earlier offer in the same dialog "
      "has no answer yet, and no 491 or 500 refused it.",
      [(3264, "4", "MUST NOT generate a new offer if it has received an offer"),
       (3264, "4", "MUST NOT generate a new offer if it has generated a prior offer"),
       (3311, "5.2", "to which it has not yet received an answer")],
      rationale="SIP-491-GLARE only fires when a 491 is seen; this finds the overlap itself.",
      false_positives="Medium: needs exact offer/answer tracking across INVITE, PRACK and "
                      "UPDATE, and a capture that misses a message can fake an overlap."),

    C("SDP-PAYLOAD-MAPPING-CHANGED", "new", "B", "proposed", "media", "major",
      "A dynamic payload type rebound to another codec in the same session",
      "PT 101 is telephone-event in one offer and something else later in the same m= line.",
      [(3264, "8.3.2", "MUST NOT change for the duration of")],
      false_positives="Low."),

    C("SDP-MLINE-REMOVED", "new", "B", "proposed", "media", "major",
      "A re-offer with fewer m= lines than the previous SDP",
      "m= lines must be kept (port 0) when a stream is removed, never deleted.",
      [(3264, "8", "the new SDP MUST have at least N \"m=\" lines"),
       (3264, "8", "Deleted media streams from a previous SDP MUST NOT be removed")],
      false_positives="Low."),

    C("SDP-ANSWER-FORMAT-NOT-OFFERED", "new", "B", "proposed", "media", "major",
      "Answer lists formats the offer did not have, or dynamic PTs without rtpmap",
      "Codecs in the answer that the offer never listed; dynamic payload types in the answer "
      "without an rtpmap.",
      [(3264, "6.1", "from amongst those listed in the offer"),
       (3264, "6.1", "the answer MUST contain rtpmap attributes to define the payload type")],
      false_positives="Low; telephone-event offered at another clock rate needs a rule."),

    C("SDP-RTCP-MUX-UNOFFERED", "new", "B", "proposed", "webrtc", "major",
      "rtcp-mux in an answer whose offer did not ask for it",
      "The answerer multiplexes RTCP the offerer never agreed to; the offerer looks for RTCP on "
      "port+1.",
      [(8035, "3.1", "the answerer MUST NOT include a"),
       (5761, "5.1.1", "it MUST include a media-level \"a=rtcp-mux\" attribute in the answer")],
      false_positives="Low."),

    C("SDP-SIMULCAST-ANSWER-INVALID", "new", "B", "proposed", "webrtc", "major",
      "Simulcast answer that does not mirror the offer",
      "Direction not reversed, rid-ids added or renamed, restrictions the offer did not have.",
      [(8853, "5.3.2", "SHALL reverse directionality"),
       (8853, "5.3.2", "MUST NOT add any alternative rid-ids"),
       (8851, "6.3", "The answerer MUST NOT modify the \"rid-id\" present in the offer"),
       (8851, "6.3", "The answer MUST NOT include any restrictions that were not present")],
      rationale="SDP-SIMULCAST-RID-UNDECLARED checks declarations, not the answer rules.",
      false_positives="Low."),

    C("SIP-SESSION-TIMER-INVALID", "new", "B", "proposed", "timer", "major",
      "Session-Expires values that break RFC 4028",
      "Session-Expires below Min-SE or below 90 s in a 2xx, a 2xx without a refresher, a 2xx "
      "that raises the interval.",
      [(4028, "9", "The UAS MUST NOT increase the value of the Session-Expires header field"),
       (4028, "9", "The UAS MUST set the value of the refresher parameter"),
       (4028, "8.1", "MUST NOT set it to a duration lower than the value in the Min-SE")],
      false_positives="Low."),

    C("SIP-BYE-STATE-INVALID", "new", "B", "proposed", "signalling", "minor",
      "BYE from the callee on an early dialog or before the ACK",
      "The callee's UA sends BYE before the dialog is confirmed or before the ACK arrives.",
      [(3261, "15", "but MUST NOT send a BYE on early dialogs"),
       (3261, "15", "MUST NOT send a BYE on a confirmed dialog until it has received an ACK")],
      false_positives="Medium: a lost ACK or a capture missing it makes a correct BYE after "
                      "the server transaction timeout look early; needs the 64*T1 allowance."),

    C("SIP-NON-INVITE-PROVISIONAL", "new", "B", "proposed", "signalling", "minor",
      "101-199 response to a non-INVITE request",
      "Only 100 Trying is allowed for non-INVITE transactions.",
      [(4320, "4.1", "MUST NOT send any provisional response with a Status- Code other than 100")],
      false_positives="Low."),

    C("SIP-100REL-UNSOLICITED", "new", "B", "proposed", "signalling", "minor",
      "Reliable provisional when the INVITE did not offer 100rel",
      "An 18x with Require: 100rel and RSeq to an INVITE with neither Supported nor Require "
      "100rel.",
      [(3262, "3", "the UAS MUST NOT send the provisional response reliably")],
      false_positives="Low."),

    C("SIP-OPTION-TAG-MISPLACED", "new", "B", "proposed", "signalling", "minor",
      "Option tag in a Require where its RFC forbids it",
      "100rel in Require of a non-INVITE request, 199 in Require/Supported of a 199, "
      "explicitsub/nosub outside REFER.",
      [(3262, "4", "MUST NOT be present in any requests excepting INVITE"),
       (6228, "5", "MUST NOT insert a \"199\" option-tag"),
       (7614, "6", "in the Require header field of any request other than REFER")],
      false_positives="Low."),

    C("SIP-OVERLAP-500-NO-RETRY-AFTER", "new", "B", "proposed", "signalling", "minor",
      "500 for an overlapping INVITE or UPDATE without Retry-After",
      "The UAS refuses an overlapping request correctly but gives no retry time.",
      [(3261, "14.2", "with a lower CSeq sequence number on the same dialog MUST return a 500"),
       (3311, "5.2", "MUST include a Retry-After header field with a randomly chosen value")],
      false_positives="Low."),

    C("SIP-PUBLISH-INVALID", "new", "B", "proposed", "signalling", "minor",
      "PUBLISH whose body and SIP-If-Match contradict its purpose",
      "An initial PUBLISH with SIP-If-Match or without a body, a removal with a body.",
      [(3903, "4.2", "An initial PUBLISH request MUST NOT contain a SIP-If-Match header field"),
       (3903, "4.2", "An initial PUBLISH request MUST contain a body"),
       (3903, "4.5", "a PUBLISH request that removes event state MUST NOT contain a body")],
      false_positives="Low."),

    C("SIP-REPLACES-INVALID", "new", "B", "proposed", "signalling", "minor",
      "Replaces or Join header that cannot match a dialog",
      "Without exactly one to-tag and from-tag, more than one Replaces, or used outside INVITE.",
      [(3891, "6.1", "MUST contain exactly one to-tag and exactly one from-tag"),
       (3891, "3", "a Replaces header field is present in a request other than INVITE"),
       (3911, "4", "a Join header field is present in a request other than INVITE")],
      rationale="SIP-REPLACES-NO-DIALOG covers the 481, not the malformed header.",
      false_positives="Low."),

    C("SDP-PORT-ZERO-CANDIDATES", "new", "B", "proposed", "webrtc", "minor",
      "ICE attributes where there must be none",
      "A rejected m= section (port 0, not bundle-only) with candidates; a bundle-only section "
      "with its own ICE credentials.",
      [(8839, "4.4.1.1.2", "it MUST NOT include any \"candidate\" attributes"),
       (9429, "5.2.1", "Bundle-only \"m=\" sections MUST NOT contain any ICE credentials")],
      false_positives="Low."),

    C("SDP-ICE-ZERO-ADDRESS-HOLD", "new", "B", "proposed", "webrtc", "minor",
      "ICE endpoint holding with c=0.0.0.0",
      "A re-offer in an ICE session that sets c=0.0.0.0 without the trickle placeholder "
      "shape (port 9, no candidates yet) to stop media, instead of sendonly or inactive.",
      [(8839, "4.4.1.1.1", "MUST NOT utilize this mechanism for call hold")],
      rationale="Found while answering the user's question on inactive and 0.0.0.0: with ICE, "
                "0.0.0.0 is a placeholder, and using it to hold breaks the ICE session.",
      false_positives="Medium: must tell a trickle placeholder from a hold attempt."),

    C("SDP-PRECONDITION-NO-REQUIRE", "new", "B", "proposed", "media", "minor",
      "Mandatory precondition without Require: precondition",
      "An offer with a mandatory strength-tag whose request has no Require: precondition.",
      [(3312, "11", "An offerer MUST include this tag in the Require header field")],
      false_positives="Low."),

    C("SDP-GROUP-PORT-ZERO", "new", "B", "proposed", "media", "minor",
      "Grouping that names a disabled m= line",
      "An a=group (LS, FID and others) listing the mid of a port-0 m= line.",
      [(5888, "9.2", "MUST NOT contain identification-tags that correspond")],
      rationale="SDP-BUNDLE-ANSWER-INCONSISTENT covers BUNDLE only.",
      false_positives="Low."),

    C("SDP-OBSOLETE-FIELDS", "new", "B", "proposed", "media", "info",
      "k= line or empty s= line",
      "Fields RFC 8866 forbids; harmless to most stacks, rejected by strict parsers.",
      [(8866, "5.12", "is obsolete and MUST NOT be used"),
       (8866, "5.3", "The \"s=\" line MUST NOT be empty")],
      false_positives="Low."),

    # ------------------------------------------------------------------ tier C
    C("SIP-INFO-PACKAGE-INVALID", "new", "C", "proposed", "signalling", "minor",
      "INFO package use that contradicts Recv-Info",
      "Info-Package for a package the peer did not list in Recv-Info; Recv-Info in a response "
      "to a request that had none.",
      [(6086, "4.2.1", "it MUST include an Info-Package header field"),
       (6086, "5.2.3", "MUST NOT include a Recv-Info header field in a response")],
      false_positives="Low, rarely seen."),

    C("SIP-MESSAGE-INVALID", "new", "C", "proposed", "signalling", "minor",
      "MESSAGE or its 2xx carrying what RFC 3428 forbids",
      "Contact in a MESSAGE, a body or Contact in its 2xx, a MESSAGE over 1300 bytes outside a "
      "session on UDP.",
      [(3428, "4", "User Agents MUST NOT insert Contact header fields into MESSAGE requests"),
       (3428, "7", "A 2xx response to a MESSAGE request MUST NOT contain a body"),
       (3428, "8", "MUST NOT exceed 1300 bytes")],
      false_positives="Low."),

    C("SIP-SUBSCRIBE-202", "new", "C", "proposed", "signalling", "info",
      "202 Accepted to a SUBSCRIBE",
      "RFC 6665 notifiers answer 200; a 202 marks an RFC 3265-era notifier.",
      [(6665, "8.3.1", "MUST NOT send a 202 response to a SUBSCRIBE request")],
      false_positives="None, but low value."),

    C("SIP-PN-PARAM-MISPLACED", "new", "C", "proposed", "signalling", "minor",
      "Push-notification URI parameters outside REGISTER",
      "pn-prid or another pn-* parameter (except pn-purr) in a non-REGISTER Contact.",
      [(8599, "4.1", "MUST NOT insert the 'pn-prid' SIP URI parameter")],
      false_positives="Low."),

    C("SIP-BNC-MISUSE", "new", "C", "proposed", "registration", "minor",
      "bnc Contact with a user part or user parameter",
      "A SIP-PBX registering a bulk-number Contact that also has a user portion.",
      [(6140, "5.1", "A URI with a \"bnc\" parameter MUST NOT contain a user portion"),
       (6140, "5.3", "that Contact URI MUST NOT include a \"user\" parameter")],
      false_positives="Low."),

    C("SIP-TRANSPORT-TLS-PARAM", "new", "C", "proposed", "transport", "minor",
      "transport=tls URI parameter",
      "Deprecated: TLS is selected with a SIPS URI, not with transport=tls.",
      [(5630, "5.1.1", "UAs MUST NOT use the \"transport=tls\" parameter")],
      false_positives="None; still common in the field, so minor."),

    C("SIP-IMS-HEADER-MISUSE", "new", "C", "proposed", "interop", "minor",
      "IMS P-headers where their RFCs forbid them",
      "P-Called-Party-ID inserted by a UAC or in REGISTER; P-Served-User with several values.",
      [(7315, "4.2.2.1", "A UAC MUST NOT insert a P-Called-Party-ID header field"),
       (7315, "4.2.2.2", "A SIP proxy MUST NOT insert a P-Called-Party-ID header field in REGISTER"),
       (8498, "5", "MUST NOT contain multiple values")],
      false_positives="Low."),

    C("SIP-GEOLOCATION-ROUTING-INVALID", "new", "C", "proposed", "interop", "minor",
      "Geolocation-Routing repeated or empty",
      "More than one Geolocation-Routing header, or one without a value.",
      [(6442, "4.2.1", "MUST NOT appear more than once in any SIP request")],
      false_positives="Low."),

    C("SDP-DCMAP-INVALID", "new", "C", "proposed", "webrtc", "minor",
      "a=dcmap with both max-retr and max-time",
      "The two reliability parameters are mutually exclusive.",
      [(8864, "6.2", "both MUST NOT be present in the \"a=dcmap:\" attribute line")],
      false_positives="None."),

    C("SDP-RTT-MIXER-UNOFFERED", "new", "C", "proposed", "media", "minor",
      "rtt-mixer in an answer whose offer did not have it",
      "Multiparty real-time text accepted though never offered.",
      [(9071, "2.3.2", "the answer MUST NOT contain the \"rtt-mixer\" attribute")],
      false_positives="None."),

    C("SIP-CSEQ-NOT-CONTIGUOUS", "new", "C", "proposed", "signalling", "info",
      "In-dialog CSeq that jumps by more than one",
      "Requests in one direction of a dialog not increasing by exactly one.",
      [(3261, "12.2.1.1", "strictly monotonically increasing and contiguous CSeq")],
      false_positives="High: a request missing from the capture looks the same, so info only."),

    # ------------------------------------------------------------------ fixes
    C("FIX-DTLS-HOLDCONN", "fix", None, "implemented", "webrtc", "major",
      "SDP-DTLS-SETUP-INVALID accepted a=setup:holdconn",
      "holdconn is valid for TCP (RFC 4145) but forbidden for DTLS; the check let it through.",
      [(8842, "5.1", "MUST NOT use the SDP \"setup\" attribute \"holdconn\" value")],
      check_ids=["SDP-DTLS-SETUP-INVALID"], decided_on="2026-12-08",
      decision="Fixed with the header checks: holdconn on either side of a DTLS m= section is "
               "now reported. Scenario webrtc_holdconn."),

    C("FIX-HOLD-ICE-PLACEHOLDER", "fix", None, "implemented", "media", "minor",
      "SDP-HOLD-INCONSISTENT counted the ICE placeholder c=0.0.0.0 as hold",
      "A browser call put on hold with sendonly was reported as hold signalled two ways, "
      "because the JSEP offer's c=IN IP4 0.0.0.0 placeholder looked like legacy hold.",
      [(8839, "4.4.1.1.1", "MUST NOT utilize this mechanism for call hold"),
       (8839, "5.1", "the address MUST be set to \"0.0.0.0\""),
       (9429, "5.2.1", "as no candidates are available yet, the \"c=\" line MUST contain")],
      check_ids=["SDP-HOLD-INCONSISTENT"], decided_on="2026-12-08",
      decision="Found answering the user's question whether a=inactive and c=0.0.0.0 hold are "
               "in the database. m= sections that use ICE no longer count c=0.0.0.0 as hold. "
               "Scenario webrtc_placeholder_address."),

    C("FIX-BUNDLE-ANSWER", "fix", None, "proposed", "webrtc", "major",
      "BUNDLE checks miss two answer rules",
      "a=rtcp in a bundled m= section of an answer; one m= section in two BUNDLE groups.",
      [(9143, "9.3.1.2", "MUST NOT include an SDP 'rtcp' attribute in any bundled"),
       (9143, "5", "MUST NOT be associated with more than one BUNDLE group")],
      check_ids=["SDP-BUNDLE-ANSWER-INCONSISTENT", "SDP-BUNDLE-MID-MISSING"]),

    # ------------------------------------------------------------------ left out
    C("EXCLUDED-BODY-CONTENTS", "excluded", None, "rejected", None, None,
      "Rules about what an XML or other event body contains",
      "Presence documents, conference-info, resource-list (RLMI) and KPML bodies.",
      [(4662, "5.2", "The first NOTIFY sent in a subscription MUST contain full state"),
       (3856, "9.4", "MUST contain a timestamp")],
      rationale="Checking them means a parser and schema per event package; they rarely "
                "explain a call failure. Worth revisiting for a presence-specific tool.",
      decided_on="2026-12-08", decision="Left out of this review."),

    C("EXCLUDED-PROXY-INTERNALS", "excluded", None, "rejected", None, None,
      "Rules about a proxy's forwarding decisions",
      "Whether to Record-Route, how to rewrite Route, which branch to compute.",
      [(3261, "16.6", "Furthermore, if the request was not received over TLS"),
       (3261, "16.6", "The request method MUST NOT be included in the calculation")],
      rationale="A capture taken at one point cannot tell what the proxy received from what "
                "it decided; the observable consequences already have checks "
                "(SIP-RECORD-ROUTE-ASYMMETRY, SIP-BRANCH-REUSED, SIP-MAX-FORWARDS-MISSING).",
      decided_on="2026-12-08", decision="Left out of this review."),

    C("EXCLUDED-CAPTURE-TIMING", "excluded", None, "rejected", None, None,
      "Rules that depend on exact timing at the sender",
      "When a 100 may be sent for a non-INVITE request; minimum timer values in proxies.",
      [(4320, "4.1", "over any unreliable transport, such as UDP, before the amount of time"),
       (3261, "16.6", "The timer MUST be larger than 3 minutes")],
      rationale="The capture point shifts every timestamp by the path delay, so these would "
                "fire or not depending on where the capture was taken. The timer checks that "
                "exist use whole RFC timer values with margin.",
      decided_on="2026-12-08", decision="Left out of this review."),
]


# ---------------------------------------------------------------- decisions
# 2026-12-08 18:33, the user on the candidate list: "all three" (tiers A, B and C),
# and for SDP-CODEC-UNREGISTERED: "build it in this batch also". Every proposed
# candidate was built, each as the check of the same name; the BUNDLE fix went into
# the two existing BUNDLE checks.
BUILT_ALL_TIERS = ("Built on 2026-12-08 when the user chose all three tiers; scenario in "
                   "tests/scenarios_rules.py.")
for _c in CANDIDATES:
    if _c["status"] == "proposed":
        _c["status"] = "implemented"
        _c["check_ids"] = _c["check_ids"] or [_c["id"]]
        _c["decided_on"] = "2026-12-08"
        _c["decision"] = BUILT_ALL_TIERS
del _c

# 2026-12-08, the logic review of every check ("now for every check, check it
# thoroughly for logic bugs", with SBCs acting as B2BUAs and RTP in scope). Where it
# changed a check built from a candidate, the candidate keeps what was proposed and
# its decision says what was corrected; regressions in tests/scenarios_review.py.
REVISED = {
    "SIP-ACK-MISMATCH": "an ACK is matched to the INVITE holding a final with its To tag, "
                        "so a forked call's 2xx ACK is not held against a failed fork",
    "SIP-SIPS-CONTACT-DOWNGRADE": "REGISTER (whose Contact is a binding) is left out, and only "
                                  "responses that form a dialog are checked",
    "SIP-REGISTER-MALFORMED": "a contact's own expires parameter counts, so Contact;expires=0 "
                              "without Expires removes a binding rather than adding one",
    "SDP-AMR-PARAMS-CHANGED": "mode-change-capability/-neighbor, max-red and an absent "
                              "mode-change-period are declarative (RFC 4867 8.3.1) and may "
                              "differ; channels and a required mode-change-period=2 are added",
    "SDP-CRYPTO-INVALID": "crypto with k= or keymgt is only an error in an answer (RFC 4568 "
                          "7.5): an offer may carry both as alternatives",
    "SDP-CODEC-UNREGISTERED": "registry clock rates are normal values, not fixed ones; only "
                              "formats whose specification fixes the rate are held to it",
    "SIP-BYE-STATE-INVALID": "dialogs whose forming INVITE is not in the capture are skipped",
    "SIP-OVERLAP-500-NO-RETRY-AFTER": "only the overlaps that oblige Retry-After count: INVITE "
                                      "during INVITE, UPDATE during UPDATE, offer during offer",
    "SDP-PRECONDITION-NO-REQUIRE": "only offers (INVITE, UPDATE) are bound; an answer in a PRACK "
                                   "or ACK is not",
    "SIP-BNC-MISUSE": "a URI without a user part was read as having one (the host), so every "
                      "valid bnc Contact was reported",
    "SIP-RESPONSE-HEADER-MISSING": "no Contact owed by a 2xx to an in-dialog REFER, no Accept "
                                   "by a 415 refusing an encoding or language",
    "FIX-DTLS-HOLDCONN": "a bundled section without its own a=setup takes the tagged "
                         "section's (RFC 9143)",
    "FIX-HOLD-ICE-PLACEHOLDER": "only offers are counted: an a=inactive answer to a c=0.0.0.0 "
                                "hold is not a second style",
}
for _c in CANDIDATES:
    if _c["id"] in REVISED:
        _c["decision"] += " Revised in the logic review of 2026-12-08: " + REVISED[_c["id"]] + "."
del _c

L = "2026-12-08-logic-review"
CANDIDATES += [
    C("FIX-NO-ROUTE-REINVITE", "fix", "B", "proposed", "routing", "major",
      "SIP-NO-ROUTE-IN-DIALOG skips re-INVITE",
      "An in-dialog re-INVITE sent without the dialog's route set is not reported, though "
      "it is as much a target refresh as any other in-dialog request.",
      [(3261, "12.2.1.1", "The UAC MUST add a Route header field containing the remainder")],
      check_ids=["SIP-NO-ROUTE-IN-DIALOG"],
      rationale="A miss, not a false positive: nothing is reported wrongly today.",
      false_positives="Low; the route-set logic is already there for the other methods."),
    C("FIX-RTP-CALL-ATTRIBUTION", "fix", "B", "proposed", "rtp", "minor",
      "RTP findings attributed to the first call whose media address matches",
      "When an SBC reuses a media port across calls in one capture, an RTP finding can be "
      "labelled with the wrong call: the stream is matched to the first call whose "
      "negotiated addresses contain its endpoint, not to the one active at the time.",
      [(3264, "5.1", "It MUST be prepared to send and receive media for any sendrecv streams")],
      check_ids=["RTP-SSRC-CHANGE", "RTP-SEQUENCE-GAP", "RTP-TIMESTAMP-JUMP",
                 "RTP-JITTER-HIGH"],
      rationale="Only the call label is wrong; the finding itself is right.",
      false_positives="None; the fix is to match on time as well as address."),
    C("FIX-SDP-VERSION-TWO-HOPS", "fix", "B", "rejected", "media", "minor",
      "SDP-VERSION-NOT-INCREMENTED on the same SDP seen on two SBC hops",
      "Suspected: an SBC that rewrites c= but not o= makes one SDP look like a changed "
      "body with an unchanged version.",
      [(3264, "8", "If the version in the origin line does not increment, the SDP MUST be "
                   "identical")],
      check_ids=["SDP-VERSION-NOT-INCREMENTED"], decided_on="2026-12-08",
      decision="Not reproduced: a trace of an SBC forwarding the SDP with c= rewritten "
               "and o= kept (sbc_rewrites_c_line in tests/scenarios_review.py) reports "
               "nothing, before the review and after. Left as is."),
]
for _c in CANDIDATES[-3:]:
    _c["review_id"] = L
del _c

