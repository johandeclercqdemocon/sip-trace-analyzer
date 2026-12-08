# SIP Trace Analyzer: proposed RFC corpus expansion

**264 RFCs to add** to the 35 already in `rfc/`, for **299 in total**. Nothing has been added yet: this list is for your review.

| Part | New RFCs |
|---|---|
| SIP (groups A–J): with the existing SIP RFCs, this is the top ~170 | 140 |
| SDP, RTP and media keying (groups K–M) | 66 |
| ICE and WebRTC (groups N and P) | 44 |
| Other protocols that define SDP attributes (group O) | 14 |

## How the list was chosen

- **SIP:** every RFC referenced by the IANA SIP registries: header fields, header parameters, methods, response codes, option tags, URI parameters, reason, privacy, warning codes, security mechanisms, info packages, feature-caps, priority, transport, UUI, push notification and event packages. Plus the call-flow, best-practice and fix RFCs that matter most when reading a trace (race conditions, NAT traversal, SBC and B2BUA behaviour, non-INVITE fixes). Obsolete RFCs, and very narrow ones (military priority namespaces, PoC, SPIRITS, eCall), are left out; see the end of this document.
- **SDP:** every RFC referenced by the IANA SDP attribute-name registry, so every registered attribute has its defining document, plus the bandwidth, proto, group-semantics, rtcp-fb, ack/nack, ssrc-group, key-management, codec-control and capability-negotiation registries.
- **WebRTC:** the RFC 8825–8873 series, the codec and requirements RFCs (7741, 7742, 7874, 7875), STUN/TURN and their URI schemes, consent freshness, DTLS, the RTP header extensions WebRTC uses, and JSEP (RFC 9429, which replaced 8829).

Titles here are from my own knowledge. The loader will take each title from the RFC text itself.

## Already in the corpus (unchanged)

3261, 3262, 3263, 3264, 3265, 3311, 3323, 3325, 3326, 3327, 3329, 3515, 3550, 3581, 3611, 3665, 3711, 3725, 3856, 3891, 3892, 3903, 3960, 4028, 4566, 4733, 5359, 5626, 5806, 6026, 6141, 6337, 7315, 8760, 8866

## Core protocol, transactions and fixes — 21

| RFC | Title | Why it matters for traces |
|---|---|---|
| 3420 | Internet Media Type message/sipfrag | NOTIFY bodies in REFER |
| 3459 | Critical Content MIME Parameter | handling=required bodies |
| 3666 | SIP Public Switched Telephone Network (PSTN) Call Flows | reference gateway ladders |
| 3959 | The Early Session Disposition Type for SIP | early-session option tag |
| 3966 | The tel URI for Telephone Numbers | tel: URIs, phone-context |
| 4320 | Actions Addressing Identified Issues with SIP's Non-INVITE Transaction | 408 storms, non-INVITE timer fixes |
| 4321 | Problems Identified Associated with SIP's Non-INVITE Transaction | background to 4320 |
| 4488 | Suppression of SIP REFER Method Implicit Subscription | norefersub, Refer-Sub |
| 4538 | Request Authorization through Dialog Identification in SIP | Target-Dialog |
| 5393 | Addressing an Amplification Vulnerability in SIP Forking Proxies | Max-Breadth, forking loops |
| 5407 | Example Call Flows of Race Conditions in SIP | glare and race reference ladders |
| 5411 | A Hitchhiker's Guide to SIP | map of the SIP RFCs |
| 5621 | Message Body Handling in SIP | multipart bodies, Content-Disposition |
| 5630 | The Use of the SIPS URI Scheme in SIP | sips: and TLS hop semantics |
| 5658 | Addressing Record-Route Issues in SIP | double Record-Route, multi-homed proxies |
| 5954 | Essential Correction for IPv6 ABNF and URI Comparison in RFC 3261 | IPv6 URI parsing |
| 6228 | SIP Response Code for Indication of Terminated Dialog | 199 Early Dialog Terminated |
| 6878 | IANA Registry for the SIP Priority Header Field | Priority values |
| 7090 | Public Safety Answering Point (PSAP) Callback | psap-callback priority |
| 7614 | Explicit Subscriptions for the REFER Method | REFER without implicit subscription |
| 8262 | Content-ID Header Field in SIP | Content-ID header |

## Locating servers, transport and NAT — 16

| RFC | Title | Why it matters for traces |
|---|---|---|
| 3486 | Compressing SIP | SigComp |
| 4168 | SCTP as a Transport for SIP | SCTP transport |
| 5049 | Applying Signaling Compression (SigComp) to SIP | comp=sigcomp |
| 5853 | Requirements from SIP Session Border Control Deployments | what SBCs do to traces |
| 5923 | Connection Reuse in SIP | alias parameter, TLS connection reuse |
| 6157 | IPv6 Transition in SIP | dual-stack SIP and SDP |
| 6223 | Indication of Support for Keep-Alive | keep Via parameter |
| 6263 | Keeping Alive the NAT Mappings Associated with RTP/RTCP Flows | media keepalives |
| 6314 | NAT Traversal Practices for Client-Server SIP | high diagnostic value for NAT |
| 7092 | A Taxonomy of SIP Back-to-Back User Agents | B2BUA behaviour |
| 7118 | The WebSocket Protocol as a Transport for SIP | SIP over WebSocket |
| 7362 | Latching: Hosted NAT Traversal (HNT) for Media | SBC media latching |
| 7984 | Locating SIP Servers in a Dual-Stack IPv4/IPv6 Network | DNS failover with IPv4/IPv6 |
| 8055 | SIP Via Header Field Parameter to Indicate Received Realm | received-realm |
| 8489 | Session Traversal Utilities for NAT (STUN) | STUN |
| 8656 | Traversal Using Relays around NAT (TURN) | TURN |

## Security, authentication and identity (incl. STIR/SHAKEN) — 16

| RFC | Title | Why it matters for traces |
|---|---|---|
| 3310 | HTTP Digest Authentication Using AKA | IMS AKA auth |
| 3313 | Private SIP Extensions for Media Authorization | P-Media-Authorization |
| 4916 | Connected Identity in SIP | connected line identity |
| 5876 | Updates to Asserted Identity in SIP | P-Asserted-Identity updates |
| 5922 | Domain Certificates in SIP | TLS certificate checks |
| 6072 | Certificate Management Service for SIP | certificate/credential events |
| 7616 | HTTP Digest Access Authentication | digest base spec (replaces RFC 2617) |
| 8197 | A SIP Response Code for Unwanted Calls | 607 |
| 8224 | Authenticated Identity Management in SIP | Identity header (STIR) |
| 8225 | PASSporT: Personal Assertion Token | STIR token |
| 8226 | Secure Telephone Identity Credentials: Certificates | STIR certificates |
| 8588 | PASSporT Extension for Signature-based Handling of Asserted information using toKENs (SHAKEN) | attestation levels |
| 8688 | A SIP Response Code for Rejected Calls | 608 |
| 8898 | Third-Party Token-Based Authentication and Authorization for SIP | Bearer auth |
| 8946 | PASSporT Extension for Diverted Calls | div PASSporT |
| 9410 | Handling of Identity Header Errors for STIR | STIR error reasons |

## Registration and routing — 15

| RFC | Title | Why it matters for traces |
|---|---|---|
| 3608 | SIP Extension Header Field for Service Route Discovery During Registration | Service-Route |
| 3680 | A SIP Event Package for Registrations | reg event |
| 3840 | Indicating User Agent Capabilities in SIP | callee capabilities, feature tags |
| 3841 | Caller Preferences for SIP | Accept-Contact, Reject-Contact |
| 4458 | SIP URIs for Applications such as Voicemail and IVR | cause / target URI params |
| 4967 | Dial String Parameter for SIP URI | user=dialstring |
| 5627 | Obtaining and Using GRUUs in SIP | gr parameter, pub-gruu |
| 5628 | Registration Event Package Extension for GRUUs | reg event GRUU |
| 6050 | Identification of Communications Services in SIP | P-Asserted-Service |
| 6140 | Registration for Multiple Phone Numbers in SIP | trunk registration (bnc) |
| 6809 | Mechanism to Indicate Support of Features and Capabilities in SIP | Feature-Caps |
| 7044 | An Extension to SIP for Request History Information | History-Info |
| 7549 | 3GPP SIP URI Inter-Operator Traffic Leg Parameter | iotl |
| 8119 | SIP cause URI Parameter for Service Number Translation | cause param |
| 8599 | Push Notification with SIP | pn- URI parameters, 555 |

## Events, presence and notification — 14

| RFC | Title | Why it matters for traces |
|---|---|---|
| 3842 | A Message Summary and Message Waiting Indication Event Package | MWI |
| 3857 | A Watcher Information Event Template-Package | winfo |
| 4235 | An INVITE-Initiated Dialog Event Package for SIP | dialog event, BLF |
| 4662 | SIP Event Notification Extension for Resource Lists | RLS |
| 4730 | A SIP Event Package for Key Press Stimulus (KPML) | DTMF via KPML |
| 5367 | Subscriptions to Request-Contained Resource Lists in SIP | list subscriptions |
| 5839 | An Extension to SIP Events for Conditional Event Notification | Suppress-If-Match |
| 5989 | A SIP Event Package for Subscribing to Changes to an HTTP Resource | http-monitor |
| 6011 | SIP User Agent Configuration | UA config parameters |
| 6035 | SIP Event Package for Voice Quality Reporting | vq-rtcpxr |
| 6080 | A Framework for SIP User Agent Profile Delivery | ua-profile |
| 6446 | SIP Event Notification Extension for Notification Rate Control | rate control |
| 6665 | SIP-Specific Event Notification | current events spec, obsoletes 3265 |
| 7200 | A SIP Load-Control Event Package | load-control |

## Call control, transfer and conferencing — 23

| RFC | Title | Why it matters for traces |
|---|---|---|
| 3911 | The SIP Join Header | Join |
| 4240 | Basic Network Media Services with SIP | media server URIs (9 registry entries) |
| 4353 | A Framework for Conferencing with SIP | conference model |
| 4575 | A SIP Event Package for Conference State | conference event |
| 4579 | SIP Call Control - Conferencing for User Agents | conference flows |
| 5360 | A Framework for Consent-Based Communications in SIP | Trigger-Consent, 470 |
| 5362 | The SIP Pending Additions Event Package | consent-pending-additions |
| 5365 | Multiple-Recipient MESSAGE Requests in SIP | multi-recipient MESSAGE |
| 5366 | Conference Establishment Using Request-Contained Lists in SIP | ad-hoc conferences |
| 5368 | Referring to Multiple Resources in SIP | multiple REFER |
| 5373 | Requesting Answering Modes for SIP | Answer-Mode, auto-answer |
| 5552 | SIP Interface to VoiceXML Media Services | VoiceXML URIs |
| 6086 | SIP INFO Method and Package Framework | INFO packages |
| 6794 | A Framework for SIP Session Policies | session policies |
| 6910 | Completion of Calls for SIP | CCBS/CCNR |
| 7245 | An Architecture for Media Recording Using SIP | SIPREC architecture |
| 7339 | SIP Overload Control | Via oc parameters |
| 7415 | SIP Rate Control | oc-algo rate |
| 7463 | Shared Appearances of a SIP Address of Record (AOR) | shared lines |
| 7865 | Session Initiation Protocol (SIP) Recording Metadata | SIPREC metadata |
| 7866 | Session Recording Protocol | SIPREC protocol, record attributes |
| 7989 | End-to-End Session Identification in IP-Based Multimedia Networks | Session-ID |
| 8497 | Marking SIP Messages to Be Logged | log-me |

## IMS, 3GPP and private headers — 10

| RFC | Title | Why it matters for traces |
|---|---|---|
| 4457 | The SIP P-User-Database Private-Header | P-User-Database |
| 4964 | The P-Answer-State Header Extension to SIP for the OMA PoC | P-Answer-State |
| 5002 | The SIP P-Profile-Key Private Header | P-Profile-Key |
| 5009 | Private Header (P-Header) Extension to SIP for Authorization of Early Media | P-Early-Media |
| 5318 | The SIP P-Refused-URI-List Private-Header | P-Refused-URI-List |
| 5502 | The SIP P-Served-User Private-Header (P-Header) for the 3GPP IMS | P-Served-User |
| 5503 | Private SIP Proxy-to-Proxy Extensions for Supporting the PacketCable DCS | P-DCS headers |
| 7316 | The SIP P-Private-Network-Indication Private Header | P-Private-Network-Indication |
| 8496 | P-Charge-Info: A Private Header Field Extension to SIP | P-Charge-Info |
| 8498 | A P-Served-User Header Field Parameter for an Originating CDIV Session Case | orig-cdiv |

## PSTN interworking, numbering and cause codes — 12

| RFC | Title | Why it matters for traces |
|---|---|---|
| 3204 | MIME Media Types for ISUP and QSIG Objects | application/isup bodies |
| 3372 | SIP for Telephones (SIP-T): Context and Architectures | SIP-T |
| 3398 | ISUP to SIP Mapping | ISUP cause to SIP response mapping |
| 4411 | Extending the SIP Reason Header for Preemption Events | preemption |
| 4412 | Communications Resource Priority for SIP | Resource-Priority, 417 |
| 4694 | Number Portability Parameters for the tel URI | rn, npdi |
| 4904 | Representing Trunk Groups in tel/sip URIs | tgrp, trunk-context |
| 6116 | The E.164 to URI DDDS Application (ENUM) | ENUM |
| 6432 | Carrying Q.850 Codes in Reason Header Fields in SIP Responses | Q.850 in Reason |
| 7433 | A Mechanism for Transporting User-to-User Call Control Information in SIP | User-to-User |
| 7434 | Interworking ISDN Call Control User Information with SIP | UUI interworking |
| 8606 | ISUP Cause Location Parameter for the SIP Reason Header Field | location in Reason |

## Emergency and location — 6

| RFC | Title | Why it matters for traces |
|---|---|---|
| 5031 | A Uniform Resource Name (URN) for Emergency and Other Well-Known Services | urn:service:sos |
| 6442 | Location Conveyance for SIP | Geolocation header, 424 |
| 6881 | Best Current Practice for Communications Services in Support of Emergency Calling | emergency BCP |
| 7852 | Additional Data Related to an Emergency Call | Call-Info purposes |
| 8787 | Location Source Parameter for the SIP Geolocation Header Field | loc-src |
| 8876 | Non-interactive Emergency Calls | AlertMsg-Error |

## Messaging and file transfer — 7

| RFC | Title | Why it matters for traces |
|---|---|---|
| 3428 | SIP Extension for Instant Messaging | MESSAGE |
| 4975 | The Message Session Relay Protocol (MSRP) | MSRP, path/accept-types attributes |
| 4976 | Relay Extensions for MSRP | MSRP relays |
| 5547 | SDP Offer/Answer Mechanism to Enable File Transfer | file-* attributes |
| 6714 | Connection Establishment for Media Anchoring (CEMA) for MSRP | msrp-cema |
| 7701 | Multi-party Chat Using MSRP | chatroom |
| 8873 | MSRP over Data Channels | MSRP in WebRTC |

## Offer/answer, preconditions and SDP framework — 27

| RFC | Title | Why it matters for traces |
|---|---|---|
| 3312 | Integration of Resource Management and SIP | preconditions curr/des/conf |
| 3556 | SDP Bandwidth Modifiers for RTCP Bandwidth | b=RS / b=RR |
| 3605 | Real Time Control Protocol (RTCP) Attribute in SDP | a=rtcp |
| 3890 | A Transport Independent Bandwidth Modifier for SDP | b=TIAS, maxprate |
| 4032 | Update to the SIP Preconditions Framework | precondition fixes |
| 4145 | TCP-Based Media Transport in SDP | setup, connection |
| 4317 | SDP Offer/Answer Examples | reference offer/answer cases |
| 4570 | SDP Source Filters | source-filter |
| 4571 | Framing RTP and RTCP Packets over Connection-Oriented Transport | RTP over TCP |
| 4574 | The SDP Label Attribute | label |
| 4796 | The SDP Content Attribute | content |
| 5432 | Quality of Service (QoS) Mechanism Selection in SDP | qos-mech-* |
| 5576 | Source-Specific Media Attributes in SDP | ssrc, ssrc-group, cname |
| 5888 | The SDP Grouping Framework | group, mid |
| 5939 | SDP Capability Negotiation | acap/tcap/pcfg |
| 6236 | Negotiation of Generic Image Attributes in SDP | imageattr |
| 6849 | An Extension to SDP and RTP for Media Loopback | loopback |
| 6871 | SDP Media Capabilities Negotiation | rmcap/omcap/mfcap |
| 6947 | The SDP altc Attribute | alternative connection addresses |
| 7006 | Miscellaneous Capabilities Negotiation in SDP | bcap/ccap/icap |
| 8122 | Connection-Oriented Media Transport over TLS in SDP | fingerprint |
| 8124 | The SDP WebSocket Connection URI Attribute | websocket-uri |
| 8285 | A General Mechanism for RTP Header Extensions | extmap |
| 8373 | Negotiating Human Language in Real-Time Communications | hlang-* |
| 8842 | SDP Offer/Answer Considerations for DTLS and TLS | tls-id |
| 8859 | A Framework for SDP Attributes When Multiplexing | mux category of every attribute |
| 9143 | Negotiating Media Multiplexing Using SDP | BUNDLE, bundle-only |

## RTP, RTCP, payloads and quality — 31

| RFC | Title | Why it matters for traces |
|---|---|---|
| 2198 | RTP Payload for Redundant Audio Data | RED |
| 3389 | RTP Payload for Comfort Noise | CN |
| 3524 | Mapping of Media Streams to Resource Reservation Flows | SRF group |
| 3551 | RTP Profile for Audio and Video Conferences with Minimal Control | static payload types, RTP/AVP |
| 4585 | Extended RTP Profile for RTCP-Based Feedback (RTP/AVPF) | rtcp-fb |
| 4867 | RTP Payload Format for AMR and AMR-WB | AMR fmtp |
| 5104 | Codec Control Messages in the RTP/AVPF | FIR, TMMBR |
| 5124 | Extended Secure RTP Profile for RTCP-Based Feedback (RTP/SAVPF) | RTP/SAVPF |
| 5506 | Support for Reduced-Size RTCP | rtcp-rsize |
| 5583 | Signaling Media Decoding Dependency in SDP | depend |
| 5760 | RTCP Extensions for SSM Sessions with Unicast Feedback | rtcp-unicast |
| 5761 | Multiplexing RTP Data and Control Packets on a Single Port | rtcp-mux |
| 5956 | Forward Error Correction Grouping Semantics in SDP | FEC-FR group |
| 6128 | RTCP Port for Source-Specific Multicast Sessions | multicast-rtcp |
| 6184 | RTP Payload Format for H.264 Video | H.264 fmtp |
| 6284 | Port Mapping between Unicast and Multicast RTP Sessions | portmapping-req |
| 6285 | Unicast-Based Rapid Acquisition of Multicast RTP Sessions | rams-updates |
| 6364 | SDP Elements for FEC Framework | fec-source-flow, repair-window |
| 6642 | RTCP Extension for a Third-Party Loss Report | nack values |
| 6679 | Explicit Congestion Notification (ECN) for RTP over UDP | ecn-capable-rtp |
| 7104 | Duplication Grouping Semantics in SDP | DUP group |
| 7197 | Duplication Delay Attribute in SDP | duplication-delay |
| 7266 | RTCP XR Blocks for MOS Metric Reporting | calgextmap |
| 7272 | Inter-Destination Media Synchronization Using RTCP | rtcp-idms |
| 7273 | RTP Clock Source Signalling | ts-refclk, mediaclk |
| 7587 | RTP Payload Format for the Opus Speech and Audio Codec | Opus fmtp |
| 7728 | RTP Stream Pause and Resume | PAUSE/RESUME ccm |
| 8035 | SDP Offer/Answer Clarifications for RTP/RTCP Multiplexing | rtcp-mux O/A |
| 8858 | Indicating Exclusive Support of RTP/RTCP Multiplexing Using SDP | rtcp-mux-only |
| 8861 | Grouping RTCP Reception Statistics and Other Feedback | rtcp-rgrp |
| 8888 | RTCP Feedback for Congestion Control | ack ccfb |

## SRTP and media keying — 8

| RFC | Title | Why it matters for traces |
|---|---|---|
| 3830 | MIKEY: Multimedia Internet KEYing | MIKEY |
| 4567 | Key Management Extensions for SDP and RTSP | key-mgmt |
| 4568 | SDP Security Descriptions for Media Streams | a=crypto (SDES) |
| 5763 | Framework for Establishing an SRTP Security Context Using DTLS | DTLS-SRTP framework |
| 5764 | DTLS Extension to Establish Keys for SRTP | DTLS-SRTP |

| 6193 | Media Description for the Internet Key Exchange Protocol (IKE) in SDP | ike-setup |
| 9335 | Completely Encrypting RTP Header Extensions and Contributing Sources | cryptex |

## ICE and WebRTC — 16

| RFC | Title | Why it matters for traces |
|---|---|---|
| 5768 | Indicating Support for ICE in SIP | ice option tag |
| 8445 | Interactive Connectivity Establishment (ICE) | ICE |
| 8827 | WebRTC Security Architecture | identity attribute |
| 8830 | WebRTC MediaStream Identification in SDP | msid |
| 8832 | WebRTC Data Channel Establishment Protocol | DCEP |
| 8838 | Trickle ICE | trickle |
| 8839 | SDP Offer/Answer Procedures for ICE | candidate, ice-* attributes |
| 8840 | A SIP Usage for Incremental Provisioning of Candidates for ICE (Trickle ICE) | SIP trickle, INFO package |
| 8841 | SDP Offer/Answer Procedures for SCTP over DTLS Transport | sctp-port, max-message-size |
| 8851 | RTP Payload Format Restrictions | rid |
| 8852 | RTP Stream Identifier Source Description (SDES) | RtpStreamId |
| 8853 | Using Simulcast in SDP and RTP Sessions | simulcast |
| 8864 | Negotiation Data Channels Using SDP | dcmap, dcsa |
| 8865 | T.140 Real-Time Text Conversation over WebRTC Data Channels | T.140 on data channels |
| 9071 | RTP-Mixer Formatting of Multiparty Real-Time Text | rtt-mixer |
| 9429 | JavaScript Session Establishment Protocol (JSEP) | WebRTC SDP rules (obsoletes 8829) |

## Other protocols that define SDP attributes (low SIP-diagnostic value, needed for 'all attributes') — 14

| RFC | Title | Why it matters for traces |
|---|---|---|
| 2326 | Real Time Streaming Protocol (RTSP) | control, range, etag |
| 2848 | The PINT Service Protocol | clir, phone-context, Q763-* |
| 3108 | Conventions for the Use of SDP for ATM Bearer Connections | ~40 ATM/AAL attributes |
| 3407 | SDP Simple Capability Declaration | sqn, cdsc, cpar |
| 5159 | Session Description and Capability Negotiation Attributes for OMA BCAST | bcastversion, SRTP* |
| 5762 | RTP and RTCP over the Datagram Congestion Control Protocol (DCCP) | dccp-service-code |
| 6064 | SDP and RTSP Extensions Defined for 3GPP PSS and MBMS | 3GPP-* and mbms-* attributes |
| 6230 | Media Control Channel Framework | cfw-id |
| 6773 | DCCP-UDP: A Datagram Congestion Control Protocol UDP Encapsulation | dccp-port |
| 6787 | Media Resource Control Protocol Version 2 (MRCPv2) | channel, cmid, resource |
| 7195 | SDP Extension for Setting Audio and Video Media Streams over Circuit-Switched Bearers | cs-correlation |
| 7825 | A NAT Traversal Mechanism for Media Controlled by RTSP | rtsp-ice-d-m |
| 7826 | Real-Time Streaming Protocol Version 2.0 | mtag, range |
| 8856 | The Binary Floor Control Protocol (BFCP) | floorctrl, confid, userid |

## WebRTC (overview, transports, RTP usage, security, codecs) — 28

| RFC | Title | Why it matters for traces |
|---|---|---|
| 4588 | RTP Retransmission Payload Format | rtx / apt |
| 5450 | Transmission Time Offsets in RTP Streams | toffset extmap |
| 6347 | Datagram Transport Layer Security Version 1.2 | DTLS used by DTLS-SRTP |
| 6464 | A Real-time Transport Protocol (RTP) Header Extension for Client-to-Mixer Audio Level Indication | ssrc-audio-level extmap |
| 6465 | A Real-time Transport Protocol (RTP) Header Extension for Mixer-to-Client Audio Level Indication | csrc-audio-level extmap |
| 7064 | URI Scheme for the STUN Protocol | stun:/stuns: URIs |
| 7065 | TURN Uniform Resource Identifiers | turn:/turns: URIs |
| 7675 | STUN Usage for Consent Freshness | consent checks, media timeouts |
| 7741 | RTP Payload Format for VP8 Video | VP8 fmtp |
| 7742 | WebRTC Video Processing and Codec Requirements | VP8/H.264 mandatory |
| 7874 | WebRTC Audio Codec and Processing Requirements | Opus/G.711 mandatory |
| 7875 | Additional WebRTC Audio Codecs for Interoperability | AMR, G.722 etc. |
| 8825 | Overview: Real-Time Protocols for Browser-Based Applications | WebRTC overview |
| 8826 | Security Considerations for WebRTC | threat model |
| 8828 | WebRTC IP Address Handling Requirements | candidate/IP exposure modes |
| 8831 | WebRTC Data Channels | data channels over SCTP/DTLS |
| 8833 | Application-Layer Protocol Negotiation (ALPN) for WebRTC | webrtc/c-webrtc ALPN |
| 8834 | Media Transport and Use of RTP in WebRTC | which RTP/RTCP features WebRTC requires |
| 8835 | Transports for WebRTC | UDP/TCP/TURN/proxy transports |
| 8836 | Congestion Control Requirements for Interactive Real-Time Media | CC requirements |
| 8837 | Differentiated Services Code Point (DSCP) Packet Markings for WebRTC QoS | DSCP values |
| 8844 | Unknown Key-Share Attacks on Uses of TLS with SDP | fingerprint/identity binding |
| 8854 | WebRTC Forward Error Correction Requirements | FEC requirements |
| 8860 | Sending Multiple Types of Media in a Single RTP Session | mixed media sessions |
| 8862 | Best Practices for Securing RTP Media Signaled with SIP | SRTP keying with SIP |
| 8863 | Interactive Connectivity Establishment Patiently Awaiting Connectivity (ICE PAC) | ICE timeouts |
| 8872 | Guidelines for Using the Multiplexing Features of RTP to Support Multiple Media Streams | RTP multiplexing guidance |
| 9725 | WebRTC-HTTP Ingestion Protocol (WHIP) | HTTP-based WebRTC signalling (verify number on fetch) |

## WebRTC SDP attributes and where each is defined

Every attribute below has its defining RFC in the corpus (existing or proposed).

| Attribute | RFC |
|---|---|
| `candidate, ice-ufrag, ice-pwd, ice-options, ice-lite, ice-mismatch, ice-pacing, remote-candidates` | 8839 |
| `end-of-candidates` | 8840 |
| `fingerprint` | 8122 |
| `setup, connection` | 4145 |
| `tls-id` | 8842 |
| `group:BUNDLE, bundle-only` | 9143 |
| `mid, group` | 5888 |
| `msid` | 8830 |
| `rtcp` | 3605 |
| `rtcp-mux` | 5761, 8035 |
| `rtcp-mux-only` | 8858 |
| `rtcp-rsize` | 5506 |
| `rtcp-fb (nack, pli, ccm fir, ack ccfb)` | 4585, 5104, 8888 |
| `extmap, extmap-allow-mixed` | 8285 |
| `extmap URIs: ssrc-audio-level / csrc-audio-level / toffset` | 6464, 6465, 5450 |
| `extmap URIs: sdes:mid / sdes:rtp-stream-id / sdes:repaired-rtp-stream-id` | 9143, 8852 |
| `ssrc, ssrc-group (FID, FEC-FR, SIM), cname` | 5576, 5956 |
| `rtpmap/fmtp rtx apt=` | 4588 |
| `rid` | 8851 |
| `simulcast` | 8853 |
| `sctp-port, max-message-size` | 8841 |
| `dcmap, dcsa` | 8864 |
| `identity` | 8827 |
| `cryptex` | 9335 |
| `sendrecv/sendonly/recvonly/inactive, rtpmap, fmtp, ptime, maxptime, framerate` | 8866 |
| `imageattr` | 6236 |
| `hlang-send, hlang-recv` | 8373 |
| `rtt-mixer` | 9071 |
| `crypto (SDES, SIP gateways)` | 4568 |

Attributes and values seen in real browser SDP that **no RFC defines**. They can't be cited as RFC sections, so I'd add them as curated notes marked as vendor or draft, so the analyser recognises them instead of reporting them as unknown:

- `a=msid-semantic: WMS`: from early msid drafts, still sent by Chrome; RFC 8830 dropped it
- `a=sctpmap`: the old data-channel syntax, replaced by `sctp-port` in RFC 8841
- `rtcp-fb transport-cc` and the `transport-wide-cc` extmap: draft-holmer-rmcat-transport-wide-cc-extensions
- `rtcp-fb goog-remb` and the `abs-send-time` extmap: Google, non-standard
- `x-google-*` fmtp parameters, and `ice-options:renomination`

## SDP attributes defined outside the RFCs

Some registered attributes are defined only by 3GPP (`tra-*`, `3gpp_*`, `visited-realm`, `secondary-realm`), ITU-T (`T38Fax*`, `vndpar`, `type:H332`) or EBU/DVB (`ebuacip`, `bc_*`). Those documents aren't free text we can bundle. Proposal: load the IANA SDP registries themselves as CSV, like `iana/sip-parameters-*.csv` today, into a new `sdp_attribute` table (name, usage level, mux category from RFC 8859, reference). That way **every** registered attribute is known, with its reference, even where the spec itself isn't in the corpus.

## Registries to add alongside the RFCs

- IANA `sdp-parameters`: all sub-registries (attribute names, bwtype, proto, nettype, media, group semantics, rtcp-fb values, ssrc-group semantics, and so on)
- IANA `rtp-parameters`: RTP header extension URIs, so every `a=extmap` URI is recognised
- IANA `sip-parameters`: the sub-registries not yet in `iana/` (header field parameters, URI purposes, info packages, feature-caps, priority, transport, UUI, push notification, reason codes, identity parameters)
- IANA `sip-events`: event packages

## Considered and left out

| RFC | Reason |
|---|---|
| 2543, 2617, 2833, 3455, 4244, 4474, 5245, 5389, 5766, 8829, 8843 | obsolete; replaced by 3261, 7616, 4733, 7315, 7044, 8224, 8445/8839, 8489, 8656, 9429 and 9143, which are all in the corpus |
| 4091, 4092 | ANAT: historic, replaced by ICE |
| 4354, 3910, 5875, 6795, 8147, 8148 | PoC, SPIRITS, XCAP diff, session-spec policy, eCall: very narrow event and info packages |
| 4660, 5478, 6401, 7106, 7134, 7135, 8101 | Resource-Priority namespaces and other niche registry entries |
| 8845–8850, 8855, 8857, 7850, 8286, 6466 | CLUE telepresence, the BFCP protocol itself, a few proto and group registrations: low value for SIP traces (say if you want them) |
| 9993, 10034, 9627, 9796, 9248 | cited in the IANA registries as I read them, but I couldn't confirm the number or title. I'll check each against the RFC index when fetching and add the ones that exist |

## Practical notes before loading

- **Downloading:** my workspace can't reach rfc-editor.org or iana.org. The download has to run on your computer: `make corpus` with the extended list, or I run it there through the Claude desktop app.
- **Parser check:** RFCs from about 8650 onwards are generated from the v3 XML format, and their plain-text layout differs from the older ones. `ingest/rfcparse.py` was built on the older layout, so I'd test section and rule extraction on a sample of new RFCs first.
- **Size:** roughly 8–9× today's corpus, so on the order of 12,000 sections and 30,000 normative rules. That's still small for Postgres, and the reload should still take well under a minute.
- **Citations:** nothing in the checks changes. New RFCs just mean more sections a check or note can cite.
