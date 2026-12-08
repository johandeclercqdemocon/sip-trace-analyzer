"""SIP Trace Analyzer HTTP API.

Everything here runs locally except POST /api/traces/{id}/consult, which is the
single endpoint that talks to Anthropic and only when the user asks it to.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import sys
import traceback

from fastapi import FastAPI, HTTPException, UploadFile
from fastapi.responses import PlainTextResponse, Response

sys.path.insert(0, "/app")

from analyzer import model as sipmodel  # noqa: E402
from analyzer import readers  # noqa: E402
from analyzer.checks import Context, run_all  # noqa: E402
from analyzer.report import Knowledge, Report  # noqa: E402

from . import consult as consult_mod  # noqa: E402
from . import db, exporters  # noqa: E402

UPLOADS = pathlib.Path(os.environ.get("SIPTRACE_UPLOADS", "/data/uploads"))
MAX_UPLOAD = int(os.environ.get("SIPTRACE_MAX_UPLOAD_MB", "200")) * 1024 * 1024

app = FastAPI(title="SIP Trace Analyzer", version="1.0")
SEVERITY_ORDER = {"critical": 0, "major": 1, "minor": 2, "info": 3}


def _has_provenance() -> bool:
    return bool(db.row("SELECT to_regclass('mining_run') IS NOT NULL AS ok")["ok"])


def bootstrap_knowledge_base() -> None:
    """Build or refresh the knowledge base from the corpus shipped in the image.

    The RFCs and IANA registries are baked into the image, so this needs no network
    and takes a few seconds. It runs when the database is empty, and also when the
    image carries a different set of RFCs than the database holds or the registries
    were never loaded - which is what an upgrade to a larger corpus looks like.
    When only the check code, the candidate list (ingest/candidates.py) or the header
    tables changed, the catalog, its logic copy and the provenance tables are reloaded
    (a few seconds). Re-running the loaders by hand is still supported (`make load`).
    """
    rfc_dir = pathlib.Path("/app/rfc")
    on_disk = sorted(int(p.stem.removeprefix("rfc")) for p in rfc_dir.glob("rfc*.txt"))
    state = db.row("SELECT (SELECT array_agg(number ORDER BY number) FROM rfc) AS rfcs,"
                   " (SELECT count(*) FROM diagnostic_check) AS checks,"
                   " (SELECT count(*) FROM iana_entry) AS iana")
    sys.path.insert(0, "/app/ingest")
    import load_iana
    import load_protocol
    import load_rfcs

    if (state["rfcs"] or []) == on_disk and state["checks"] and state["iana"]:
        # The corpus is current. The check logic may not be: new check code arrives
        # with every update, and the database keeps a copy of it (analyzer/dblogic.py).
        from analyzer import dblogic
        stored = {r["name"]: r["sha256"] for r in db.rows("SELECT name, sha256 FROM check_module")}
        code = {name: dblogic.sha256(src) for name, src in dblogic.code_modules().items()}
        import mine_rules
        run = db.row("SELECT sources_sha256 FROM mining_run") if _has_provenance() else None
        if stored != code or run is None or run["sources_sha256"] != mine_rules.sources_sha256(
                pathlib.Path("/app")):
            print("check code or check provenance changed; refreshing the catalog…", flush=True)
            load_protocol.main()
        return

    print("knowledge base is empty or out of date; loading the bundled corpus…", flush=True)
    load_rfcs.main()
    load_protocol.main()
    load_iana.main()
    print("knowledge base ready", flush=True)


@app.on_event("startup")
def startup() -> None:
    UPLOADS.mkdir(parents=True, exist_ok=True)
    db.pool.open(wait=True, timeout=30)
    for name in db.migrate():
        print(f"applied migration {name}", flush=True)
    bootstrap_knowledge_base()


@app.get("/api/health")
def health() -> dict:
    counts = db.row("SELECT (SELECT count(*) FROM diagnostic_check) AS checks,"
                    " (SELECT count(*) FROM rfc_section) AS sections,"
                    " (SELECT count(*) FROM trace) AS traces")
    return {"ok": True, **counts, "anthropic_key_present": bool(
        os.environ.get("ANTHROPIC_API_KEY"))}


# ---------------------------------------------------------------- traces
def analyse(path: pathlib.Path) -> tuple[dict, str]:
    trace = readers.read(path)
    if not trace.messages:
        raise HTTPException(400, "no SIP messages found in that file")
    calls, streams = sipmodel.build(trace)
    ctx = Context(trace=trace, calls=calls, streams=streams)
    findings = run_all(ctx)

    notes = list(trace.notes)
    if not trace.has_media_layer and not trace.media_reports:
        notes.append(f"{trace.kind}: no media layer, so the RTP checks were not run")
    parse_problems = sum(len(m.parse_errors) for m in trace.messages)
    if parse_problems:
        notes.append(f"{parse_problems} message parse problem(s)")

    report = Report(source=path.name, calls=calls, streams=streams, findings=findings,
                    knowledge=Knowledge.load(db.DSN), notes=notes, trace=trace)
    return json.loads(report.to_json()), trace.kind


@app.post("/api/traces")
async def upload(file: UploadFile) -> dict:
    data = await file.read()
    if not data:
        raise HTTPException(400, "empty file")
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, f"file exceeds {MAX_UPLOAD // 1024 // 1024} MB")

    digest = hashlib.sha256(data).hexdigest()
    path = UPLOADS / f"{digest[:16]}-{pathlib.Path(file.filename or 'trace').name}"
    path.write_bytes(data)

    try:
        report, kind = analyse(path)
    except HTTPException:
        path.unlink(missing_ok=True)
        raise
    except Exception as exc:                                        # noqa: BLE001
        path.unlink(missing_ok=True)
        traceback.print_exc()
        raise HTTPException(400, f"could not analyse that file: {exc}") from exc

    report["source"] = file.filename
    findings = report.get("findings", [])
    worst = min((f["severity"] for f in findings),
                key=lambda s: SEVERITY_ORDER.get(s, 9), default=None)

    # call_count is the VoIP-analyser count (INVITE dialogs); call_id_count is the
    # raw Call-ID grouping. Showing only the second is what made the list disagree
    # with Wireshark.
    census = report.get("counts") or {}
    stored = db.execute(
        "INSERT INTO trace (filename, size_bytes, sha256, kind, stored_path, report,"
        " message_count, call_count, call_id_count, finding_count, worst_severity)"
        " VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
        (file.filename, len(data), digest, kind, str(path), json.dumps(report),
         sum(c["messages"] for c in report.get("calls", [])),
         census.get("calls", 0), census.get("call_ids", len(report.get("calls", []))),
         len(findings), worst),
    )
    return {"id": stored["id"], **summary_of(stored["id"])}


def summary_of(trace_id: int) -> dict:
    t = db.row("SELECT id, filename, uploaded_at, size_bytes, kind, message_count,"
               " call_count, call_id_count, finding_count, worst_severity, archived_at"
               " FROM trace WHERE id=%s", (trace_id,))
    if not t:
        raise HTTPException(404, "no such trace")
    return t


@app.get("/api/traces")
def list_traces(archived: bool = False) -> list[dict]:
    """Active traces by default; pass archived=true for the ones cleared away."""
    return db.rows(
        "SELECT t.id, t.filename, t.uploaded_at, t.size_bytes, t.kind, t.message_count,"
        " t.call_count, t.call_id_count, t.finding_count, t.worst_severity, t.archived_at,"
        " (SELECT count(*) FROM consultation c WHERE c.trace_id = t.id) AS consultations"
        " FROM trace t WHERE t.archived_at IS " + ("NOT NULL" if archived else "NULL") +
        " ORDER BY t.uploaded_at DESC")


@app.get("/api/traces/counts")
def trace_counts() -> dict:
    return db.row("SELECT count(*) FILTER (WHERE archived_at IS NULL) AS active,"
                  " count(*) FILTER (WHERE archived_at IS NOT NULL) AS archived"
                  " FROM trace")


@app.post("/api/traces/{trace_id}/archive")
def archive_trace(trace_id: int) -> dict:
    """Clear a processed trace out of the working list. Reversible; keeps the file."""
    updated = db.execute("UPDATE trace SET archived_at = now() WHERE id=%s"
                         " AND archived_at IS NULL RETURNING id", (trace_id,))
    if not updated:
        raise HTTPException(404, "no such active trace")
    return {"id": trace_id, "archived": True}


@app.post("/api/traces/{trace_id}/restore")
def restore_trace(trace_id: int) -> dict:
    updated = db.execute("UPDATE trace SET archived_at = NULL WHERE id=%s"
                         " AND archived_at IS NOT NULL RETURNING id", (trace_id,))
    if not updated:
        raise HTTPException(404, "no such archived trace")
    return {"id": trace_id, "archived": False}


@app.get("/api/traces/{trace_id}")
def get_trace(trace_id: int) -> dict:
    t = db.row("SELECT id, filename, uploaded_at, kind, report FROM trace WHERE id=%s",
               (trace_id,))
    if not t:
        raise HTTPException(404, "no such trace")
    return {**t, "consultations": consultations_for(trace_id)}


@app.post("/api/traces/{trace_id}/reanalyse")
def reanalyse(trace_id: int) -> dict:
    """Re-run the deterministic analysis over the stored capture.

    A report is a snapshot of the checks as they were the day the file was
    uploaded. When a check is added or a count is redefined, this is what brings
    an old trace up to date without a re-upload. Consultations are left alone:
    they record what was asked and answered at the time.
    """
    t = db.row("SELECT stored_path, filename FROM trace WHERE id=%s", (trace_id,))
    if not t:
        raise HTTPException(404, "no such trace")
    path = pathlib.Path(t["stored_path"])
    if not path.exists():
        raise HTTPException(410, "the stored capture is gone; upload it again")

    report, kind = analyse(path)
    report["source"] = t["filename"]
    findings = report.get("findings", [])
    worst = min((f["severity"] for f in findings),
                key=lambda s: SEVERITY_ORDER.get(s, 9), default=None)
    census = report.get("counts") or {}
    db.execute(
        "UPDATE trace SET report=%s, kind=%s, message_count=%s, call_count=%s,"
        " call_id_count=%s, finding_count=%s, worst_severity=%s WHERE id=%s",
        (json.dumps(report), kind,
         sum(c["messages"] for c in report.get("calls", [])),
         census.get("calls", 0), census.get("call_ids", len(report.get("calls", []))),
         len(findings), worst, trace_id))
    return summary_of(trace_id)


@app.delete("/api/traces/{trace_id}")
def delete_trace(trace_id: int) -> dict:
    t = db.row("SELECT stored_path FROM trace WHERE id=%s", (trace_id,))
    if not t:
        raise HTTPException(404, "no such trace")
    pathlib.Path(t["stored_path"]).unlink(missing_ok=True)
    db.execute("DELETE FROM trace WHERE id=%s", (trace_id,))
    return {"deleted": trace_id}


def _read_trace(trace_id: int):
    t = db.row("SELECT stored_path, filename FROM trace WHERE id=%s", (trace_id,))
    if not t:
        raise HTTPException(404, "no such trace")
    return readers.read(pathlib.Path(t["stored_path"])), t["filename"]


def ladder_of(trace_id: int) -> tuple[list[dict], list[dict], str, dict]:
    """Ladder rows, media rows, filename, and the device columns to draw them in.

    Media rows are returned beside the messages rather than merged into them: they
    are not SIP, they have no headers to expand, and a method filter must not make
    them disappear. The frame numbers interleave, which is what puts them in the
    right place on the ladder.
    """
    trace, filename = _read_trace(trace_id)
    # Keyed on time_known, not on a non-zero value: a capture may legitimately
    # start at epoch 0, and a log may carry messages with no recorded time.
    t0 = min((m.timestamp for m in trace.messages if m.time_known), default=0.0)
    rows = [{
        "frame": m.frame,
        "at": round(m.timestamp - t0, 6) if m.timestamp else 0.0,
        "src": m.src, "dst": m.dst,
        "request": m.is_request,
        "method": m.method,                  # CSeq method on a response, so a
        "status": m.status,                  # method filter keeps both halves
        "summary": m.summary(),
        "start_line": m.raw.replace("\r\n", "\n").split("\n", 1)[0],
        "call_id": m.call_id,
        "transport": m.transport,
        "ip_id": m.ip_id,
        "ttl": m.ttl,
        "duplicate_of": m.duplicate_of,
        "headers": m.header_lines(),
        "body": m.body_text,
        "parse_errors": m.parse_errors,
        "src_device": m.src_device,
        "dst_device": m.dst_device,
        "src_realms": m.src_realms,
        "dst_realms": m.dst_realms,
        "leg": m.leg,
        "link_type": m.link_type,
    } for m in trace.messages]

    media = [{
        "frame": r.frame,
        "at": round(r.at - t0, 6) if r.at else 0.0,
        "src": r.src, "dst": r.dst,
        "label": r.label, "ends": r.ends,
        "reporter": r.reporter, "media_type": r.media_type, "codecs": r.codecs,
        "src_device": r.src_device, "dst_device": r.dst_device, "leg": r.leg,
        "packets": r.packets, "lost": r.lost, "discarded": r.discarded,
        "loss_ratio": r.loss_ratio, "jitter_avg_ms": r.jitter_avg_ms,
        "jitter_max_ms": r.jitter_max_ms, "mos": r.mos,
        "stats": r.stats,
    } for r in trace.media_reports]

    meta = {
        "kind": trace.kind,
        "device_order": trace.device_order,
        "devices": [{"id": d.id, "name": d.name, "type": d.kind,
                     "description": d.description, "addresses": d.addresses}
                    for d in trace.devices],
        "notes": trace.notes,
    }
    return rows, media, filename, meta


@app.get("/api/traces/{trace_id}/ladder")
def ladder(trace_id: int) -> dict:
    """The ladder, its media rows, and the devices they run between.

    An object rather than the bare array it used to be: a device-column ladder
    cannot be drawn without knowing the columns, and a second round trip for them
    would let the two disagree about which trace they describe.
    """
    rows, media, _, meta = ladder_of(trace_id)
    return {"rows": rows, "media": media, **meta}


@app.get("/api/traces/{trace_id}/ladder/export")
def ladder_export(trace_id: int, fmt: str = "text") -> Response:
    rows, _, filename, _ = ladder_of(trace_id)
    stem = pathlib.Path(filename).stem

    if fmt == "text":
        body, media, ext = exporters.ladder_as_text(rows, filename), "text/plain", "txt"
    elif fmt == "markdown":
        body, media, ext = (exporters.ladder_as_markdown(rows, filename),
                            "text/markdown", "md")
    elif fmt == "csv":
        body, media, ext = exporters.ladder_as_csv(rows), "text/csv", "csv"
    elif fmt == "json":
        body, media, ext = json.dumps(rows, indent=2), "application/json", "json"
    else:
        raise HTTPException(400, "fmt must be text, markdown, csv or json")

    return Response(body, media_type=media, headers={
        "Content-Disposition": f'attachment; filename="{stem}-ladder.{ext}"'})


@app.get("/api/traces/{trace_id}/export")
def export(trace_id: int, fmt: str = "json") -> Response:
    t = db.row("SELECT filename, report FROM trace WHERE id=%s", (trace_id,))
    if not t:
        raise HTTPException(404, "no such trace")
    report = t["report"]
    stem = pathlib.Path(t["filename"]).stem
    cons = consultations_for(trace_id)

    if fmt == "markdown":
        body, media, ext = exporters.as_markdown(report, cons), "text/markdown", "md"
    elif fmt == "csv":
        body, media, ext = exporters.as_csv(report), "text/csv", "csv"
    elif fmt == "json":
        body, media, ext = exporters.as_json(report, cons), "application/json", "json"
    else:
        raise HTTPException(400, "fmt must be json, markdown or csv")

    return Response(body, media_type=media, headers={
        "Content-Disposition": f'attachment; filename="{stem}-analysis.{ext}"'})


# ---------------------------------------------------------------- knowledge base
@app.get("/api/kb/checks")
def kb_checks(category: str | None = None) -> list[dict]:
    sql = ("SELECT id, category, severity, title, symptom, detection, root_causes,"
           " remediation, rfc_refs, confidence FROM diagnostic_check")
    params: list = []
    if category:
        sql += " WHERE category=%s"
        params.append(category)
    return db.rows(sql + " ORDER BY array_position(ARRAY['critical','major','minor','info'],"
                         " severity), id", params)


@app.get("/api/kb/codes/{code}")
def kb_code(code: int) -> dict:
    r = db.row("SELECT code, name, defining_rfc, section, meaning, likely_causes,"
               " next_checks, who_emits, severity, rfc_text FROM response_code"
               " WHERE code=%s", (code,))
    if not r:
        raise HTTPException(404, "no such response code")
    return r


@app.get("/api/kb/rules")
def kb_rules(q: str = "", topic: str | None = None, limit: int = 20) -> list[dict]:
    sql = "SELECT citation, keyword, section_title, text FROM v_rule_search WHERE TRUE"
    params: list = []
    if q:
        sql += " AND to_tsvector('english', text) @@ plainto_tsquery('english', %s)"
        params.append(q)
    if topic:
        sql += " AND %s = ANY(topics)"
        params.append(topic)
    params.append(min(limit, 100))
    return db.rows(sql + " ORDER BY rfc_number, section LIMIT %s", params)


@app.get("/api/kb/section/{rfc}/{section}")
def kb_section(rfc: int, section: str) -> dict:
    r = db.row("SELECT rfc_number, section, title, body FROM rfc_section"
               " WHERE rfc_number=%s AND section=%s", (rfc, section))
    if not r:
        raise HTTPException(404, "no such section")
    return r


# ---------------------------------------------------------------- consult
def consultations_for(trace_id: int) -> list[dict]:
    out = db.rows(
        "SELECT id, created_at, model, served_by, question, interpretation, stop_reason,"
        " input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, error"
        " FROM consultation WHERE trace_id=%s ORDER BY created_at DESC", (trace_id,))
    for c in out:
        c["facts"] = db.rows(
            "SELECT id, topic, fact, rfc_refs, unresolved_refs, citations_ok, status"
            " FROM kb_fact_candidate WHERE consultation_id=%s ORDER BY id", (c["id"],))
    return out


@app.post("/api/traces/{trace_id}/consult/preview")
def consult_preview(trace_id: int, body: dict | None = None) -> dict:
    """What a consult would send and cost. Makes no network request of any kind."""
    t = db.row("SELECT report FROM trace WHERE id=%s", (trace_id,))
    if not t:
        raise HTTPException(404, "no such trace")
    return consult_mod.estimate(t["report"], (body or {}).get("question"))


@app.post("/api/traces/{trace_id}/consult")
def consult_trace(trace_id: int, body: dict | None = None) -> dict:
    """THE Anthropic call. One request, only from an explicit user action."""
    if not os.environ.get("ANTHROPIC_API_KEY"):
        raise HTTPException(400, "ANTHROPIC_API_KEY is not set on the api container; "
                                 "add it to .env and restart")
    t = db.row("SELECT report FROM trace WHERE id=%s", (trace_id,))
    if not t:
        raise HTTPException(404, "no such trace")
    try:
        return consult_mod.consult(trace_id, t["report"], (body or {}).get("question"))
    except Exception as exc:                                        # noqa: BLE001
        traceback.print_exc()
        raise HTTPException(502, f"the consult failed: {exc}") from exc


# ---------------------------------------------------------------- fact review
@app.get("/api/facts")
def facts(status: str = "pending") -> list[dict]:
    return db.rows(
        "SELECT f.id, f.topic, f.fact, f.rfc_refs, f.unresolved_refs, f.citations_ok,"
        " f.status, f.reviewed_at, c.model, c.created_at, t.id AS trace_id, t.filename"
        " FROM kb_fact_candidate f JOIN consultation c ON c.id = f.consultation_id"
        " LEFT JOIN trace t ON t.id = c.trace_id"
        " WHERE f.status = %s ORDER BY f.id DESC", (status,))


@app.post("/api/facts/{fact_id}/approve")
def approve_fact(fact_id: int) -> dict:
    f = db.row("SELECT f.*, c.model FROM kb_fact_candidate f"
               " JOIN consultation c ON c.id = f.consultation_id WHERE f.id=%s", (fact_id,))
    if not f:
        raise HTTPException(404, "no such candidate")
    if f["status"] != "pending":
        raise HTTPException(409, f"already {f['status']}")

    # Re-check citations at approval time; the corpus may have changed since.
    unresolved = db.resolve_citations(f["rfc_refs"] or [])
    if unresolved:
        db.execute("UPDATE kb_fact_candidate SET unresolved_refs=%s, citations_ok=FALSE"
                   " WHERE id=%s", (unresolved, fact_id))
        raise HTTPException(409, "cannot approve: these citations do not resolve against "
                                 f"the local RFC corpus: {', '.join(unresolved)}")

    note = db.execute(
        "INSERT INTO kb_note (topic, note, rfc_refs, source) VALUES (%s,%s,%s,%s)"
        " RETURNING id",
        (f["topic"], f["fact"], f["rfc_refs"] or [], f"anthropic:{f['model']} (reviewed)"))
    db.execute("UPDATE kb_fact_candidate SET status='approved', reviewed_at=now(),"
               " kb_note_id=%s WHERE id=%s", (note["id"], fact_id))
    return {"id": fact_id, "status": "approved", "kb_note_id": note["id"]}


@app.post("/api/facts/{fact_id}/reject")
def reject_fact(fact_id: int) -> dict:
    updated = db.execute("UPDATE kb_fact_candidate SET status='rejected', reviewed_at=now()"
                         " WHERE id=%s AND status='pending' RETURNING id", (fact_id,))
    if not updated:
        raise HTTPException(404, "no such pending candidate")
    return {"id": fact_id, "status": "rejected"}


@app.get("/api/notes", response_class=PlainTextResponse)
def notes_plain() -> str:
    return "\n".join(f"[{n['topic']}] {n['note']}  ({', '.join(n['rfc_refs'] or [])})"
                     f"  — {n['source'] or 'curated'}"
                     for n in db.rows("SELECT topic, note, rfc_refs, source FROM kb_note"
                                      " ORDER BY id"))
