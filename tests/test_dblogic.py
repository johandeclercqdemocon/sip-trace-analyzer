"""The check logic stored in the knowledge base (analyzer/dblogic.py).

Each test reloads the catalog inside a transaction and rolls it back, so the
developer's knowledge base is left exactly as it was.
"""
from __future__ import annotations

import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "ingest"))

from analyzer import dblogic, model, readers  # noqa: E402
from analyzer.checks import Context, run_all  # noqa: E402
from tests import scenarios  # noqa: E402


@pytest.fixture
def cur():
    """A cursor on a freshly loaded catalog, rolled back afterwards."""
    import psycopg

    from analyzer.report import DSN
    try:
        conn = psycopg.connect(DSN, connect_timeout=5)
    except Exception as exc:                                    # noqa: BLE001
        pytest.skip(f"knowledge base unreachable ({type(exc).__name__}); start it with 'make up'")
    import load_protocol
    with conn.cursor() as c:
        try:
            c.execute("SELECT count(*) FROM rfc")
            if not c.fetchone()[0]:
                pytest.skip("knowledge base not loaded; run make load")
            load_protocol.load(c)
            yield c
        finally:
            conn.rollback()
            conn.close()


def _findings(run, ctx_type, path):
    trace = readers.read(path)
    calls, streams = model.build(trace)
    return [(f.check_id, f.detail, f.frames, f.call_id)
            for f in run(ctx_type(trace=trace, calls=calls, streams=streams))]


def test_code_modules_put_base_first():
    names = list(dblogic.code_modules())
    assert names[0] == "base"
    assert set(names) == {p.stem for p in dblogic.CHECKS_DIR.glob("*.py")} - {"__init__"}


def test_every_check_has_its_logic_stored(cur):
    cur.execute("SELECT count(*), count(logic_source), count(DISTINCT logic_module)"
                " FROM diagnostic_check")
    total, with_logic, modules = cur.fetchone()
    assert total == with_logic
    cur.execute("SELECT logic_source FROM diagnostic_check WHERE id = 'SIP-ACK-MISSING'")
    assert '@check("SIP-ACK-MISSING")' in cur.fetchone()[0]


def test_database_copy_gives_identical_findings(cur):
    """Every scenario: the database copy and the code agree finding for finding."""
    db = dblogic.load(cur)
    assert db.matches_code, db.describe()
    assert set(db.registry) == set(run_all.__globals__["REGISTRY"])
    for scenario in scenarios.ALL:
        path, _ = scenario()
        assert _findings(db.run_all, db.context, path) == _findings(run_all, Context, path), \
            scenario.__name__


def test_the_database_copy_is_what_runs(cur):
    """Change a check only in the database: the run follows it, and the change is reported."""
    # In the database only: SIP-ACK-MISSING now reports nothing; the original
    # function stays in the module under another name.
    cur.execute("UPDATE check_module SET source = replace(source, %s, %s) WHERE name = 'signalling'",
                ('@check("SIP-ACK-MISSING")\ndef ack_missing(',
                 '@check("SIP-ACK-MISSING")\ndef ack_missing(ctx):\n    return []\n\n\n'
                 'def _ack_missing_original('))
    db = dblogic.load(cur)
    assert db.differs == ["signalling"] and not db.matches_code
    assert "DIFFERS" in db.describe()
    path, _ = scenarios.missing_ack()
    on_disk = {f[0] for f in _findings(run_all, Context, path)}
    from_db = {f[0] for f in _findings(db.run_all, db.context, path)}
    assert on_disk - from_db == {"SIP-ACK-MISSING"}


def test_an_empty_logic_table_says_what_to_do(cur):
    cur.execute("TRUNCATE check_module")
    with pytest.raises(LookupError, match="make load"):
        dblogic.load(cur)
