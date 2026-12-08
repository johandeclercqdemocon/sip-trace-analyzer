"""Run the checks from the copy of their code stored in the knowledge base.

The Python files in analyzer/checks/ are the master. Every knowledge-base load
(ingest/load_protocol.py) stores each module's source and SHA-256 in check_module,
and each check's function, line and source in diagnostic_check. This module rebuilds
those modules from the database into a package of their own, so the analysis can run
on exactly what the database holds:

    ./.venv/bin/python analyze.py capture.pcap --from-db
    ./.venv/bin/python kb.py run SIP-ACK-MISSING capture.pcap

Only the checks come from the database. Reading the trace and rebuilding calls
(readers, model, message, sdp, registry) is not check logic and runs from the code.
"""
from __future__ import annotations

import hashlib
import pathlib
import sys
import types
from dataclasses import dataclass, field

CHECKS_DIR = pathlib.Path(__file__).parent / "checks"
PACKAGE = "analyzer._dbchecks"           # where the database copy is rebuilt


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def code_modules() -> dict[str, str]:
    """The check modules on disk: name -> source. base first, then alphabetical."""
    names = sorted(p.stem for p in CHECKS_DIR.glob("*.py") if p.stem != "__init__")
    names.remove("base")
    return {name: (CHECKS_DIR / f"{name}.py").read_text(encoding="utf-8")
            for name in ["base", *names]}


@dataclass
class DbChecks:
    """The checks as the database holds them, ready to run."""
    registry: dict                                   # check id -> function
    run_all: object                                  # base.run_all of the database copy
    context: type                                    # base.Context of the database copy
    differs: list[str] = field(default_factory=list)   # modules whose code changed since load
    missing: list[str] = field(default_factory=list)   # on disk, not in the database
    extra: list[str] = field(default_factory=list)     # in the database, no longer on disk

    @property
    def matches_code(self) -> bool:
        return not (self.differs or self.missing or self.extra)

    def describe(self) -> str:
        if self.matches_code:
            return f"check logic: database copy ({len(self.registry)} checks, identical to the code)"
        parts = []
        if self.differs:
            parts.append(f"changed since the last load: {', '.join(self.differs)}")
        if self.missing:
            parts.append(f"not in the database: {', '.join(self.missing)}")
        if self.extra:
            parts.append(f"no longer in the code: {', '.join(self.extra)}")
        return ("check logic: database copy, which DIFFERS from the code ("
                + "; ".join(parts) + "). Run make load (or make up) to refresh it.")


def load(cur) -> DbChecks:
    """Rebuild the check modules from check_module and register their checks."""
    cur.execute("SELECT name, source, sha256 FROM check_module")
    stored = {name: (source, digest) for name, source, digest in cur.fetchall()}
    if "base" not in stored:
        raise LookupError("the database holds no check logic yet; run make load (or make up)")
    disk = code_modules()

    # A fresh package each time, so a second load never mixes with the first.
    for name in [n for n in sys.modules if n == PACKAGE or n.startswith(PACKAGE + ".")]:
        del sys.modules[name]
    package = types.ModuleType(PACKAGE)
    package.__path__ = []                            # a package, so relative imports resolve
    package.__package__ = PACKAGE
    sys.modules[PACKAGE] = package

    order = ["base", *sorted(n for n in stored if n != "base")]
    for name in order:
        source, _ = stored[name]
        module = types.ModuleType(f"{PACKAGE}.{name}")
        module.__package__ = PACKAGE
        module.__file__ = f"<database: analyzer/checks/{name}.py>"
        sys.modules[module.__name__] = module
        setattr(package, name, module)
        exec(compile(source, module.__file__, "exec"), module.__dict__)  # noqa: S102

    base = sys.modules[f"{PACKAGE}.base"]
    return DbChecks(
        registry=base.REGISTRY, run_all=base.run_all, context=base.Context,
        # Hash what will actually run, not the stored hash: an edit made in the
        # database without updating sha256 must still show.
        differs=sorted(n for n in stored if n in disk and sha256(disk[n]) != sha256(stored[n][0])),
        missing=sorted(set(disk) - set(stored)),
        extra=sorted(set(stored) - set(disk)),
    )
