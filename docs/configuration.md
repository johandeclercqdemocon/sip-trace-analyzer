# Configuration reference

**The one rule:** change settings in **`.env`**, then run **`make up`**. You should
almost never need to edit any other file. This page lists every configuration file
anyway: what it controls, whether you should touch it, and what to run afterwards.

---

## Which file does what

| File | Controls | Edit it? | After editing |
|---|---|---|---|
| **`.env`** | your settings: ports, who can connect, upload size, Consult | **yes, this is the one** | `make up` |
| `.env.example` | the template `.env` is copied from, with every setting explained | no (only to add a new setting for everyone) | — |
| `docker-compose.yml` | the three containers, their ports, volumes and which settings reach which container | rarely | `make up` |
| `web/nginx.conf` | the web server: serving the page, passing `/api` to the API, upload limit | rarely | `make up` |
| `api/Dockerfile`, `web/Dockerfile` | how the container images are built | developers | `make up` |
| `.dockerignore` | files kept out of the images | developers | `make up` |
| `Makefile` | the `make` commands | developers | — |
| `pyproject.toml` | linter (`make lint`) and test runner (`make test`) settings | developers | — |
| `api/requirements.txt` | Python packages inside the API container | developers | `make up` |
| `requirements-dev.txt` | Python packages for the command-line tools and tests | developers | `rm -rf .venv && make dev` |
| `web/package.json`, `web/vite.config.ts`, `web/tsconfig.json` | the web page's build | developers | `make up` |
| `.gitignore` | what git never commits (secrets, captures) | rarely | — |

What the analyser knows, and how strict it is, is also configuration, kept in code
under version control. See *Knowledge and checks* below.

---

## `.env`: your settings

Created from `.env.example` by `make setup`. Plain `NAME=value` lines: no quotes, no
spaces around `=`. A line that is missing **or empty** means the default.

| Setting | Default | What it does |
|---|---|---|
| `SIPTRACE_WEB_PORT` | `8080` | Port of the web page: `http://localhost:8080`. Change it if another program uses 8080. |
| `SIPTRACE_WEB_BIND` | `127.0.0.1` | Who can open the web page. `127.0.0.1`: only this computer. `0.0.0.0`: anyone who can reach it. There is no login and traces are customer data, so only open it on a network you trust. |
| `SIPTRACE_DB_PORT` | `55432` | Port of the database on this computer. The database is never reachable from the network, whatever you set. |
| `SIPTRACE_MAX_UPLOAD_MB` | `200` | Largest capture you can upload, in MB. One setting covers both the web server and the API. |
| `ANTHROPIC_API_KEY` | *(empty)* | Turns on the Consult button. Empty = fully offline. |
| `SIPTRACE_CONSULT_MODEL` | `claude-opus-5` | Model a consult uses. |
| `SIPTRACE_CONSULT_EFFORT` | `medium` | How hard the model thinks: `low`, `medium`, `high`, `xhigh`, `max`. Higher costs more. |
| `SIPTRACE_CONSULT_MAX_TOKENS` | `16000` | Longest answer a consult may return. |

`.env` is never committed (`.gitignore`) and never copied into an image
(`.dockerignore`). The containers receive its values as environment variables
through `docker-compose.yml`.

### Settings the code reads but you do not set in `.env`

| Variable | Set by | Meaning |
|---|---|---|
| `SIPTRACE_DSN` | `docker-compose.yml` for the API; you, for the command-line tools | Database address. The CLI tools default to `localhost` on `SIPTRACE_DB_PORT` (read from `.env`), so you only set this to use a different database entirely. |
| `SIPTRACE_UPLOADS` | `docker-compose.yml` | Where uploaded files are stored inside the API container (`/data/uploads`, a volume). |

---

## `docker-compose.yml`

| Container | Built from | Reachable at | Data |
|---|---|---|---|
| `siptrace-db` | `postgres:17-alpine` | `127.0.0.1:${SIPTRACE_DB_PORT}`, this computer only | volume `siptrace-pgdata` |
| `siptrace-api` | `api/Dockerfile` | only from the other containers (port 8000) | volume `siptrace-uploads` |
| `siptrace-web` | `web/Dockerfile` | `${SIPTRACE_WEB_BIND}:${SIPTRACE_WEB_PORT}` | — |

Things to know before you change it:

- **Container names are used elsewhere.** `make up`, `make shell-db` and `make doctor`
  refer to `siptrace-api`, `siptrace-db` and `siptrace-web`. Renaming one breaks them.
- **The database password is fixed on first start.** Postgres reads `POSTGRES_PASSWORD`
  only when its volume is empty. Changing it later makes the API unable to connect
  until you `make reset`, which deletes all traces. It is safe to leave it as it is:
  the database only listens on this computer.
- **Settings reach a container only if listed here.** `${NAME:-default}` takes the
  value from `.env`. A new setting the code reads must be added to the container's
  `environment:` block, or `.env` has no effect.
- **Health checks** decide when `make up` reports ready: the database answers
  `pg_isready`, and the API answers `/api/health` (it gets 60 seconds to load the
  knowledge base on first start).

---

## `web/nginx.conf`

nginx serves the built page and forwards every `/api/` request to the API container.
It is a **template**: when the container starts, the nginx image replaces `${NAME}`
placeholders with environment variables (that is how `SIPTRACE_MAX_UPLOAD_MB` sets
`client_max_body_size`). nginx's own variables, which are lower-case (`$uri`,
`$host`), are left alone.

| Setting in the file | Why it is there |
|---|---|
| `client_max_body_size ${SIPTRACE_MAX_UPLOAD_MB}m` | upload limit; set it in `.env` |
| `try_files $uri $uri/ /index.html` | the page is a single-page app: any path loads it |
| `proxy_read_timeout 600s` | a consult waits for the Anthropic API; do not cut it off |

---

## `api/Dockerfile` and `web/Dockerfile`

- **API:** Python 3.12, packages from `api/requirements.txt`, then the analyser, the
  API, the database files, the loaders, **and the RFC corpus and registries** (`rfc/`,
  `iana/`), so the knowledge base builds offline. It runs as an unprivileged user
  (uid 10001). Because the corpus is in the image, an update that brings new RFCs
  needs `make up` to rebuild it, after which the knowledge base reloads itself.
- **Web:** Node 22 builds the page (`npm run build`), then only the result is copied
  into a small nginx image, together with `nginx.conf` as a template.

---

## `.dockerignore` and `.gitignore`

- **`.env` is in both:** your API key is never committed and never built into an image.
- **Captures are ignored by git** (`*.pcap`, `*.pcapng`, `*.cap`, `tests/data/`,
  `trace_format_examples/`): traces are customer data. The test captures are
  synthetic and generated on demand (`make samples`).
- **`rfc/` and `iana/` are committed on purpose**, so a fresh clone works offline.

---

## `Makefile`

Reads `.env` (only to know `SIPTRACE_WEB_PORT` for the URL it prints). `make help`
lists every target:

| Target | Does |
|---|---|
| `setup` | first run: creates `.env`, runs `doctor`, then `up` |
| `doctor` | checks Docker, ports, files and the running service; changes nothing |
| `up` | builds and starts the containers, waits until healthy; also applies updates |
| `down` | stops the containers, keeps all data |
| `logs` | follows the API's log |
| `ps` | shows the containers' status |
| `load` | rebuilds the knowledge base inside the API container |
| `reset` | deletes the volumes (all traces) and starts again |
| `shell-db` | opens `psql` on the database |
| `dev` | creates `.venv` with the command-line tools and the test suite |
| `samples` | writes the example captures to `tests/data/` |
| `test`, `lint`, `fmt` | test suite, style and type checks, automatic style fixes |
| `corpus` | downloads the RFCs and registries again (needs internet) |
| `clean` | removes caches and the generated test captures |

---

## `pyproject.toml`, `requirements-dev.txt`, `api/requirements.txt`

- `pyproject.toml` holds tool settings only: ruff (line length 95, rule sets E, F, W,
  I, UP, B, C4, SIM) and pytest (tests in `tests/`).
- Package versions are pinned. To upgrade one, change the version in **both**
  requirements files where it appears (psycopg and scapy are in both), then
  `make up` and `rm -rf .venv && make dev`, then `make test`.

---

## `web/package.json`, `web/vite.config.ts`, `web/tsconfig.json`

Only matter when you work on the web page itself. `npm run build` type-checks with
TypeScript in strict mode, then bundles with Vite. `vite.config.ts` is used only by
`npm run dev` (a live-reloading page on port 5173); its `/api` proxy needs the API
port published, as INSTALL.md explains under *For developers*.

---

## Knowledge and checks

What the analyser knows and how strict it is lives in code, so every change is
reviewed and tested. After any change here: `make test`, then `make up` (the
containers carry their own copy), and `make load` for the knowledge-base files.

| What | Where | Notes |
|---|---|---|
| Which RFCs are in the corpus | `ingest/corpus.py` **and** `scripts/fetch-corpus.sh` | must list the same RFCs; a test checks it. Then `make corpus` and `make load`. See CONTRIBUTING.md, *Adding an RFC*. |
| IANA registries | `iana/*.xml`, `iana/*.csv` | refreshed by `make corpus`; read by the checks directly and by the loader. |
| The check catalog and notes | `ingest/curated.py` | titles, severities, causes, fixes, citations. Every citation must resolve (`make load` prints `0 unresolved citation(s)`). |
| The check logic | `analyzer/checks/*.py` | the master. `make load` (and `make up`, when it changed) copies it into `check_module` and `diagnostic_check`; `kb.py run` and `analyze.py --from-db` run that copy. Never edit the copy. |
| Vendor values the registry checks accept | `VENDOR` in `analyzer/registry.py` | each needs a note in `curated.py`; a test checks it. |
| Registry corrections | `USAGE_OVERRIDES` in `analyzer/registry.py` | where an RFC allows a level the IANA entry has not caught up with. |
| Database structure | `db/schema.sql` + `db/migrations/` | never edit an applied migration; add a new numbered one. Applied at start-up. |

### Thresholds

These numbers decide when a finding is raised. Most come straight from an RFC; change
them only knowing that the findings then differ from what the cited sections say.

| Constant | Value | File | Used for |
|---|---|---|---|
| `T1`, `T2`, `T4` | 0.5 s, 4 s, 5 s | `analyzer/checks/base.py` | SIP timers (RFC 3261 Table 4); Timers B, F, H are 64 × T1 |
| `TIMER_C` | 180 s | `analyzer/checks/base.py` | proxy INVITE timeout |
| `MTU_THRESHOLD` | 1300 bytes | `analyzer/checks/base.py` | `SIP-UDP-OVERSIZE` (RFC 3261 §18.1.1) |
| `LOSS_THRESHOLD` | 0.5 % | `analyzer/checks/media.py` | `RTP-SEQUENCE-GAP`, `MEDIA-REPORTED-LOSS` |
| `JITTER_THRESHOLD_MS` | 30 ms | `analyzer/checks/media.py` | `RTP-JITTER-HIGH`, `MEDIA-REPORTED-JITTER` |
| `MOS_THRESHOLD` | 3.6 | `analyzer/checks/media.py` | `MEDIA-REPORTED-MOS-LOW` |
| `TRUNCATION_GUARD` | 2 s | `analyzer/checks/dialogs.py` | an expected message is not reported missing when the capture ends less than this after the event |
| `FRESHNESS` | 60 s | `analyzer/checks/identity.py` | `SIP-IDENTITY-STALE` (RFC 8224 §6.2) |
