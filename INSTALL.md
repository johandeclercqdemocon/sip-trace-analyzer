# Installing SIP Trace Analyzer

Follow the steps in order. Each one says what to type, what you should see, and what
to do if you see something else. If you get stuck anywhere, run:

```bash
make doctor
```

It checks Docker, the ports and the files, changes nothing, and tells you in plain
words what to fix.

---

## Step 1 — Install Docker

Docker is the only thing you need. You do **not** need Python, Postgres or Node.

| Your computer | What to install |
|---|---|
| macOS | Docker Desktop: `brew install --cask docker`, or download it from docker.com. Then open it once (`open -a Docker`) and wait until the whale icon in the menu bar stops moving. |
| Linux | Docker Engine **and** the Compose plugin, from docker.com or your distribution. Then run `sudo usermod -aG docker $USER`, **log out and log back in**. |
| Windows | Use WSL2 (Ubuntu) with Docker Desktop, and follow the Linux steps inside the Ubuntu terminal. |

Check it:

```bash
docker --version          # Docker version 24 or newer
docker compose version    # Docker Compose version v2.x
```

> **If `docker compose` says "not a docker command"**, you have the old
> `docker-compose`. Install the Compose plugin; the old one is not enough.
>
> **If you see "permission denied … docker.sock"** (Linux), you skipped the log out
> and log in after `usermod`. Do that, then try again.

You also need `make` and `git`. On macOS run `xcode-select --install` once; on Linux
they come with `sudo apt install make git` (or your distribution's equivalent).

---

## Step 2 — Get the code

```bash
git clone https://github.com/johandeclercqdemocon/sip-trace-analyzer.git
cd sip-trace-analyzer
```

Every command from here on is run **inside this `sip-trace-analyzer` folder**.

Check that the RFCs came with it:

```bash
ls rfc/*.txt | wc -l      # 303
```

> **Fewer than 303?** Some files were deleted. Restore them with
> `git checkout -- rfc/`.

---

## Step 3 — Start it

```bash
make setup
```

This does four things: creates your settings file `.env`, runs `make doctor`, builds
the three containers (database, API, web page), and waits until everything answers.

**The first time takes a few minutes** (Docker downloads and builds images). The
last line you should see is:

```
ready: http://localhost:8080
```

> **If it stops with "Fix the items marked FIX above"**, do what the FIX line says,
> then run `make setup` again.
>
> **If it says "the api did not become healthy within a minute"**, run `make logs`
> and read the last lines. On a very slow machine the first start can take longer:
> wait a minute and run `make doctor`.

---

## Step 4 — Check it works

Open **http://localhost:8080** in your browser. At the bottom of the sidebar you
should read:

```
137 checks · 11,096 RFC sections
```

> **"knowledge base unreachable" instead?** The database is still loading (about ten
> seconds on the first start). Refresh the page. Still there after a minute? `make logs`.

Now give it something to analyse. You need example captures with known problems;
this writes about thirty of them to `tests/data/`. It needs Python 3.11 or newer
(`python3 --version`), and it installs the developer extras the first time:

```bash
make samples
```

Drag **`tests/data/missing_ack.pcap`** onto the page. You should get three findings:
two critical (the 200 OK was never acknowledged, and no audio flowed) and one major
(the 200 OK was retransmitted). Each finding names the RFC sections behind it.

Done. Everything after this point is optional.

---

## Optional — the Consult button

Consult sends a summary of a trace's findings (never the capture itself) to
Anthropic's API and asks for an interpretation. It is the **only** feature that
uses the internet, and it needs an API key.

1. Open the file `.env` in this folder with any text editor.
2. Put your key after `ANTHROPIC_API_KEY=` on the first setting line, with no spaces:
   `ANTHROPIC_API_KEY=sk-ant-...`
3. Save the file, then run `make up`.

Leave the key empty to stay fully offline; everything else works the same.

---

## Optional — the command-line tools

`make samples` already installed them. They read the knowledge base from the running
database, so **`make up` must be running** first.

```bash
./.venv/bin/python analyze.py tests/data/missing_ack.pcap     # analyse a capture
./.venv/bin/python analyze.py capture.pcap --ladder           # plus the message ladder
./.venv/bin/python kb.py attr ice-ufrag                       # look up an SDP attribute
./.venv/bin/python kb.py code 488                             # what a response code means
./.venv/bin/python kb.py run SIP-ACK-MISSING tests/data/missing_ack.pcap   # one check, logic from the database
./.venv/bin/python analyze.py tests/data/missing_ack.pcap --from-db       # all checks, logic from the database
make test                                                     # the test suite: all passed
```

`analyze.py` exit codes, for scripts and CI:

| Exit code | Meaning |
|---|---|
| 0 | analysed; nothing critical or major |
| 1 | analysed; at least one critical or major finding |
| 2 | the file contains no SIP the analyser can read, or an unknown check id was given |
| 3 | the knowledge base is not reachable, or holds no check logic yet: run `make up` |

---

## Everyday use

| I want to… | Type |
|---|---|
| start it | `make up` |
| stop it (all data kept) | `make down` |
| check what is wrong | `make doctor` |
| see what it is doing | `make logs` (Ctrl+C to stop watching) |
| update to the latest version | `git pull` then `make up` |
| rebuild the knowledge base | `make load` |
| delete all traces and start clean | `make reset` |
| list every command | `make help` |

**After `git pull`, always run `make up`.** It rebuilds what changed; if the update
brought new RFCs, the knowledge base reloads itself on start (about ten seconds).

> **`git pull` says "There is no tracking information for the current branch"?**
> Run this once: `git branch --set-upstream-to=origin/main main`, then `git pull` again.

---

## Settings

All settings live in `.env` (created from `.env.example` by `make setup`). After
changing one, run `make up`.

| Setting | Default | What it does |
|---|---|---|
| `SIPTRACE_WEB_PORT` | `8080` | Port of the web page. Change it if 8080 is taken. |
| `SIPTRACE_WEB_BIND` | `127.0.0.1` | Who can open the web page. See *Who can reach it* below. |
| `SIPTRACE_DB_PORT` | `55432` | Port of the database on this computer. |
| `SIPTRACE_MAX_UPLOAD_MB` | `200` | Largest capture you can upload, in MB. |
| `ANTHROPIC_API_KEY` | *(empty)* | Turns on the Consult button. |
| `SIPTRACE_CONSULT_MODEL` | `claude-opus-5` | Model Consult uses. |
| `SIPTRACE_CONSULT_EFFORT` | `medium` | `low`, `medium`, `high`, `xhigh` or `max`. |
| `SIPTRACE_CONSULT_MAX_TOKENS` | `16000` | Longest answer a consult may return. |

The command-line tools read `SIPTRACE_DB_PORT` from `.env` themselves. To point them
at a different database altogether, set `SIPTRACE_DSN`.

Every configuration file in the project, what it controls and whether to touch it:
**[docs/configuration.md](docs/configuration.md)**.

---

## Who can reach it

By default **only this computer** can open the web page and the database. That is
deliberate: there is no login, and uploaded captures are usually customer data.

To let colleagues on your network open the web page, set `SIPTRACE_WEB_BIND=0.0.0.0`
in `.env` and run `make up`. Do this only on a network you trust: anyone who can
reach the port can read every uploaded trace. The database stays on this computer
whatever you set.

---

## What uses the network

| Action | Leaves the machine |
|---|---|
| Install, start, build the knowledge base | **Nothing** (after Docker downloaded its images) |
| Upload, analyse, ladder, export, knowledge-base queries | **Nothing** |
| `make corpus` | Downloads RFCs and IANA registries, only when you run it |
| **Consult** | One request to the Anthropic API per click, after a confirmation |

A consult sends the diagnostic catalog, the knowledge-base notes, and this trace's
findings and call summaries. **It does not send the capture file, message bodies, or
any other trace.** The confirmation panel shows what will be sent and a cost estimate
first; preparing it makes no network request at all. What the model answers is held
for your review and reaches the knowledge base only when you approve it and its RFC
citations check out.

---

## Where the data lives

In two Docker volumes, not in the containers, so stopping, rebuilding and rebooting
keep everything:

| Volume | Holds |
|---|---|
| `sip-trace-analyzer_siptrace-pgdata` | the knowledge base, analysed traces, consults, your reviewed notes |
| `sip-trace-analyzer_siptrace-uploads` | the uploaded capture files |

`make reset` deletes both and starts clean. The knowledge base rebuilds itself from
the files in the repository; **uploaded traces, consults and reviewed notes are gone
for good.**

---

## Troubleshooting

Start with `make doctor`. If that says "Nothing to fix", find your symptom here.

| You see | Do this |
|---|---|
| `make: command not found` | macOS: `xcode-select --install`. Linux: `sudo apt install make`. |
| `permission denied … docker.sock` | Linux: `sudo usermod -aG docker $USER`, log out, log in. |
| `Cannot connect to the Docker daemon` | Start Docker Desktop (macOS) or `sudo systemctl start docker` (Linux). |
| `port is already allocated` / `address already in use` | Another program uses the port. Set `SIPTRACE_WEB_PORT` (or `SIPTRACE_DB_PORT`) to a free one in `.env`, then `make up`. `make doctor` says which. |
| The page does not open at all | Is it running? `make ps`. Using another port? Open `http://localhost:<your port>`. |
| A colleague cannot open the page | By design: see *Who can reach it*. |
| Sidebar: "knowledge base unreachable" | Wait ten seconds and refresh. Still there: `make logs`. |
| Upload: "file exceeds 200 MB" or "413 Request Entity Too Large" | Raise `SIPTRACE_MAX_UPLOAD_MB` in `.env`, then `make up`. |
| Upload: "could not analyse that file" or "no SIP messages found" | The file holds no SIP the analyser can read. SIP over TLS cannot be read without decryption keys. Check a pcap with `tshark -r file.pcap -Y sip \| head`. |
| CLI: "The knowledge base is not reachable" | The tools need the running database: `make up`. |
| CLI: `./.venv/bin/python: No such file` | Run `make dev` (or `make samples`) once. |
| A finding says a value is not in the IANA registry, but you know the device sends it on purpose | It is a vendor extension. Either fix the configuration, or add it to the vendor list: see CONTRIBUTING.md, *Registry checks and vendor values*. |
| Consult button greyed out | No key in `.env`, or you did not run `make up` after adding it. |
| Consult fails with 502 | `make logs` shows Anthropic's actual error. |
| Apple Silicon: "image platform mismatch" | A stale image: `docker compose build --no-cache`, then `make up`. |
| Anything else | `make logs`, and look at the last 20 lines. |

---

## Uninstalling

```bash
docker compose down -v --rmi local    # containers, data volumes and built images
cd .. && rm -rf sip-trace-analyzer
```

---

## For developers

`make dev` creates `.venv` with the test suite, linters and loaders. `make test` and
`make lint` must pass before a change goes in. How the code is organised and the rules
that keep findings honest are in [CONTRIBUTING.md](CONTRIBUTING.md).

For live reloading of the web page, run the frontend outside Docker against the
containerised API:

```bash
cd web && npm install && npm run dev      # http://localhost:5173
```

`web/vite.config.ts` sends `/api` to `localhost:8000`, so also publish the API port by
adding `ports: ["127.0.0.1:8000:8000"]` to the `api` service in `docker-compose.yml`.
