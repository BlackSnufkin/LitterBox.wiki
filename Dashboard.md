# Dashboard

The `/` page is the operator landing screen — at-a-glance health, scanner inventory, and EDR-fleet status. Everything is async-loaded by the page's JS so the initial render is instant and the live data fills in.

---

## What it shows

```
┌──────────────────────────────────────────────────────────────────────┐
│  LitterBox v5.0.0                                          [Cleanup] │
│  Sandbox status / fleet posture / quick links                        │
├──────────────────────────────────────────────────────────────────────┤
│  ┌─ Sandbox health ──────────┐   ┌─ Local scanners ────────────┐    │
│  │ Upload folder       OK    │   │ Static     yara, checkplz,  │    │
│  │ Result folder       OK    │   │            stringnalyzer    │    │
│  │ Doppelganger DB     OK    │   │ Dynamic    yara, pe-sieve,  │    │
│  │ HolyGrail tool      OK    │   │            moneta, patriot, │    │
│  │                           │   │            hsb, rededr,     │    │
│  │  Issues: 0                │   │            hollows-hunter   │    │
│  └───────────────────────────┘   │ HolyGrail  enabled, found   │    │
│                                  └─────────────────────────────┘    │
│                                                                      │
│  ┌─ EDR fleet ──────────────────────────────────────────────────┐    │
│  │  elastic   ✓ agent reachable · ✓ Elastic stack · DESKTOP-... │    │
│  │  fibratus  ✓ agent reachable · ✓ Fibratus installed · ...    │    │
│  └───────────────────────────────────────────────────────────────┘    │
│                                                                      │
│  ┌─ Recent samples (last 10) ──────────────────────────────────┐    │
│  │  hash  ·  filename  ·  type  ·  detection score · profiles  │    │
│  └─────────────────────────────────────────────────────────────┘    │
└──────────────────────────────────────────────────────────────────────┘
```

---

## Data sources

The dashboard JS makes three async calls in parallel on load:

| Endpoint | Card | Refresh |
|---|---|---|
| `GET /health` | Sandbox health | once on load |
| `GET /api/system/scanners` | Local scanners | once on load |
| `GET /api/edr/agents/status` | EDR fleet | every 30s |
| `GET /files` | Recent samples | every 60s |

Polling pauses when the tab is hidden (`document.visibilityState === 'hidden'`) and resumes — with one immediate refresh — when it becomes visible again.

---

## Sandbox health card

Backed by `/health`. Returns `{status, issues, configuration: {...}}`. Top-level status is `ok` (no issues) or `degraded` (one or more configuration problems — missing tool path, unwritable upload folder, etc.).

Issues are listed verbatim. The most common ones:

- **`Tool path is missing for X`** — config has `enabled: true` but no `tool_path`. Either point it at the binary or set `enabled: false`.
- **`Configured tool not found: <path>`** — path is set but file doesn't exist. Often a path-with-backslashes-on-different-machines issue.
- **`Upload folder does not exist`** — usually means LitterBox booted but `Uploads/` wasn't created. Restart should fix.

---

## Local scanners card

Backed by `/api/system/scanners`. Per-scanner row with:

| Field | Meaning |
|---|---|
| `enabled` | `enabled: true` in config? |
| `tool_path` | Absolute path from config |
| `exists` | Does the file actually exist? |
| `status` | `ok` (enabled + exists), `missing` (enabled + no file), `disabled` (not enabled) |

The dashboard groups by `static` / `dynamic` / `holygrail` and color-codes:
- green dot → `ok`
- red dot → `missing` (enabled but binary not on disk — needs attention)
- gray dot → `disabled` (deliberately off)

---

## EDR fleet card

Backed by `/api/edr/agents/status`. For each registered profile (one YAML under `Config/edr_profiles/`) it shows:

- **Profile name + display name** (from the YAML)
- **Kind** — `elastic` or `fibratus`
- **Whiskers reachable** — `GET /api/info` succeeded
- **Backend reachable** — for `kind: elastic`, the Elastic cluster `_cluster/health`; for `kind: fibratus`, Fibratus presence flag from `/api/info`'s `telemetry_sources`
- **Hostname / agent version** — self-reported by `/api/info`
- **Lock state** — `free` / `in_use` (from `/api/lock/status`)

The probe is server-side cached with a 30s TTL and continuously pre-warmed by a background poller in [`app/services/edr_health.py`](https://github.com/BlackSnufkin/LitterBox/blob/main/app/services/edr_health.py). Steady-state dashboard fetches return instantly from cache. First request after boot waits one probe cycle.

`?refresh=1` on the endpoint forces a synchronous re-probe (debug aid).

---

## Recent samples card

Backed by `/files`. Lists every analysis result on disk: hash, original filename, file type, detection score, and which EDR profiles ran against it.

The `_summary_cache.json` (mtime-validated, written by [`app/services/summary_cache.py`](https://github.com/BlackSnufkin/LitterBox/blob/main/app/services/summary_cache.py)) keeps this card under 100 ms even with hundreds of saved samples. The cache regenerates per-sample only when its result-folder mtime changes; otherwise it's served from the JSON cache without re-walking the analyzer outputs.

---

## See also

- **[[Application Architecture]]** — full backend / frontend layout
- **[[HTTP API Reference]]** — every endpoint the dashboard calls
- **[[All in One Pipeline]]** — the `/analyze/all/<target>` page that runs everything in parallel
