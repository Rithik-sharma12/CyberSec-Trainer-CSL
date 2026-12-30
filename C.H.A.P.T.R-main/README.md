# C.H.A.P.T.R

**Chain Heuristics, Attack Prediction & Telemetry Reconstruction**

Local cybersecurity telemetry correlation, Kill Chain analysis, and incident response workbench. It ingests raw Nginx/Apache access logs, Linux `auth.log` syslog entries, and Suricata `eve.json` events, normalizes timestamps to UTC, deduplicates lines with SHA-256 hashing, groups activity by source IP, forecasts likely next attack stages, and generates containment rules.

The application starts strictly empty (`0` events, `0` hosts) with no bundled mock data loaded at runtime. All dashboards, scores, clusters, narratives, predictions, and defense snippets are computed dynamically from uploaded files or pasted log lines.

## Features

- **Multi-Format Ingestion & Staged Upload Queue**
  - Auto-detects format per line across Nginx/Apache Combined/Common `access.log`, Linux SSH/`sudo` `auth.log`, and Suricata `eve.json` (ignoring `stats` records while preserving `flow_id` and `alert.signature_id`).
  - Stages up to 10 `.log`, `.json`, or `.txt` files (10 MB max per file) in a queue before running analysis on demand.
  - Supports pasting mixed raw lines directly through the UI.
  - Converts timezone offsets (for example `+0530`) to UTC ISO-8601 and skips duplicate records using deterministic 16-character SHA-256 event IDs.

- **Correlation, Risk Scoring & MITRE ATT&CK Tagging**
  - Groups events by validated IPv4/IPv6 source address and sorts chronologically in UTC.
  - Tags events across Kill Chain stages (`S0_BENIGN`, `S1_RECON`, `S2_WEB_EXPLOIT`, `S3_AUTH_ATTACK`, `S4_COMPROMISE`) with MITRE IDs (`T1595`, `T1190`, `T1110`, `T1078`, `T1548`, `T1071`).
  - Calculates host risk scores deterministically:
    ```text
    risk_score = min(100, (max_severity * 5) + (unique_attack_stages * 12) + min(20, floor(event_count / 3)))
    ```
  - Maps scores to `LOW` (0–25), `MEDIUM` (26–50), `HIGH` (51–75), and `CRITICAL` (76–100).

- **Incident Narrative & Multi-Step Next-Move Prediction**
  - Produces plain-English incident summaries tied to observed timestamps, sources, stages, and MITRE techniques.
  - Uses a deterministic transition engine to predict the immediate next stage, confidence, window, rationale, and defensive action.
  - Projects a multi-step **Predicted Next Chain of Events** roadmap from the host's current highest observed stage.

- **Interactive "What-If" Simulation**
  - Appends 1–2 synthesized follow-up events matching the host's predicted next stage (`[SIMULATED]` badge and dashed styling in the timeline).
  - Re-runs correlation, risk scoring, and prediction immediately in place with a before/after delta panel and one-click jump to simulated timeline entries.
  - Reverts cleanly per IP back to raw telemetry via **Remove Simulated**.

- **Cross-IP Campaign Clustering**
  - Automatically groups 2 or more distinct source IPs sharing:
    - identical scanner User-Agents (`sqlmap`, `nikto`, `gobuster`, `wpscan`, `dirb`, `nmap`, `ffuf`, `wfuzz`, `masscan`, `nuclei`, `hydra`),
    - identical rare exploit endpoints or payload patterns (`/.env`, `/backup.zip`, `../etc/passwd`, `UNION SELECT`, `<script`, `/api/users/{id}`, etc.), or
    - identical Suricata `alert.signature_id` values.
  - Clicking a campaign selects all linked hosts and opens the combined **Multi-Host Comparison** matrix and merged UTC timeline.

- **Auto-Firewall & Defense Rule Generator**
  - Generates copy-ready containment snippets derived from the selected host's IP, highest-severity signature, URI pattern, and User-Agent:
    - `iptables` / `ip6tables` and `ufw` drop commands
    - Nginx `deny` block (with optional rate-limit directives when `S1_RECON` or `S3_AUTH_ATTACK` is observed)
    - Suricata alert rule with deterministic SID (`9000001+`)

- **Custom Signature Studio & Offline Plain-English Rule Builder**
  - Create, toggle, and delete custom detection rules (`pattern`, `stage`, `mitre_id`, `severity`, `label`) that immediately re-evaluate every stored raw log line in memory without double-counting duplicates.
  - Includes a local, deterministic **Describe Rule in Plain English** parser that extracts quoted terms, paths, trigger phrases, Kill Chain stage, MITRE ID (including `T1548` for `sudo`), and severity (`1–10` or `low`/`medium`/`high`/`critical`) into the form before saving. No external LLM API key is required.

- **Multi-Select Investigation & Printable Reports**
  - Multi-select hosts in the IP Queue for cross-host comparison, risk levels (`Crit`/`High`/`Med`/`Low`), Kill Chain stages (`S1`–`S4`), log sources (`access`/`auth`/`suricata`), and timeline rows for bulk raw-log copy.
  - Exports standalone printable HTML reports for single hosts or selected batches (up to 50 IPs).

## Tech Stack

- **Runtime:** Node.js, Express 4, TypeScript
- **Frontend:** React 19, Vite 8, Tailwind CSS v4, `lucide-react`
- **File Uploads:** `multer` (in-memory storage, 10 MB/file limit)
- **State:** In-memory server store (empty on startup; resettable via UI or `POST /api/reset`)

## Project Structure

```text
.
├── server.ts                      # Express API server and Vite dev/static host (port 3000)
├── shared/
│   └── types.ts                   # Shared TypeScript interfaces for events, chains, campaigns, rules
├── server/
│   ├── parsers.ts                 # Per-line auto-detecting parsers, UTC normalization, SHA-256 IDs
│   ├── correlator.ts              # IP grouping, risk scoring, KPI aggregation
│   ├── predictor.ts               # Transition predictor, multi-step forecast, narrative builder
│   ├── defense.ts                 # Firewall rules, next-move simulator, campaign clustering, rule validation
│   └── reportTemplate.ts          # HTML-escaped printable single/batch report templates
├── src/
│   ├── App.tsx                    # Main 3-pane SOC workspace and state orchestration
│   ├── index.css                  # Tailwind v4 theme and liquid-glass surface styles
│   ├── utils/
│   │   └── nlRuleParser.ts        # Local plain-English to rule regex parser
│   └── components/
│       ├── TopBar.tsx             # KPI counters and Upload / Paste / Custom Rules / Clear controls
│       ├── IpQueueSidebar.tsx     # Search, multi-select risk filter, Coordinated Campaigns, IP list
│       ├── StageProgressStrip.tsx # Multi-select Kill Chain stage filter bar
│       ├── EventTimeline.tsx      # Chronological timeline with bulk copy, raw expand, [SIMULATED] tags
│       ├── UploadQueueModal.tsx   # Staged multi-file upload queue modal
│       ├── IngestModal.tsx        # Raw log paste modal
│       ├── CustomRulesModal.tsx   # Manual + plain-English custom signature studio
│       ├── FirewallModal.tsx      # Auto-generated iptables/ufw, Nginx, and Suricata snippets
│       ├── ReportModal.tsx        # Sandboxed printable HTML report preview and download
│       └── GlassTiltCard.tsx      # Subtle pointer-tracked 3D card wrapper
└── sample_logs/
    ├── access.log                 # Manual-upload test file (+0530 TZ, XSS/SQLi/traversal samples)
    ├── auth.log                   # Manual-upload test file (SSH brute force, sudo escalation)
    └── eve.json                   # Manual-upload test file (Suricata stats + alerts + flow_id)
```

## Getting Started

### Prerequisites

- Node.js 20+ (or Bun)

### Install & Run

```bash
npm install
npm run dev
```

The server starts on `http://localhost:3000` in an empty state.

To test immediately, open **Upload Logs** in the UI and drop the three files from `sample_logs/` (`access.log`, `auth.log`, `eve.json`) into the queue, then click **Analyze All**.

### Scripts

| Command | Description |
| --- | --- |
| `npm run dev` | Start Express + Vite development server via `tsx server.ts` |
| `npm run build` | Build production frontend assets into `dist/` and compile server to `server.js` |
| `npm start` | Start production server (`node server.js`, honors `PORT` env var, defaults to `3000`) |
| `npm run lint` | Run TypeScript type check (`tsc --noEmit`) |

## REST API

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/chains` | List summarized chains, coordinated campaigns, KPIs, simulated count, and active rule count |
| `GET` | `/api/chains/:ip` | Fetch full correlated chain, events, narrative, and prediction for one IP |
| `POST` | `/api/ingest/upload` | Upload up to 10 `.log`/`.json`/`.txt` files (multipart field `files` or `file`, 10 MB/file max) |
| `POST` | `/api/ingest/paste` | Ingest raw mixed log lines via JSON `{ "raw_text": "..." }` (10 MB max) |
| `POST` | `/api/reset` | Clear all loaded telemetry, simulated events, and session counters |
| `GET` | `/api/firewall/:ip` | Generate `iptables`/`ufw`, Nginx, and Suricata rules for the specified IP |
| `POST` | `/api/chains/:ip/simulate` | Append simulated next-move events and return before/after risk and stage delta |
| `DELETE` | `/api/chains/:ip/simulate` | Remove simulated events for one IP and revert to raw telemetry |
| `GET` | `/api/rules` | List all custom detection rules |
| `POST` | `/api/rules` | Validate and add a custom rule, then re-evaluate all stored raw log lines |
| `PATCH` | `/api/rules/:id` | Update or toggle a custom rule and re-evaluate all stored raw log lines |
| `DELETE` | `/api/rules/:id` | Delete a custom rule and re-evaluate all stored raw log lines |
| `GET` | `/api/report/:ip` | Render printable HTML incident report for one IP |
| `GET` | `/api/report-batch?ips=...` | Render combined printable HTML report for 1–50 comma-separated IPs |

## Security Controls

- **XSS prevention:** Report endpoints escape all log fields, signatures, raw payloads, and custom rule labels with HTML entity escaping and enforce `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'` plus `X-Content-Type-Options: nosniff`. React renders untrusted telemetry strictly as text.
- **Upload restrictions:** `multer.memoryStorage()` enforces a 10 MB per-file limit, max 10 files per request, and an extension allowlist (`.log`, `.json`, `.txt`).
- **Input & regex validation:** All IP parameters are validated against strict IPv4/IPv6 checks. Custom rule regexes are length-bounded, syntax-checked, and screened against nested quantifiers.
- **Rule generation sanitization:** Suricata rule `msg` and `content` values strip quotes, semicolons, backslashes, pipes, and control characters before formatting.
- **Local-only operation:** Runs offline with zero outbound telemetry calls or required API keys.

## Sample Log Coverage

The files in `sample_logs/` are never loaded automatically. When uploaded manually, they exercise:

- Timezone offset normalization (`+0530` → UTC `Z`)
- Cross-file IP correlation across `access.log`, `auth.log`, and `eve.json`
- Suricata `stats` filtering and `flow_id` retention
- XSS payload escaping (`<script>alert(1)</script>`) in printable HTML reports
- SHA-256 deduplication on re-upload
- Coordinated campaign detection (`sqlmap`, `/backup.zip`, `/api/users/{id}`)

## Notes

- Telemetry and custom rules are stored in server memory and reset when the server process restarts.
- Generated firewall and Suricata snippets are for analyst review before applying to production systems.
