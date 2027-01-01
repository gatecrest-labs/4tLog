<picture>
  <source media="(prefers-color-scheme: dark)" srcset="logo-dark.svg">
  <img alt="4tLog logo" src="logo.svg" width="240">
</picture>

A Flask web application for interacting with FortiAnalyzer. Phase 1 provides
a working dashboard frame with bcrypt login, group-based access control, and
an admin interface for managing users, groups, and targets. Phase 2 makes the
Dashboard tab real — live FortiAnalyzer health cards backed by a background
poller, plus an Admin sub-tab for managing which FAZ appliances are polled —
and adds TLS for the Docker deployment (reverse-proxy container terminating
TLS in front of the app, mirroring the RHEL/Nginx setup) — see
[container.md](container.md). Phase 3 makes the Log Search tab real: a
targeted FortiAnalyzer traffic-log search (required source/destination IP,
optional port/service and advanced field filters, time range) with a
paginated results table (client-side, page size 10/25/50/100, up to the
configured result cap) and client-side CSV/JSON export.

**No FortiAnalyzer? Try [demo mode](#demo-mode):** one command runs the whole
app on synthetic data for a fictional company, with nothing to configure.

> Note: This is an independent open-source project and is not affiliated with, endorsed by, or supported by Fortinet, Inc. FortiManager is a trademark of Fortinet, Inc.

> Note: This a work in progress. It will change as I continue to build it out. Any recommendations are encouraged. 

Project documentation:

- [CONTRIBUTING.md](CONTRIBUTING.md)
- [SECURITY.md](SECURITY.md)
- [SUPPORT.md](SUPPORT.md)
- [docs/superpowers/README.md](docs/superpowers/README.md)
- [LICENSE](LICENSE)

## Current features

- **Authentication**: bcrypt-secured local user accounts
- **Admin Tab**: a tabbed page — Groups & Permissions, Users (read-only,
  managed via the `manage_users.py` CLI), Logs, FAZ Targets, Host Metrics,
  and External API (see below for each)
- **Admin → FAZ Targets**: CRUD for the FortiAnalyzer appliances the
  Dashboard polls (label, host, ADOM, bearer token, optional per-target SNMP
  credential overrides) — backed by `faz_targets.json`, edits take effect on
  the next poll cycle without an app restart, and a per-target **Threat Polling** checkbox (default on) controlling whether it's included in the threat-activity collector below. Uncheck it on HA secondary units, since the collector sums across every enabled target and both units in an HA pair otherwise report the same underlying data, double-counting.
- **Admin → Host Metrics**: this server's own CPU/Memory/Disk utilization,
  charted over a selectable time range (1 hour up to 14 days). This is about
  the 4tlog host itself, not any FortiAnalyzer appliance — useful for
  confirming the app has the headroom to keep up with polling.
- **Dashboard Tab**: live FortiAnalyzer health cards — status/hostname/
  version/serial/HA mode/HA role/disk usage from FAZ's JSON-RPC status API,
  plus CPU/mem gauges from SNMPv3 when `SNMP_ENABLED=true` — refreshed by a
  background poller so page loads never block on a live FAZ/SNMP call.
  Group membership can restrict which targets a user's cards show, reusing
  the same `adom_restrict`/`allowed_adoms` group fields as ADOM access
  control. See "Reading the health cards" below for what each card's color
  means.
- **SD-WAN Tab**: link health from FortiAnalyzer's SD-WAN FortiView views —
  per device and interface, latency, jitter, packet loss, SLA pass/fail and
  in/out bandwidth over the last 24h, with a latency trend, worst links first.
  Backed by a collector poller (`app/sdwan_cache.py`, `SDWAN_POLL_INTERVAL` in
  `.env.example`, default 300s) that runs four views per target
  (`sdwan-dev-stats`, `sdwan-intf-sla-status-line`, `sdwan-perf-stats-line`,
  `sdwan-intf-bandwidth-line`); pages only read its cache. It needs SD-WAN with
  performance-SLA health checks and logging enabled on the FortiGate — without
  that the tab shows a "no SD-WAN data" state (never "healthy"); if the FortiAnalyzer
  returns rows 4tlog cannot interpret, or every view fails (e.g. a token without
  FortiView access), it says so instead. A view a
  FortiAnalyzer release lacks is skipped (8.0.x removed `sdwan-intf-sla-status`,
  `sdwan-link-view` and `sdwan-intf-traffic-line`, which 4tlog does not use).
  Grant it to groups with the `sdwan` tab key. The row field names and units
  of these views are not yet confirmed against real SD-WAN data (the lab had
  none); expect a follow-up once a real capture exists. Admin → API Self-Test
  checks the four views.
- **Log Search Tab**: targeted FAZ log search — source/destination IP
  (required, no ANY/ANY; either side may be `ANY`/`ALL` or left blank to mean
  "no filter on this field"), optional port/service and advanced field
  filters, time range (presets or custom), a paginated results table
  (client-side, page size 10/25/50/100, Source/Destination IP columns pinned
  first, up to the configured result cap), CSV/JSON export of the
  currently-loaded results. Click a row to read it in plain English: a pop-up
  with Summary, Who & where, Traffic, Rule and All fields tabs, and
  Previous/Next to step through the filtered results
- **Connection Timeline Tab** (`/conn-timeline`, tab key `conn_timeline`):
  enter one IP address and a time window (1 hour by default, 7 days at most)
  and see which firewalls logged it, as one swim lane per firewall/VDOM with
  allowed and denied traffic over time, plus top peers, top ports and the
  policies (ID and name) that matched. Built from raw traffic logs, paged out
  of FortiAnalyzer in a background job, at most 100,000 rows per build. A big
  window is split into time slices searched in parallel
  (`CONN_TIMELINE_WORKERS`), and the picture fills in while it builds; the
  page says whether it saw every matched log and greys out any time it
  didn't reach. Pick the ADOM next to the target (Log Search has the same
  picker). Click a bar to open Log Search on exactly that slice. Select a
  peer to draw its path (source IP, the firewalls in the middle, destination
  IP, ports seen, and a graph of how long it has been happening), with a
  Details button per firewall that opens Log Search in a new window. IP
  addresses only, no hostname lookups. Every build is audited in the app log.
  Settings: `CONN_TIMELINE_*` in `.env.example`. `scripts/check_faz_paging.py`
  checks, read-only, how a FortiAnalyzer pages a large log search.

  ![Connection Timeline: one swim lane per firewall, top peers, top ports and policies](docs/images/conn-timeline.jpg)

  ![Selecting a peer: source, firewall, destination, ports seen and how long it has been happening](docs/images/conn-timeline-path.jpg)

- **External API**: read-only `GET /external/api/executive/summary` for
  4tExecutive, gated by a bearer token and an enable flag — both now
  manageable from **Admin → External API** (toggle the enable checkbox,
  generate/revoke tokens from a table; a token's value is shown once, at
  creation, and never stored in plaintext). The same `manage_api_tokens.py`
  CLI still works if you'd rather script it. Reports FAZ fleet health/disk,
  silent-device counts (from FortiAnalyzer `logview/logstats`, polled
  independently of the SNMP health cycle — see
  `SILENT_DEVICE_THRESHOLD_MINUTES`/`LOG_STATS_POLL_INTERVAL` in
  `.env.example`), and fleet log volume. `devices_silent_details` is a
  drill-down list for the `devices_silent` count — up to 50 devices as
  `{devid, devname, last_log_at}`, most-severe-first (devices FAZ has
  never logged from at all come first, then the rest oldest-`last_log_at`
  first); `last_log_at` is `null` for "never logged," otherwise ISO-8601
  UTC. Empty whenever the route serves the persisted rollup fallback
  instead of a live poll, since only counts survive a restart, not the
  device list. Also includes a per-target `"infra"`
  list — `{role: "fortianalyzer", label, hostname, version, cpu, mem,
  disk_used_pct, ha_role, status, last_updated}` for every configured FAZ
  target, sourced from `app/faz_health_cache.py`'s existing poll cache (no
  extra network calls) — never includes a target's host/IP or token. Shaped
  to match 4thealth-plus's own `"infra"` executive-summary key so
  4tExecutive can merge management-plane health from every source.
  Also includes a `"threats"` key — `{alerts_unacked_total, alerts_unacked_by_severity: {critical, high, medium, low}, ips_detections_24h, ips_blocked_pct, top_signatures: [{signature, count}] (top 5), top_source_countries: [{country, count}] (top 5), collected_at}` — from a third background poller (`app/threat_stats_cache.py`, `THREAT_STATS_POLL_INTERVAL` in `.env.example`, default 900s) that queries each FAZ target's unacknowledged alert counts (`/eventmgmt/adom/<adom>/alerts/count`) and 24h FortiView Threat Type / Threats / Countries reports, filtered to IPS. Targets can be excluded via the **Threat Polling** checkbox in Admin → FAZ Targets — this collector sums across every enabled target with no device-level dedup, so HA secondary units should have the checkbox unchecked to avoid double-counting.
  Also includes an `"admin_access"` key — `{failed_admin_logins_24h, devices_with_failed_logins, top_failed_sources: [{source, count}] (top 5 failed-authentication source IPs — all failed-auth types, e.g. VPN, wireless, admin, etc., not admin-login-specific), admin_logins_outside_hours_24h, business_hours, collected_at}` — from the same threat-activity poller, using FortiView's `admin-logins` (for `failed_admin_logins_24h`, `devices_with_failed_logins`, and `admin_logins_outside_hours_24h`, which ARE admin-login-specific) and `failed-authentication-attempts` (for `top_failed_sources`, which is NOT admin-login-specific) reports. `business_hours` (default `08:00-18:00 America/Chicago`, configurable via `ADMIN_ACCESS_BUSINESS_HOURS`/`ADMIN_ACCESS_TIMEZONE` in `.env.example`) describes the window `admin_logins_outside_hours_24h` is measured against — note it only accounts for the current calendar day's business window in the configured timezone, so the few hours right after local midnight can slightly overcount 'outside hours' logins.
  Also includes a `"vpn"` key — `{ipsec_tunnels_total, ipsec_tunnels_down, ssl_vpn_users_now, collected_at}` — from the same threat-activity poller, using FortiView's `site-to-site-ipsec` and `ssl-dialup-ipsec` reports. FortiAnalyzer has no live tunnel-status API; a tunnel/user is counted as currently up/connected if it has an open (no end-timestamp) session in the trailing 24h, and `ipsec_tunnels_down` counts tunnels seen in that window with no currently-open session — an inference from recent log activity, not a live device-config query, so a session whose close event was never logged (e.g. a reboot or a logging gap) can read as "up"/"connected now" for the full 24h after the tunnel or user actually disconnected (`ssl_vpn_users_now` in particular is really "distinct users with an unterminated session logged in the last 24h," not an instantaneous gauge). Unlike `"threats"`/`"admin_access"`, which sum raw counts across every enabled target with no device-level dedup (an HA pair can double-count), `"vpn"`'s tunnel/user counts are deduplicated by device+name via set union, so a tunnel or user seen from multiple targets counts once, not per-target. The row fields this relies on (`e_time` for `site-to-site-ipsec`, `end_time` for `ssl-dialup-ipsec`) are not yet confirmed live against real hardware, and the evidence is weaker for `e_time` — it appears only in that view's filterable field list, never its sortable/row-column list — so `ipsec_tunnels_down` may currently read a degenerate constant (permanently `0`, or permanently equal to `ipsec_tunnels_total`) until this is validated against a live appliance.
  `schema_version` is `2` (bumped from `1`): the payload also carries a
  `"freshness"` map — `{faz_health, log_stats, threats}`, each the
  `collected_at`/`last_updated` of that field group's underlying source
  (for `faz_health`, the newest `last_updated` across every FAZ target;
  `null` for a group that's never been polled) — so a consumer can tell
  how stale each part of the payload is independent of whether it came
  from a live poll or the SQLite fallback below. Every v1 key is
  unchanged.
- **Collector/web process split**: FAZ health, log stats, threat-activity,
  and host-metrics polling run in a dedicated `python -m app.collector`
  process; the web process (Gunicorn) starts no `BackgroundScheduler`
  itself unless `RUN_SCHEDULERS=inline` (single-process mode, for local
  development — don't also run `app.collector` in that mode, or polling
  doubles). The three caches the executive summary route reads
  (`app/faz_health_cache.py`, `app/log_stats_cache.py`,
  `app/threat_stats_cache.py`) persist their latest snapshot to a shared
  SQLite WAL-mode store (`app/collector_store.py`, `collector_state.db`)
  after every poll cycle; each module's in-memory dict is a read-through
  cache in front of that store, so a web worker that has never polled
  itself still serves the collector's latest data. `DATA_DIR` (env,
  default: repo root) controls where every SQLite file lives — set it to
  a shared volume path when running `web`/`collector` as separate
  containers (see `docker-compose.yml`).
 **Inline Help**: a "?" button in the nav opens a help panel with
  Dashboard/Log Search/Admin guidance, filtered to the logged-in user's
  permitted tabs
- **Deployment**: Docker (with TLS via an Nginx reverse-proxy sidecar
  container) and RHEL bare-metal (Gunicorn/Nginx/systemd)
- **Demo mode**: `DEMO_MODE=true` runs the whole app on a built-in synthetic
  FortiAnalyzer with seeded users and targets and writes disabled (see
  [Demo mode](#demo-mode))

## Reading the health cards

Each Dashboard card for a FortiAnalyzer appliance has a colored stripe down
its left edge:

| Color | Meaning |
|---|---|
| 🟢 Green | Reachable and healthy — CPU and memory are both under the warning threshold (`CPU_WARN`/`MEM_WARN` in `.env.example`, default 70%). |
| 🟡 Yellow | Reachable, but CPU or memory is at or above the warning threshold and below critical. |
| 🔴 Red | Reachable, but CPU or memory is at or above the critical threshold (`CPU_CRIT`/`MEM_CRIT`, default 90%). |
| ⚪ Gray | Not polled yet — the appliance was just added, or the app just started. |
| ⚫ Dark gray ("offline") | The last poll couldn't reach or authenticate to the appliance at all (network/auth failure) — see the card's error line for detail. |

CPU/memory gauges — and the yellow/red states, which are driven entirely by
those numbers — only apply when `SNMP_ENABLED=true` and SNMP credentials are
configured. Without SNMP, a card is green whenever it's reachable (no
CPU/mem numbers to flag a warning), gray before the first poll, or offline
if the appliance can't be reached at all.

## Error messages

When a FortiAnalyzer call fails, Log Search, Connection Timeline and Admin → API Self-Test
show one of three things:

- **FortiAnalyzer's own error**, as the app reports it (for example
  `No permission for the resource` for code -11, or an invalid-parameter message), so an
  operator can fix the token's admin profile or the request.
- **A short connection label**: `Connection timed out`, `Connection refused`,
  `DNS resolution failed`, `TLS/SSL error` or `Unable to connect`. The full error from the HTTP
  library is written to the app log (Admin → Logs) at WARN.
- **Anything unexpected** shows a fixed sentence ending "Details are in the app log
  (Admin > Logs)."; the exception, with its type, is logged at ERROR.

Raw exception text (library messages, URLs, file paths) is never sent to the browser. Input
errors you can fix yourself (an invalid IP, ADOM or filter, or too many timelines building)
are shown as before.

## Demo mode

Demo mode runs 4tlog with no FortiAnalyzer at all. A built-in synthetic
FortiAnalyzer answers every call the app makes, with data for the fictional
Gatecrest Labs: two FortiAnalyzers (HQ on 7.6, Branches on 7.4) managing seven
FortiGates, plus a powered-off DR appliance. No `.env`, `users.json` or other
local files are needed.

With Docker (one container, port bound to localhost only):

```bash
docker compose -f docker-compose.demo.yml up -d --build   # http://localhost:8100
docker compose -f docker-compose.demo.yml down            # when you're done
```

Or straight from the checkout:

```bash
uv sync
DEMO_MODE=true PORT=8100 uv run python wsgi.py            # http://localhost:8100
```

On a Mac, or to try a branch before it's merged, follow
[docs/local-demo-mac.md](docs/local-demo-mac.md): prerequisites, checking out the
branch, updating the container after new commits, cleanup and troubleshooting.
The demo stack uses its own image tag (`4tlog:demo`) and Compose project, so it
runs alongside a real 4tlog stack without replacing its image or containers.

Sign in as `demo-admin` (every tab, including Admin) or `demo-analyst` (a
group restricted to the Branches FortiAnalyzer, to show tab and ADOM access
control). The password for both is `gatecrest-demo`; the login page shows them.

What to look at:

- **Dashboard**: HQ is green, Branches is yellow (CPU above `CPU_WARN`), DR is
  offline with "Connection refused".
- **SD-WAN**: `GC-BR-EAST` `wan2` fails its SLA (latency and loss over the last
  three hours) and is listed first. `GC-BR-WEST` has stopped logging, so it has
  no SD-WAN rows.
- **Log Search**: traffic, attack, webfilter, app-ctrl and event logs. HQ uses
  `10.10.0.0/16`, the branches `10.20.0.0/16` (one `/24` per branch); external
  peers are in the documentation ranges `192.0.2.0/24`, `198.51.100.0/24` and
  `203.0.113.0/24`. Try Branches, source `10.20.3.0/24`, port `443`.
- **Connection Timeline**: shortcuts on the page fill in three hosts. HQ's
  jump server `10.10.20.50` crosses two firewalls and has a denied SMB burst
  every three hours; HQ's DNS server `10.10.10.53` logs over 1,000 rows an
  hour (try 7 days to see a partial timeline); the Branches camera
  `10.20.2.40` is denied when it calls out to the internet.
- **Admin → API Self-Test**: all 18 checks pass on HQ and Branches; DR shows
  what an unreachable FortiAnalyzer looks like.

What demo mode changes:

- **Data**: users, groups, targets, settings and API tokens come from the seed
  files in `app/demo_data/`. Your own `users.json`, `faz_targets.json` and so
  on are never read or written. SQLite files go to `.demo-data/` unless
  `DATA_DIR` is set.
- **No real FortiAnalyzer, ever**: every target must be a built-in
  `*.demo.invalid` host (a reserved name that never resolves). A client for any
  other host is refused before it sends a request, and fixture recording
  (`FAZ_RECORD_FILE`) is off.
- **No SNMP**: health cards get synthetic CPU and memory readings.
- **Writes off**: every change through the Admin API (targets, groups,
  settings, tokens, log level) answers 403, and 4tSuite group pushes are
  refused. The read-only API self-test still runs. The external API stays off.
- **Simpler to start**: `SECRET_KEY` is optional (a random key per start, so
  sessions end on restart), and the pollers run in the web process
  (`RUN_SCHEDULERS` defaults to `inline`).
- A banner on every page says it is a demo.

The data is generated (`app/demo_faz.py`), deterministic per host, view and
time, so a reload shows the same numbers and the charts move slowly over the
day. Its response shapes, the `/sys/status` fields and the traffic log field
list come from the recorded FortiAnalyzer fixture in `tests/fixtures/`. Every
name, serial and address is made up.

Demo mode is plain HTTP with published passwords: don't expose it to the
internet without a TLS proxy in front. Leave `DEMO_MODE` unset for a real
deployment.

## Quick start (development)

```bash
uv sync
cp .env.example .env               # set SECRET_KEY (uv run python manage_users.py secret)
cp users.example.json users.json
cp groups.example.json groups.json
cp faz_targets.example.json faz_targets.json
cp api_tokens.example.json api_tokens.json
cp app_settings.example.json app_settings.json
uv run python manage_users.py add admin --role admin
uv run python wsgi.py              # http://localhost:5443 (PORT defaults to 5443; add certs/ for HTTPS)
```

## Deployment

- Docker: see [container.md](container.md)
- RHEL bare-metal: see [docs/deployment.md](docs/deployment.md)

## Deploy to Kubernetes (Helm)

[`charts/4tlog/`](charts/4tlog/) deploys 4tLog to GKE, or any Kubernetes cluster, in one command:

```bash
helm install 4tlog charts/4tlog --namespace 4tlog --create-namespace \
  --set image.repository=<registry>/4tlog --set image.tag=<tag>
```

Add `-f charts/4tlog/values-demo.yaml` to try it in demo mode.

It creates the same objects as the GKE Terraform in
[gatecrest-labs/terraform-scripts](https://github.com/gatecrest-labs/terraform-scripts), so deploy
with one or the other. Secrets stay out of the chart: you create a Kubernetes Secret and Helm's
notes print the command. The chart's [README](charts/4tlog/README.md) lists the settings.

## Quality checks

```bash
uv run ruff check .
uv run pytest -q
```

GitHub Actions runs the same checks on pushes and pull requests.

## License

MIT. See [LICENSE](LICENSE).

## Legacy Ansible scaffold

The original proof-of-concept for FAZ log search was an Ansible playbook.
`app/faz_client.py` (Phase 2) already replaces its health/status calls;
the playbook's log-search filter-building logic has been ported into
`faz_client.py`'s `search_logs()`/`build_filter_expression()` as of Phase 3.
Until then the playbook remains in the repo for reference — see
[ansible/readme.md](ansible/readme.md).
