# Upstream

Upstream watches vendor security sources directly (feeds, JSON APIs, and advisory pages, not news sites) and sends a digest when a vendor publishes a new advisory, patch, or security release.

## How it works

1. **Fetch** each source in `sources.yaml` in parallel. ETag/Last-Modified headers are sent, so unchanged sources cost almost nothing.
2. **Extract** the items from the response:
   - `feed`: RSS or Atom entries.
   - `json`: records from an API.
   - `html`: CVE IDs, matching links, or a content hash from a page.
3. **Diff** the items against the SQLite state in `data/state.db`.
   - The first time a source is checked it is *baselined*: existing items are recorded and nothing is alerted.
4. **Notify** with one digest per run, grouped by vendor, sent to every enabled channel (console, JSONL log, Slack/Teams/Discord/generic webhook, email). In chat, a source with more than 5 new items shows only counts by severity (e.g. "50 new · 2 critical, 6 high, 38 medium, 4 low"), the critical and high items, and a "view all" link if the source sets `page:`. Severity is read from the vendor's own title or summary, never guessed. The console log and email still list every item.
5. **Health alerts.** You get an alert when either of these happens:
   - A source fails `failure_threshold` runs in a row (default 3).
   - A source suddenly extracts fewer than `min_items` items, which usually means the vendor redesigned the page.

   You get another alert when the source recovers. This matters because a broken scraper that stays silent looks exactly like "no new patches".

## Setup

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
copy config.example.yaml config.yaml      # then enable/configure channels
.venv\Scripts\python -m upstream run      # first run baselines silently
```

Put secrets in environment variables, not in the YAML. `config.yaml` references them as `${SLACK_WEBHOOK_URL}` and `${TEAMS_WEBHOOK_URL}`.

## Commands

| Command | Purpose |
|---|---|
| `python -m upstream run [ids...]` | Check sources, record state, notify (`--no-notify`, `--force`) |
| `python -m upstream check [ids...]` | Dry run: show what each source extracts. Use it when adding or tuning a source |
| `python -m upstream list` | List configured sources |
| `python -m upstream status` | Per-source health: seen count, consecutive failures, last error |
| `python -m upstream forget <id>` | Drop a source's state so it re-baselines (after changing its ID scheme) |
| `python -m upstream test-notify` | Send a sample digest to every enabled channel |

## Running on GitHub Actions (recommended)

`.github/workflows/upstream.yml` runs every hour at :17 and can also be started by hand from the Actions tab ("Run workflow").

- **State** (`state.db` + `alerts.jsonl`) is kept on a separate `state` branch. Each run overwrites that branch with a single commit, so it never builds up history.
  - The first run finds no state, baselines every source, and sends nothing.
  - If the state branch can't be read, the job stops rather than re-baselining from empty.
- **Missed alerts are retried.** New items are recorded as seen only after delivery succeeds. If Slack or Teams is down, the next run sends them again.
- **Failures are visible.** The job fails (and GitHub emails you) when delivery fails, or when no channel is configured but there was something to report.
- **Settings** come from `config.github.yaml`, which contains no secrets.
- **Heartbeat.** Every run, including failed ones, commits `status/last-run.json` to `main`. It records:
  - when the run happened and a link to it
  - how many sources were checked and how many items were new
  - any source errors, health events, and delivery problems

  Glance at it on the repo page to confirm Upstream is alive. The commits also count as repository activity, so GitHub won't auto-disable the schedule. That rule applies to public repos after 60 days without activity.

  Because the bot commits to `main` hourly, run `git pull --rebase` before you push. If you push while a run is in progress, the bot rebases its heartbeat onto your push and retries.

### Setup

1. Push this folder to a **private** GitHub repository. Action logs echo every alert, and on a public repo anyone can read them.
2. Add one or both repository secrets under **Settings → Secrets and variables → Actions → New repository secret**:
   - `SLACK_WEBHOOK_URL`
   - `TEAMS_WEBHOOK_URL`
3. Open **Actions → Upstream → Run workflow**. This first run baselines.
4. To confirm delivery end to end, run `python -m upstream --config config.github.yaml test-notify` locally with the same environment variables set.

### Slack webhook

1. Go to https://api.slack.com/apps → **Create New App** → *From scratch*.
2. Open **Incoming Webhooks** and turn it on.
3. Click **Add New Webhook to Workspace**, pick the channel, and copy the URL (`https://hooks.slack.com/services/...`).
4. Store it as the `SLACK_WEBHOOK_URL` secret.

Your workspace may require an admin to approve the app.

### Microsoft Teams webhook (Workflows)

The old Office 365 Connector "Incoming Webhook" was retired in 2026. The replacement is a Teams **Workflows** (Power Automate) flow.

1. In the Teams channel, open **⋯ → Workflows**.
2. Pick the template **"Post to a channel when a webhook request is received"**.
3. Confirm the team and channel, then copy the URL the template gives you.
4. Store it as the `TEAMS_WEBHOOK_URL` secret.

How it behaves:
- The URL carries its own signature (`sig=`), and anyone holding it can post. GitHub's runners need no corporate login.
- Messages appear as posted by the flow ("*Workflows*" / the user who created it).
- The flow runs under the account that created it. If that account is disabled, or the flow is turned off, posting stops. The job then fails visibly with an HTTP error.

What can block it in a corporate tenant:
- Admins may disable the Workflows app or Power Automate.
- A DLP policy may block the HTTP-request trigger ("When a Teams webhook request is received").
- The trigger may be restricted to tenant-only callers. GitHub-hosted runners are outside your tenant, so that setting blocks them.

If the template is missing, or the flow is disabled after you save it, ask your M365 admin. The usual fallback is to run Upstream on an internal machine with the same config.

## Scheduling locally

On Windows, run this to check every 60 minutes:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install-windows-task.ps1 -IntervalMinutes 60
```

A full run takes about 5 seconds and is mostly conditional requests, so hourly or even every 15 minutes is reasonable. Use `min_interval_minutes` on individual sources to throttle heavy ones.

## Coverage

61 sources across about 55 vendors. Use `python -m upstream list` for the full list.

The list is deliberately broad and stays **fully enabled**. Monitoring far more than you run means the source list (and its git history) doesn't reveal your stack. To keep that cover:
- Don't disable or remove sources for products you don't use; filter on the receiving side instead.
- Only add new sources in batches.

| Area | Vendors |
|---|---|
| Edge / VPN / firewall | Cisco, Fortinet, Palo Alto Networks, Ivanti, Sophos, WatchGuard, Zyxel, OpenVPN |
| Virtualization / infrastructure | Broadcom (VMware, Symantec), Kubernetes, HashiCorp |
| Microsoft / Oracle / SAP | MSRC (release docs + per-CVE), Oracle CPU and alerts, SAP Security Patch Day |
| File transfer / remote access / IT mgmt | ConnectWise (ScreenConnect), Fortra (GoAnywhere), Progress (MOVEit), SolarWinds, Veeam |
| NAS | QNAP, Synology |
| Web servers / TLS / DNS / mail | Apache httpd, nginx, HAProxy, OpenSSL, OpenSSH, ISC BIND, Exim, Samba, Zimbra, Roundcube |
| App platforms / middleware | Tomcat 9/10/11, Struts, ActiveMQ, Log4j, Solr, Spring, Node.js, PHP, Ruby |
| Enterprise apps / data | Atlassian, GitLab, Jenkins, Splunk, Elastic, Grafana, PostgreSQL, Okta, Zoom |
| CMS | WordPress, Drupal, Joomla |
| Browsers / mobile / OS | Chrome, Mozilla, Apple, Android |
| Exploitation intel | CISA Known Exploited Vulnerabilities |

### Not yet covered

These portals are JavaScript applications, sit behind bot protection, or need authentication. Each one needs either a hidden backend API or a headless browser:

- Citrix / NetScaler
- F5
- Juniper
- SonicWall
- Check Point: its product advisories are "sk" articles. `advisories.checkpoint.com` lists IPS coverage of *other* vendors' bugs.
- Adobe: `helpx.adobe.com` returns 403 to scripts.
- HPE Aruba: also 403.
- ManageEngine

## Turning an alert into a remediation brief

[`prompts/advisory-brief.md`](prompts/advisory-brief.md) is a prompt for an AI model that can browse the web. Give it an advisory link from an alert and it writes a short brief for the remediation team, covering:
- what's affected, and the fixed versions
- how serious the issue is and whether it's being exploited
- a P1–P4 priority with a patch deadline
- how to fix it, interim workarounds, and how to check whether you're affected

Keep any notes about your own environment in a private copy.

### Automatic briefs

When `briefs.enabled` is on and the `ANTHROPIC_API_KEY` secret is set, Upstream runs that prompt through the Claude API (Claude Opus 5.5 with web fetch and search) for new alerts, and posts each brief to Slack/Teams after the alert. Briefs are kept to as few as possible:

- **One brief per vendor per run.** Everything new from a vendor in a run is treated as one security update and gets a single brief. That covers:
  - a monthly rollup such as Patch Tuesday, which shows up as the release note plus about 100 per-CVE items
  - a batch of advisories published together
  - several new CVEs on one advisory page
- **Per-vendor cooldown** (`vendor_cooldown_hours`, default 12). A vendor that got a brief recently gets no new one, so a rollup that arrives across two runs still gets one brief.
- **Some sources never get a brief.** CISA KEV (an intel source, not a vendor update) never triggers one, and neither does any source marked `brief: false`.
- **Hard daily limit** (`daily_limit`, default 5) of API calls per rolling 24 hours. Failed calls count too. Anything over the limit is skipped; the run log names it and gives the exact command to generate the brief by hand.
- **Large batches are summarised.** The model is given the most severe items first and the batch counts. It opens with "This release fixes N CVEs: x critical, y high…", covers only the critical items (and the most dangerous high ones) in full, and sums up the rest in one line.
- **Failures don't affect alerts.** Alerts are always sent first. If a brief fails or is over the limit, nothing is posted: Slack/Teams get only the alert. The reason and the retry command go to the run log.
- **CVE facts are looked up first, for free.** Before calling the API, Upstream reads each CVE's public record (cveawg.mitre.org) for its CVSS score, CISA KEV listing and CISA SSVC assessment, and hands them to the model. The model doesn't open NVD pages or the KEV catalog for those CVEs, which were most of a brief's input tokens. Fetched pages are also capped at 25,000 tokens each.
- **Errors never appear in a brief.** If the model can't read the advisories, it answers `BRIEF_UNAVAILABLE` and nothing is posted. Output that doesn't start with a brief title, or that talks about tool limits or pages it couldn't open, is also rejected as a failure.
- **Brief text goes to Slack/Teams only.** It never appears in the Action logs or on the state branch, which are public in a public repo.
  - `status/last-run.json` records only which vendors were briefed and the estimated cost.
  - Environment notes come from the optional `UPSTREAM_ENV_NOTES` secret.
- **Cost.** Each brief costs roughly $0.25–0.50. That's an estimate. The model and estimated cost of each brief are written to the run log, not to the message, which ends with "Verify before taking action."
- **Priority colour and exposure warning.** Briefs are styled by the priority the model assigns: in Slack a coloured side bar and title marker (red P1, orange P2, amber P3, blue P4), in Teams a coloured title. The model also classifies the affected product as *Internet-facing*, *Often internet-facing*, *Internal* or *Endpoint*. The first two put a prominent warning at the top. To preview the styling without an API key, run `python -m upstream --config config.github.yaml test-notify --brief`. It sends the example Node.js brief at no cost.

### Manual briefs

The command needs Anthropic credentials: either `ant auth login`, or `$env:ANTHROPIC_API_KEY = Read-Host 'API key'`. It ignores the daily limit.

```powershell
# print a brief
.venv\Scripts\python -m upstream brief https://vendor.example/advisory

# several URLs = one update, one brief; save it and post it to Slack/Teams too
.venv\Scripts\python -m upstream --config config.github.yaml brief --vendor Fortinet --post --out brief.md URL1 URL2

# include private environment notes (keep that file outside this repo)
.venv\Scripts\python -m upstream brief --env-notes C:\private\env-notes.txt URL
```

## Adding a source

1. Add an entry to `sources.yaml` (the header of that file documents the options).
2. Run `python -m upstream check <id>` and check that the items and links look right.
3. The next `run` baselines it.

## Tests

```powershell
.venv\Scripts\python -m pip install pytest
.venv\Scripts\python -m pytest
```
