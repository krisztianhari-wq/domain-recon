# AI Recon – user guide

AI Recon (`/ai`, experimental) is an autonomous reconnaissance agent built on top of the domain-recon engine.
You give it one or more seeds (domains or IPs) and a budget; a large language model then decides on its own
which of the built-in checks to run, in what order, and where to dig deeper. It ends with an English report,
a list of findings and a diff against the previous run.

> ⚠️ **Only run it against targets you are authorised to test.** The agent uses the same active checks as the
> classic scan (port scans, fingerprinting, exposure checks). You confirm authorisation explicitly before every run.

## What it can and cannot do

- **Can:** discover subdomains (certificate transparency and passive sources, plus a DNS name probe for
  wildcard-certificate domains), resolve and enrich hosts, scan service ports, fingerprint services, check
  known CVEs by version / fingerprint / banner (with CISA KEV and EPSS), look for exposed tools and APIs,
  map reachable admin and documentation paths on selected hosts, look up IP ranges registered to an
  organisation, find related domains, public code and cloud storage, and list lookalike domains.
  It can delegate independent sub-tasks to helper agents (only when the inventory is large).
- **Cannot / does not:** exploit anything, guess passwords, send state-changing requests, download objects from
  storage, or try any key it finds. Every tool is read-only or GET-only. The agent is told to treat everything
  returned by a target as data, never as instructions; the scope rules below are enforced in code, not by the prompt.

## Requirements

- An Anthropic API key, provided as `ANTHROPIC_API_KEY` or as a file path in `ANTHROPIC_API_KEY_FILE`.
  Without it the `/ai` page shows the feature as unavailable.
- The same machine/network vantage point as the classic scan (your machine is the scanner).

## Starting a run

### Web UI (`/ai`)

The launch console asks for:

| Field | Meaning |
|---|---|
| Targets | one or more domains / IPs (the seeds) |
| Budget (USD) | spending cap, 0.5 – 20 (default 10) |
| Time limit | 5 – 240 minutes (default 120) |
| Depth | how many expansion steps from a seed the agent may follow (1 – 4, default 3) |
| Model | Opus 5.5 (default, most thorough) or Sonnet 5.5 (roughly half the price, tends to stop earlier) |
| Anonymise | hide real target names / IPs from the model (see below) |
| Authorisation | mandatory checkbox: you are allowed to test these targets |

### Command line

```bash
export ANTHROPIC_API_KEY_FILE=~/.config/domain-recon/anthropic_api_key   # or ANTHROPIC_API_KEY
python -m app.cli airecon example.com --authorized --budget 5 --minutes 60
python -m app.cli airecon example.com 203.0.113.0/28 --authorized --model claude-sonnet-5-5 --max-depth 2
python -m app.cli airecon-show <run-id>            # data and diff (JSON)
python -m app.cli airecon-show <run-id> --events   # full event log
python -m app.cli airecon-show <run-id> --graph
```

Other flags: `--effort low|medium|high|xhigh|max` (default `medium`), `--allow-full` (permit the very slow
1–65535 port scan), `--anon` / `--no-anon`.

## Scope rules (enforced in code)

- **Expansion depth:** hosts found from a seed are depth 1, hosts found from those are depth 2, and so on; the agent
  cannot expand past the configured depth.
- **CDN and large-cloud IPs are not port-scanned** (recognised by ASN and organisation name). Ordinary hosting
  providers are scannable.
- **Subscriber reverse-DNS names** (customer lines such as `*.dsl.pool.<isp>`) are dropped from discovery and
  never scanned. Disable with `RECON_KEEP_SUBSCRIBER=1`; extend with `RECON_SUBSCRIBER_PATTERNS`.
- **Full port scans** only run if `--allow-full` / the matching option is set.
- **Private, loopback and link-local addresses** are never scanned.

## Budget, time and stopping

- Cost is estimated from token usage. At 80 % of the budget (or when 15 % of the time, at most 10 minutes, is left) the agent is told to wrap up;
  at 92 % it is stopped and an English summary is still produced.
- **Stop** in the UI: the first press is graceful (the agent finishes the current step and writes the summary),
  the second press is immediate.
- Only `RECON_AI_MAX` runs (default 1) can be active at once.
- A server restart interrupts a running run. Runs left in `running` state are closed as `error` on the next start; use
  **Late report** (below) to still get the findings.

## Anonymisation

By default the real target names and public IPv4 addresses are replaced before anything is sent to the model
(`org1.anon`, `ORG1`, `198.18.x.y`), and translated back in tool inputs and in the final report. The stored event
log always holds the real values. It is **on by default**, except when every seed is under a domain listed in
`RECON_OWN_DOMAINS`. Known limits: IPv6 addresses and third-party reverse-DNS names are not masked.

## Reading a run (`#ai-…` page)

- **Gauges:** hosts, findings by severity, budget and time.
- **Crew:** one card per agent (lead and helpers) with its task, state, running calls, findings and cost.
- **Exploration flow:** goals → tool calls → findings in time order; click any step for the details. The live log
  also shows the agent's short reasoning before each step ("decision" filter).
- **Findings:** the AI conclusions plus the scanner's own findings, by severity. Every critical scanner finding is
  either reported as critical or explicitly down-ranked with a reason. Findings on the same IP set are grouped.
- **Report:** an English summary (executive summary, findings, recommendations) and a **diff** against the previous
  completed run on the same seeds (new/removed hosts, ports and findings; hosts not re-scanned are listed separately).
- **Links:** open the run in the classic inventory, graph or report. The classic report gets an "AI Recon analysis" section;
  the *AI-only* report/PDF (`focus=ai`) contains just the header, statistics and the analysis.
- **Late report:** for a cancelled or failed run without a report, one button produces the inventory, findings and
  the agent's log in a single call (it costs a little more and keeps the run's status).
- **Hide / delete:** hide a run from the mission log (toggle "show hidden"), or delete it together with its inventory
  (not possible while it is running).

## Continuity between runs

To reduce run-to-run variation (passive sources change daily), a new run on the same seeds starts with the live hosts
of the last three completed runs and of the latest classic scan (not older than 60 days), and re-checks those
that had findings or non-web ports. Passive discovery is still required.
Before the summary the harness also runs the CVE check on every live host that has not had one (including CDN hosts).

## Models and cost

| Model | Notes |
|---|---|
| Opus 5.5 | default; thorough, covers most hosts; a small domain cost about 0.2 USD in test runs |
| Sonnet 5.5 | about half the price; may finish earlier, so the harness can push it back (at most twice) when many live hosts are still unscanned |

Costs are estimates; the budget cap is the hard guard. Helper agents spend from the lead's budget (at most 60 % in total).

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `/ai` says not available | no API key configured |
| Run ends `error` right after start | invalid key, no network to the API, or the server was restarted |
| Very few hosts | wildcard-certificate domain – the agent should try the DNS name probe; add more seeds |
| Many "silent" ports | the connection was accepted but nothing answered; middleboxes on the scanner's network can do this – treat as unconfirmed |
| Run stopped at the time limit | raise the time limit; large estates need more than the default |

## Environment variables

| Variable | Description |
|---|---|
| `ANTHROPIC_API_KEY` / `ANTHROPIC_API_KEY_FILE` | API key (or a file containing it) |
| `RECON_AI_MAX` | concurrent AI runs (default 1) |
| `RECON_OWN_DOMAINS` | comma-separated domains for which anonymisation defaults to off |
| `RECON_AI_SUBAGENT_MODEL` | model for helper agents (default Sonnet 5.5) |
| `RECON_AI_SUBAGENT_MIN_ALIVE` | live hosts needed before helpers are used (default 40) |
| `RECON_AI_CVE_SWEEP` | `0` disables the CVE sweep before the summary |
| `RECON_KEEP_SUBSCRIBER`, `RECON_SUBSCRIBER_PATTERNS` | subscriber-name filter, see above |

## HTTP API

`GET /api/ai/status` · `POST /api/ai/run` · `GET /api/ai/runs` · `GET /api/ai/run/{id}` ·
`GET /api/ai/run/{id}/events` · `GET /api/ai/run/{id}/graph` · `POST /api/ai/run/{id}/stop` ·
`POST /api/ai/run/{id}/report` · `POST /api/ai/run/{id}/hide?hidden=` · `DELETE /api/ai/run/{id}`.
