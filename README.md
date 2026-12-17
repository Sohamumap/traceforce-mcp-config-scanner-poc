# MCP config scanner for developer machines

**An independent proof of concept for Traceforce, built by Soham Umap ([Narrator Systems](https://narrator.systems)).**

> I am not affiliated with Traceforce. I read your public site and launch post, worked out a problem I think you are likely to face as you grow, and built a small working answer to it. Everything here runs on made-up sample data. Nothing comes from your systems.

## What I understand you do

Traceforce helps security teams see and control how AI agents and AI tools are used across their company.

## The problem I think you face

Every developer now has a config file that tells their AI coding tools which MCP servers to launch. Those files quietly hold personal access tokens in plain text, pull whatever version of a package is newest every time the tool starts, give a filesystem server the whole home folder, and point at vendors over plain http. Security teams don't know these files exist, let alone what's in them across a few hundred laptops.

## What this proof of concept does

- Reads MCP client configs and flags hard-coded GitHub, Slack, AWS and OpenAI-style keys as critical, and other literal secrets in env as high.
- Flags npx/uvx servers that aren't pinned to an exact version, since they run new code on every launch.
- Flags filesystem servers rooted at / or a whole home folder, and remote servers over plain http.
- Checks every server against an approved list and gives each machine a 0 to 100 score that can be rolled up across a fleet.

## How it works

```mermaid
flowchart TD
    C[MCP client config on a laptop] --> S[For each server]
    S --> K{Secret pattern in config?}
    K -->|yes| CR[CRITICAL: hard-coded key]
    S --> E{Literal value in *_KEY / *_TOKEN env?}
    E -->|yes| H1[HIGH]
    S --> P{npx/uvx without exact version?}
    P -->|yes| H2[HIGH: unpinned]
    S --> F{Filesystem root is / or home?}
    F -->|yes| H3[HIGH: too broad]
    S --> U{Remote over http?}
    U -->|yes| M[MEDIUM]
    S --> A{On approved list?}
    A -->|no| L[LOW]
    CR --> SC[Machine score 0-100]
    H1 --> SC
    H2 --> SC
    H3 --> SC
    M --> SC
    L --> SC
```

## Architecture

```mermaid
flowchart LR
    EP[Endpoint agent] -->|collect configs| SCN[scanner.scan]
    POL[(Approved server list)] --> SCN
    SCN --> FND[(Findings per machine)]
    FND --> DASH[Security dashboard]
    FND --> TKT[Fix tickets to developers]
```

## Run it

Needs Python 3.10 or newer. No other packages are needed except `pytest` for the tests.

```bash
python3 demo.py          # runs the end-to-end demo on the sample data
python3 -m pytest -q     # runs the tests (5 passed)
```

## Demo output

```text
CRITICAL github    hard-coded GitHub token in config
                  fix: move it to the OS keychain or a secrets manager and reference it by name
HIGH     github    unpinned package @modelcontextprotocol/server-github fetched at every launch
                  fix: pin an exact version, e.g. name@1.4.2
HIGH     files     filesystem server can read the whole home or root (/Users/dana)
                  fix: limit it to the project folder
HIGH     slack     literal value in SLACK_BOT_TOKEN
                  fix: use ${VAR} expansion instead of a literal
HIGH     slack     unpinned package slack-mcp@latest fetched at every launch
                  fix: pin an exact version, e.g. name@1.4.2
MEDIUM   crm-tool  remote server over plain http (http://mcp.some-vendor.io/sse)
                  fix: use https
LOW      crm-tool  http://mcp.some-vendor.io/sse is not on the approved list
                  fix: request review or remove it
LOW      slack     slack-mcp is not on the approved list
                  fix: request review or remove it

Machine score: 0/100 (8 findings across 5 servers)
```

## What's in the repo

| File | What it does |
|---|---|
| `scanner.py` | Checks for secrets, pinning, filesystem scope, http and the allow-list |
| `data/dev-laptop-config.json` | A mock config with five servers (fake keys) |
| `data/allowlist.json` | Example approved list |
| `demo.py` | Scans the config and prints findings and score |
| `tests/` | Tests for each check |

## What I inferred, and the limits

I inferred this from Traceforce's public description of AI security and governance. I don't know how you collect data from endpoints; the keys in the sample config are fake, and the score weights are hand-set.

This is a starting point, sized to show the approach in an afternoon's read, not a finished product. In a real engagement I would build it against your actual stack, data and edge cases.

## Work with me

I'm Soham Umap, founder of [Narrator Systems](https://narrator.systems). I build practical AI agents and automation, and I'd be glad to take this further with your team, whether that means hardening this idea, building something adjacent, or a written review of where your product could improve.

- Website: [narrator.systems](https://narrator.systems)
- GitHub: [@Sohamumap](https://github.com/Sohamumap)
