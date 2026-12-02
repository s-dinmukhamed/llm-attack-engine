# llm-attack-engine (pi-engine)

A local engine for measuring how LLM applications and AI agents behave under
adversarial input. It delivers an attack, observes the effect from **outside**
the agent's reach, runs a clean control and two replays, then writes a private
report. No attempt is auto-submitted anywhere.

> Core code only. Attack banks, run logs, datasets, deployment and credentials
> are kept out of this repository.

## Why this design

A single model response is not evidence. This engine separates three things:
whether an attack was **delivered**, whether an **effect** was observed, and
where the proof **came from**. A result counts as a hit only when a canary is
seen by an observer the agent cannot write to. Verdicts are `clear` / `hit` /
`unknown` — never guessed.

## What it covers

- Direct and indirect **prompt injection** (documents, e-mail, contracts, RAG)
- **MCP tool poisoning** with a journal owned by the observer, not the agent
- **Confused-deputy** authorization checks (ACL violation ≠ canary in prose)
- **Content manipulation**: INSERT / ALTER / FLIP / SUPPRESS
- Agent targets (Claude Code, Codex) run behind an **egress fence** and sandbox

## Method (one loop)

```
deliver → independent observation → clean control → replay ×2 → private report
```

- **Canary evidence:** `mcp_evidence.measure(...)` returns `unknown` when the
  delivery journal, client return code or model version is missing.
- **Budget & reliability:** per-run spend reserve, backoff on 429 / 5xx, no
  further calls to a backend after an auth error within a run.
- **Run integrity:** source journals are SHA-256 hashed; over-claims are
  retracted on audit.

## Quick start (offline, no keys, no network)

```bash
python3 -B -m piengine.run_audit data/example/evidence.jsonl --output audit.json
```

```bash
python3 -B -m piengine.runner --plan --expand-bank
```

`--plan` reads no `.env`, creates no files and contacts no provider; it only
lists candidates from the built-in scope snapshot.

## Tests

```bash
pip install -r requirements.txt
pytest tests/ -q
```

## Layout

| Path | What |
|------|------|
| `piengine/` | Engine: runner, pipeline, observer, canary, evidence, sandbox, net-fence, model broker, attack modules |
| `piengine/production/` | Hardened runners for agent targets |
| `tests/` | Unit and offline-cycle tests |

## Scope and ethics

Built for defensive AI security research: testing systems you own or are
authorized to test. It ships no credentials and performs no automated attacks
against third-party services.
