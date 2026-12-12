# pwnkit

A lightweight, 4-layer binary testing, oracle-guided search, and crash-triage harness designed for security engineers and autonomous coding agents (with native **Grok Build** MCP integration).

Instead of writing fragile throwaway scripts for every local binary, VM, or TCP target, `pwnkit` fixes the execution, judgment, search, and persistence layers — and captures each target in a single declarative `case.yaml`.

```
                  ┌────────────────────────────────────────────┐
                  │  CLI (`python3 -m pwnkit`)  /  MCP Server  │
                  └─────────────────────┬──────────────────────┘
                                        │
        ┌───────────────┬───────────────┼───────────────┬───────────────┐
        ▼               ▼               ▼               ▼               ▼
   L0 target.py    L1 oracle.py    L2 search.py    L3 ledger.py    trace.py
  exec / qemu /   win/lose/crash  single / brute  SQLite atomic   One-shot GDB
  d8 / sim / tcp  + mandatory     greedy / ints   leases, dedup,  registers, bt,
  + reuse detect  positive ctrl   wordlist / cb   crash hashes    stack, maps
```

## Key Features

- **Minimal dependencies:** Pure Python 3.10+ + `PyYAML` (no `pwntools` required for harness execution).
- **Mandatory positive control:** Refuses to launch a search unless a known-good control payload succeeds, preventing wasted runs on broken adapters or stale binaries.
- **Process-reuse detection & feasibility gating:** Benchmarks raw execution throughput, detects interactive process reuse automatically (measured **~19× speedup** on loop-capable targets), and estimates whether a search space fits inside the time budget before committing compute.
- **Atomic SQLite ledger (`L3`):** Deduplicates payloads across parallel workers and sessions with lease-based atomic claims, binary+oracle content hashing, and crash fingerprinting.
- **Fast crash capture:** One-shot non-interactive GDB trace (`trace.py`, measured ~469 ms) plus optional `nodump` wrapper (`scripts/nodump.c`) and core-dump tuning (`scripts/fast_crash.sh`).
- **Native Grok Build / MCP support:** Zero-dependency stdio JSON-RPC 2.0 MCP server (`python3 -m pwnkit.mcp_server`) plus preconfigured `.grok/config.toml`, `.mcp.json`, and `AGENTS.md`.

## Quick Start

```bash
pip install pyyaml
make nodump          # optional: build non-dumpable wrapper
bash selftest.sh     # compiles local C examples and runs end-to-end checks
python3 -m unittest discover -s tests -v
```

### CLI Workflow

```bash
# 1. Probe: verify positive control, measure throughput, detect reuse & feasibility
python3 -m pwnkit probe examples/local_secret/case.yaml

# 2. Run a single payload and inspect oracle verdict
python3 -m pwnkit run examples/local_secret/case.yaml --payload k9x

# 3. Run parallel ledger-backed search
python3 -m pwnkit solve examples/local_secret/case.yaml --jobs 4

# 4. Inspect ledger stats & recorded wins
python3 -m pwnkit stats examples/local_secret/case.yaml

# 5. Capture one-shot GDB stop-point summary on a crashing payload
python3 -m pwnkit trace /path/to/case.yaml --payload AAAA
```

## Grok Build (`xai-org/grok-build`) & MCP Integration

This repository ships with project-scoped `.grok/config.toml` and `.mcp.json`. When opened inside **Grok Build** (or any MCP-compatible coding agent), the agent gets six structured tools:

| MCP Tool | Purpose |
| --- | --- |
| `pwnkit_list_cases` | Discover `case.yaml` specs under a workspace |
| `pwnkit_probe` | Run positive control, throughput benchmark, reuse detection |
| `pwnkit_run` | Test a single UTF-8 or hex payload against the oracle |
| `pwnkit_solve` | Execute bounded parallel search backed by the SQLite ledger |
| `pwnkit_trace` | Capture one-shot GDB signal, registers, backtrace, and stack |
| `pwnkit_stats` | Read SQLite ledger statistics and verified wins |

Or register it globally via the Grok Build CLI:

```bash
grok mcp add pwnkit -- python3 -m pwnkit.mcp_server
```

## Example `case.yaml`

```yaml
name: local_secret
adapter:
  kind: exec
  path: ./target
  delivery: stdin
control:
  payload: "hello\n"
  expect:
    type: exit_code
    value: 0
oracle:
  type: marker
  value: "ACCESS GRANTED"
search:
  kind: brute
  alphabet: "k9x01"
  length: 3
budget:
  minutes: 5
```

## Repository Layout

- `pwnkit/` — Core 4-layer engine (`target.py`, `oracle.py`, `search.py`, `ledger.py`, `trace.py`, `libcid.py`, `cli.py`, `mcp_server.py`)
- `examples/` — Runnable local, TCP, greedy, reuse, timeout, and crash verification cases
- `scripts/` — `nodump.c` (disable core dumps per-exec) and `fast_crash.sh`
- `cards/` — Quick-reference triage checklists (heap, v8, customvm, netlist, remote-round)
- `tests/` — Contract regression tests (`test_automation_contracts.py`) and stdio MCP round-trip tests (`test_mcp_server.py`)

## License

MIT
