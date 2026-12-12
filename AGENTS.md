# AGENTS.md — Grok Build & Coding Agent Instructions for `pwnkit`

This repository provides a 4-layer binary testing, oracle search, and crash-triage harness (`pwnkit`) with a native zero-dependency MCP server (`python3 -m pwnkit.mcp_server`).

## Operating Principles for Agents
1. **Always probe before searching:** Call `pwnkit_probe` (or `python3 -m pwnkit probe <case.yaml>`) first. Never launch `solve` if the positive control fails or if the estimated search space exceeds the configured time budget.
2. **Keep problem specifics in `case.yaml`:** Do not write ad-hoc runner scripts when a `case.yaml` adapter (`exec`, `qemu`, `d8`, `sim`, `remote`) and oracle (`marker`, `regex`, `crash`, `exit_code`, `all_of`) can express the target.
3. **Trust the SQLite ledger:** Avoid disabling the ledger (`--no-ledger`) during iterative triage; it deduplicates payloads, fingerprints crashes, and supports safe concurrent claims across parallel workers.
4. **Use one-shot GDB tracing for crashes:** Call `pwnkit_trace` to capture signal, registers, backtrace, and mappings in a single non-interactive pass before editing payloads.

## Verification
```bash
make nodump
bash selftest.sh
python3 -m unittest discover -s tests -v
```
