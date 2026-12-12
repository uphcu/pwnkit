#!/usr/bin/env python3
"""Zero-dependency MCP stdio server for pwnkit (newline-delimited JSON-RPC 2.0).

Compatible with Grok Build (`xai-org/grok-build`), Claude Code, Cursor, and any
standard MCP host supporting the stdio transport.

Run:
    python3 -m pwnkit.mcp_server
"""
from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from . import cli
from .config import load_case
from .ledger import Ledger
from .oracle import judge, positive_control, validate_spec
from .target import benchmark, detect_reuse, open_target
from .trace import summarize, trace

SERVER_INFO = {
    "name": "pwnkit-mcp",
    "version": "0.2.0",
}
SUPPORTED_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")

TOOLS: list[dict[str, Any]] = [
    {
        "name": "pwnkit_list_cases",
        "description": (
            "Discover pwnkit case.yaml specifications under a directory so an agent can "
            "inspect configured targets before probing or running payloads."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "directory": {
                    "type": "string",
                    "description": "Root directory to search (defaults to current working directory).",
                    "default": ".",
                },
                "max_depth": {
                    "type": "integer",
                    "description": "Maximum directory traversal depth (default 4).",
                    "default": 4,
                    "minimum": 1,
                    "maximum": 10,
                },
            },
        },
    },
    {
        "name": "pwnkit_probe",
        "description": (
            "Validate a case.yaml target: run its mandatory positive control, measure "
            "throughput (runs/s), detect whether process reuse is supported, and check "
            "search-space feasibility against the time budget."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_path": {
                    "type": "string",
                    "description": "Path to case.yaml.",
                },
                "bench_runs": {
                    "type": "integer",
                    "description": "Number of benchmark iterations (default 15).",
                    "default": 15,
                    "minimum": 1,
                    "maximum": 500,
                },
            },
            "required": ["case_path"],
        },
    },
    {
        "name": "pwnkit_run",
        "description": (
            "Execute a single payload (UTF-8 string or hex bytes) against a case.yaml target "
            "and evaluate it with the configured oracle."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_path": {"type": "string", "description": "Path to case.yaml."},
                "payload": {
                    "type": "string",
                    "description": "UTF-8 payload string (ignored if payload_hex is set).",
                    "default": "",
                },
                "payload_hex": {
                    "type": "string",
                    "description": "Optional hex-encoded raw bytes payload.",
                },
                "timeout": {
                    "type": "number",
                    "description": "Optional per-run timeout in seconds.",
                },
            },
            "required": ["case_path"],
        },
    },
    {
        "name": "pwnkit_solve",
        "description": (
            "Run bounded oracle-guided search (single/brute/greedy/wordlist/ints) defined in "
            "case.yaml, enforcing positive control verification and SQLite ledger deduplication."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_path": {"type": "string", "description": "Path to case.yaml."},
                "jobs": {
                    "type": "integer",
                    "description": "Parallel worker count (default 4).",
                    "default": 4,
                    "minimum": 1,
                    "maximum": 32,
                },
                "bench_runs": {
                    "type": "integer",
                    "description": "Initial throughput probe count (default 10).",
                    "default": 10,
                    "minimum": 1,
                    "maximum": 200,
                },
                "max_attempts": {
                    "type": "integer",
                    "description": "Optional hard cap on total attempts (0 = unlimited).",
                    "default": 0,
                    "minimum": 0,
                },
                "no_ledger": {
                    "type": "boolean",
                    "description": "Disable SQLite ledger deduplication for this run.",
                    "default": False,
                },
                "reuse": {
                    "type": "string",
                    "enum": ["auto", "on", "off"],
                    "description": "Process-reuse mode (default auto).",
                    "default": "auto",
                },
            },
            "required": ["case_path"],
        },
    },
    {
        "name": "pwnkit_trace",
        "description": (
            "Capture a one-shot GDB stop-point summary (signal, registers, backtrace, stack, "
            "memory map) for a single payload against a local executable target."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_path": {"type": "string", "description": "Path to case.yaml."},
                "payload": {"type": "string", "default": ""},
                "payload_hex": {"type": "string"},
                "timeout": {"type": "number", "default": 5.0},
                "lines": {
                    "type": "integer",
                    "description": "Max backtrace/stack lines per section (default 12).",
                    "default": 12,
                    "minimum": 1,
                    "maximum": 64,
                },
            },
            "required": ["case_path"],
        },
    },
    {
        "name": "pwnkit_stats",
        "description": (
            "Inspect SQLite ledger summary (attempts, wins, crash fingerprints) for a case.yaml."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "case_path": {"type": "string", "description": "Path to case.yaml."},
            },
            "required": ["case_path"],
        },
    },
]


def _capture_call(fn, *args, **kwargs) -> tuple[Any, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        res = fn(*args, **kwargs)
    return res, buf.getvalue()


def _decode_payload(arguments: dict[str, Any]) -> bytes:
    if arguments.get("payload_hex"):
        return bytes.fromhex(str(arguments["payload_hex"]).strip())
    return str(arguments.get("payload", "")).encode("utf-8")


def _tool_list_cases(arguments: dict[str, Any]) -> dict[str, Any]:
    root = Path(arguments.get("directory", ".")).expanduser().resolve()
    max_depth = int(arguments.get("max_depth", 4))
    cases: list[dict[str, Any]] = []
    if not root.exists():
        raise ValueError(f"directory does not exist: {root}")
    for path in sorted(root.rglob("case.yaml")):
        rel = path.relative_to(root)
        if len(rel.parts) > max_depth + 1:
            continue
        try:
            case = load_case(str(path))
            cases.append({
                "path": str(path),
                "name": case.name,
                "adapter_kind": case.adapter.get("kind"),
                "oracle_type": case.oracle.get("type"),
                "search_kind": (case.search or {}).get("kind"),
                "has_control": bool(case.control),
            })
        except Exception as exc:
            cases.append({"path": str(path), "error": str(exc)})
    return {"root": str(root), "count": len(cases), "cases": cases}


def _tool_probe(arguments: dict[str, Any]) -> dict[str, Any]:
    case_path = str(arguments["case_path"])
    bench_runs = int(arguments.get("bench_runs", 15))
    case = load_case(case_path)
    if not case.control:
        return {"ok": False, "error": "control is required before probing"}
    validate_spec(case.oracle)
    target = open_target(case)
    ctrl = positive_control(target, case.control)
    result: dict[str, Any] = {
        "case": case.name,
        "adapter": target.describe(),
        "control": {"ok": ctrl.win, "status": ctrl.status, "detail": ctrl.detail},
    }
    if not ctrl.win:
        result["ok"] = False
        return result
    bench = benchmark(target, b"", n=bench_runs)
    reuse = detect_reuse(target)
    result["ok"] = True
    result["benchmark"] = bench
    result["reuse"] = reuse
    return result


def _tool_run(arguments: dict[str, Any]) -> dict[str, Any]:
    case = load_case(str(arguments["case_path"]))
    target = open_target(case)
    payload = _decode_payload(arguments)
    timeout = arguments.get("timeout")
    res = target.run(payload, float(timeout) if timeout is not None else None)
    verdict = judge(res, case.oracle)
    return {
        "case": case.name,
        "adapter": res.adapter,
        "rc": res.rc,
        "signal": res.signal,
        "ms": round(res.ms, 3),
        "stdout": res.out.decode("utf-8", errors="replace")[:4000],
        "stderr": res.err.decode("utf-8", errors="replace")[:2000],
        "oracle": {
            "win": verdict.win,
            "status": verdict.status,
            "detail": verdict.detail,
        },
    }


def _tool_solve(arguments: dict[str, Any]) -> dict[str, Any]:
    ns = SimpleNamespace(
        case=str(arguments["case_path"]),
        jobs=int(arguments.get("jobs", 4)),
        bench=int(arguments.get("bench_runs", 10)),
        max=int(arguments.get("max_attempts", 0)),
        timeout=None,
        no_ledger=bool(arguments.get("no_ledger", False)),
        force=False,
        retest=False,
        reuse=str(arguments.get("reuse", "auto")),
    )
    rc, log = _capture_call(cli.cmd_solve, ns)
    return {
        "exit_code": rc,
        "solved": rc == 0,
        "log": log.strip(),
    }


def _tool_trace(arguments: dict[str, Any]) -> dict[str, Any]:
    case = load_case(str(arguments["case_path"]))
    payload = _decode_payload(arguments)
    timeout = float(arguments.get("timeout", 5.0))
    lines = int(arguments.get("lines", 12))
    info = trace(case, payload, timeout=timeout)
    return {
        "case": case.name,
        "signal": info.get("signal"),
        "summary": summarize(info, lines=lines),
        "raw": {k: v for k, v in info.items() if k in ("signal", "regs", "bt", "ms")},
    }


def _tool_stats(arguments: dict[str, Any]) -> dict[str, Any]:
    case = load_case(str(arguments["case_path"]))
    path = cli._ledger_path(case)
    key = cli._ledger_key(case)
    ledger = Ledger(path)
    try:
        summary = ledger.stats(key)
        wins = [
            {"payload_repr": repr(p), "payload_hex": p.hex(), "detail": d}
            for p, d in ledger.wins(key)
        ]
    finally:
        ledger.close()
    return {
        "case": case.name,
        "ledger_path": path,
        "ledger_key": key,
        "stats": summary,
        "wins": wins,
    }


DISPATCH = {
    "pwnkit_list_cases": _tool_list_cases,
    "pwnkit_probe": _tool_probe,
    "pwnkit_run": _tool_run,
    "pwnkit_solve": _tool_solve,
    "pwnkit_trace": _tool_trace,
    "pwnkit_stats": _tool_stats,
}


def handle_request(message: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 MCP message. Returns None for notifications."""
    msg_id = message.get("id")
    method = message.get("method")
    params = message.get("params") or {}

    # Notifications have no id and must not receive a response.
    if msg_id is None:
        return None

    if method == "initialize":
        requested = params.get("protocolVersion")
        version = (
            requested
            if requested in SUPPORTED_PROTOCOL_VERSIONS
            else SUPPORTED_PROTOCOL_VERSIONS[0]
        )
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        handler = DISPATCH.get(name)
        if handler is None:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "error": {"code": -32602, "message": f"unknown tool: {name}"},
            }
        try:
            payload = handler(arguments)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(payload, ensure_ascii=False, indent=2),
                        }
                    ],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"error: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"method not found: {method}"},
    }


def serve_stdio(stdin=None, stdout=None) -> int:
    """Run newline-delimited JSON-RPC 2.0 MCP loop on stdio."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
            if not isinstance(msg, dict):
                raise ValueError("JSON-RPC message must be an object")
        except Exception as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"parse error: {exc}"},
            }
            out_stream.write(json.dumps(err, separators=(",", ":")) + "\n")
            out_stream.flush()
            continue

        resp = handle_request(msg)
        if resp is not None:
            out_stream.write(json.dumps(resp, ensure_ascii=False, separators=(",", ":")) + "\n")
            out_stream.flush()
    return 0


def main() -> int:
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
