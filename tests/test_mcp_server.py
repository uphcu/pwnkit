"""End-to-end stdio JSON-RPC 2.0 tests for pwnkit.mcp_server."""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _compile_example(name: str) -> Path:
    ex_dir = ROOT / "examples" / name
    binary = ex_dir / "target"
    src = ex_dir / "target.c"
    if not binary.exists():
        subprocess.run(["cc", "-O0", "-o", str(binary), str(src)], check=True)
    return ex_dir / "case.yaml"


class McpServerTests(unittest.TestCase):
    def _roundtrip(self, messages: list[dict]) -> list[dict]:
        payload = "\n".join(json.dumps(m) for m in messages) + "\n"
        proc = subprocess.run(
            [sys.executable, "-m", "pwnkit.mcp_server"],
            input=payload,
            capture_output=True,
            text=True,
            cwd=str(ROOT),
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        return [json.loads(line) for line in lines]

    def test_initialize_and_tools_list(self):
        responses = self._roundtrip([
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "test"}},
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        ])
        self.assertEqual(len(responses), 2)
        self.assertEqual(responses[0]["id"], 1)
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "pwnkit-mcp")
        tool_names = {t["name"] for t in responses[1]["result"]["tools"]}
        self.assertTrue(
            {"pwnkit_list_cases", "pwnkit_probe", "pwnkit_run", "pwnkit_solve", "pwnkit_trace", "pwnkit_stats"}
            <= tool_names
        )

    def test_list_probe_and_run_via_mcp(self):
        case_yaml = _compile_example("local_secret")
        responses = self._roundtrip([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
             "params": {"name": "pwnkit_list_cases", "arguments": {"directory": str(ROOT / "examples")}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": "pwnkit_probe", "arguments": {"case_path": str(case_yaml), "bench_runs": 5}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "pwnkit_run", "arguments": {"case_path": str(case_yaml), "payload": "k9x"}}},
        ])
        self.assertEqual(len(responses), 3)
        listed = json.loads(responses[0]["result"]["content"][0]["text"])
        self.assertGreaterEqual(listed["count"], 5)

        probed = json.loads(responses[1]["result"]["content"][0]["text"])
        self.assertTrue(probed["ok"], probed)
        self.assertTrue(probed["control"]["ok"])

        ran = json.loads(responses[2]["result"]["content"][0]["text"])
        self.assertTrue(ran["oracle"]["win"], ran)


if __name__ == "__main__":
    unittest.main()
