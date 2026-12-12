"""Regression contracts. All files and ledgers live in temporary directories."""
import contextlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import patch

from pwnkit import cli
from pwnkit.config import load_case
from pwnkit.ledger import Ledger
from pwnkit.oracle import judge
from pwnkit.target import Result


class AutomationContracts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='pwn-contract-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def result(self, out=b'', rc=0):
        return Result(rc, out, b'', 1, 'test')

    def test_marker_does_not_accept_echoed_command(self):
        spec = {'type': 'marker', 'value': 'PWNED_MARKER'}
        self.assertFalse(judge(self.result(b'id; echo PWNED_MARKER\r\n'), spec).win)
        self.assertTrue(judge(self.result(b'PWNED_MARKER\r\n'), spec).win)

    def test_empty_success_conditions_are_invalid(self):
        for spec in ({'type': 'all_of', 'specs': []},
                     {'type': 'marker', 'value': ''},
                     {'type': 'regex', 'value': '.*'}):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                judge(self.result(), spec)

    def case(self, control=True):
        import yaml
        path = self.root / 'case.yaml'
        target = self.root / 'target'
        if not target.exists():
            target.write_bytes(b'test artifact')
        data = {'name': 'same-name',
                'adapter': {'kind': 'exec', 'path': './target'},
                'oracle': {'type': 'marker', 'value': 'WIN'},
                'search': {'kind': 'single', 'payload': 'x'}}
        if control:
            data['control'] = {'payload': 'check', 'expect': {'type': 'exit_code', 'value': 0}}
        path.write_text(yaml.safe_dump(data))
        return load_case(str(path))

    def args(self, case):
        return SimpleNamespace(case=case.path, bench=1, jobs=1, timeout=1,
                               no_ledger=False, force=False, retest=False,
                               reuse='off', max=0)

    def test_missing_control_stops_before_target_is_opened(self):
        case = self.case(control=False)
        with patch.object(cli, '_open') as opened, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.cmd_solve(self.args(case)), 3)
            opened.assert_not_called()

    def test_atomic_claim_has_one_winner(self):
        path = str(self.root / 'ledger.sqlite')
        Ledger(path).close()
        barrier = threading.Barrier(2)
        def worker(owner):
            ledger = Ledger(path)
            try:
                barrier.wait()
                return ledger.claim('case', b'x', owner=owner, lease_seconds=30)
            finally:
                ledger.close()
        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(sum(pool.map(worker, ['a', 'b'])), 1)

    def test_expired_claim_can_be_recovered_and_old_owner_cannot_finish(self):
        ledger = Ledger(str(self.root / 'ledger.sqlite'))
        self.addCleanup(ledger.close)
        self.assertTrue(ledger.claim('case', b'x', owner='old', lease_seconds=1, now=100))
        self.assertFalse(ledger.claim('case', b'x', owner='new', lease_seconds=1, now=100.5))
        self.assertTrue(ledger.claim('case', b'x', owner='new', lease_seconds=1, now=102))
        self.assertFalse(ledger.finish('case', b'x', owner='old', adapter='test', status='win'))
        self.assertTrue(ledger.finish('case', b'x', owner='new', adapter='test', status='lose'))
        self.assertEqual(ledger.seen('case', b'x')[0], 'lose')

    def test_long_payload_is_preserved(self):
        ledger = Ledger(str(self.root / 'ledger.sqlite'))
        self.addCleanup(ledger.close)
        payload = b'x' * 1000
        ledger.add('case', payload, adapter='test', status='win')
        self.assertEqual(ledger.wins('case')[0][0], payload)

    def test_identity_changes_with_binary_and_oracle(self):
        case = self.case()
        original = cli._ledger_key(case)
        (self.root / 'target').write_bytes(b'changed artifact')
        self.assertNotEqual(original, cli._ledger_key(load_case(case.path)))
        changed = cli._ledger_key(load_case(case.path))
        case = load_case(case.path)
        case.oracle['value'] = 'OTHER'
        self.assertNotEqual(changed, cli._ledger_key(case))

    def test_cached_win_is_revalidated(self):
        case = self.case()
        class Target:
            timeout = 1
            def run(inner, payload, timeout=None):
                return self.result(b'WIN\n' if payload == b'x' else b'')
        args = self.args(case)
        with patch.object(cli, '_open', return_value=Target()), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.cmd_solve(args), 0)
            with patch.object(Target, 'run', return_value=self.result(b'LOSE\n')):
                self.assertNotEqual(cli.cmd_solve(args), 0)

    def test_claims_are_released_after_execution_error(self):
        case = self.case()
        class Target:
            timeout = 1
            def run(inner, payload, timeout=None):
                if payload == b'x':
                    raise RuntimeError('injected runner failure')
                return self.result()
        with patch.object(cli, '_open', return_value=Target()), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(RuntimeError):
                cli.cmd_solve(self.args(case))
        ledger = Ledger(str(self.root / '.ledger.sqlite'))
        self.addCleanup(ledger.close)
        self.assertEqual(ledger.db.execute('SELECT COUNT(*) FROM claims').fetchone()[0], 0)


if __name__ == '__main__':
    unittest.main()
