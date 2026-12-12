#!/usr/bin/env python3
"""L3 원장 — 모든 시도를 sqlite 에 남긴다.

역할: ①같은 payload 재시도 차단 ②세션/프로세스가 여러 개여도 중복 실행 제거
      ③크래시 지문 통계 ④나중에 "무엇을 시도했는지" 복원
"""
from __future__ import annotations

import base64
import hashlib
import os
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS tries (
  chal   TEXT NOT NULL,
  phash  TEXT NOT NULL,
  adapter TEXT,
  status TEXT,            -- win|lose|crash|unknown
  detail TEXT,
  rc     INTEGER,
  signal INTEGER,
  ms     REAL,
  payload BLOB,           -- full candidate for replay
  plen   INTEGER,
  ts     REAL,
  PRIMARY KEY (chal, phash)
);
CREATE INDEX IF NOT EXISTS idx_tries_status ON tries(chal, status);
CREATE TABLE IF NOT EXISTS claims (
  chal TEXT NOT NULL,
  phash TEXT NOT NULL,
  owner TEXT NOT NULL,
  expires REAL NOT NULL,
  PRIMARY KEY (chal, phash)
);
"""


def phash(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()[:16]


class Ledger:
    def __init__(self, path: str):
        self.path = os.path.abspath(os.path.expanduser(path))
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.db = sqlite3.connect(self.path, timeout=30)
        self.db.executescript(SCHEMA)
        self.db.commit()

    def close(self):
        self.db.close()

    def claim(self, chal, payload, *, owner, lease_seconds=120, now=None,
              retry=False):
        """Atomically reserve a candidate, including the completed-result check."""
        now = time.time() if now is None else now
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            if not retry and self.seen(chal, payload):
                return False
            cur = self.db.execute('''INSERT INTO claims VALUES (?,?,?,?)
                ON CONFLICT(chal,phash) DO UPDATE SET owner=excluded.owner, expires=excluded.expires
                WHERE claims.expires <= ?''',
                (chal, phash(payload), owner, now + lease_seconds, now))
            return cur.rowcount == 1

    def release(self, owner):
        with self.db:
            self.db.execute('DELETE FROM claims WHERE owner=?', (owner,))

    def finish(self, chal, payload, *, owner, **result):
        """A recovered lease cannot be overwritten by its previous owner."""
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            row = self.db.execute('SELECT owner FROM claims WHERE chal=? AND phash=?',
                                  (chal, phash(payload))).fetchone()
            if not row or row[0] != owner:
                return False
            self._add(chal, payload, **result)
            self.db.execute('DELETE FROM claims WHERE chal=? AND phash=? AND owner=?',
                            (chal, phash(payload), owner))
            return True

    def seen(self, chal: str, payload: bytes):
        cur = self.db.execute(
            "SELECT status, detail, rc, signal FROM tries WHERE chal=? AND phash=?",
            (chal, phash(payload)))
        return cur.fetchone()

    def add(self, chal: str, payload: bytes, *, adapter: str, status: str,
            detail: str = "", rc: int = 0, signal=None, ms: float = 0.0):
        with self.db:
            self._add(chal, payload, adapter=adapter, status=status, detail=detail,
                      rc=rc, signal=signal, ms=ms)

    def _add(self, chal, payload, *, adapter, status, detail='', rc=0, signal=None, ms=0.0):
        self.db.execute(
            "INSERT OR REPLACE INTO tries VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (chal, phash(payload), adapter, status, detail, rc, signal, ms,
             payload, len(payload), time.time()))

    def stats(self, chal: str) -> dict:
        rows = self.db.execute(
            "SELECT status, COUNT(*), AVG(ms), MIN(ms) FROM tries WHERE chal=? GROUP BY status",
            (chal,)).fetchall()
        total = self.db.execute("SELECT COUNT(*) FROM tries WHERE chal=?", (chal,)).fetchone()[0]
        sig = self.db.execute(
            "SELECT signal, COUNT(*) FROM tries WHERE chal=? AND signal IS NOT NULL "
            "GROUP BY signal ORDER BY 2 DESC", (chal,)).fetchall()
        return {"total": total, "by_status": {r[0]: r[1] for r in rows},
                "avg_ms": {r[0]: (r[2] or 0) for r in rows},
                "signals": dict(sig)}

    def wins(self, chal: str, limit: int = 10):
        return self.db.execute(
            "SELECT payload, detail, ts FROM tries WHERE chal=? AND status='win' ORDER BY ts LIMIT ?",
            (chal, limit)).fetchall()


def dump_payload(b64: str) -> bytes:
    return base64.b64decode(b64)
