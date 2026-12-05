"""M1：FSD Token 挑战应答验证（无数据库，桩实现）。"""
from __future__ import annotations

import hashlib
import hmac

import pytest

from fsd import db


class _FakeCursor:
    def __init__(self):
        self.updated = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        if "SELECT" in sql:
            return
        if "UPDATE" in sql:
            self.updated.append(params)

    def fetchall(self):
        return getattr(self, "rows", [])


class _FakeConn:
    def __init__(self, rows):
        self.rows = rows
        self.updated = []

    def cursor(self):
        cur = _FakeCursor()
        cur.rows = self.rows
        cur.updated = self.updated
        return cur

    def commit(self):
        pass


def _expected(token: str, challenge: str) -> str:
    digest = hashlib.sha256(token.encode()).digest()
    return hmac.new(challenge.encode(), digest, hashlib.sha256).hexdigest()


def test_verify_fsd_token_ok(monkeypatch):
    token = "one-time-token"
    challenge = "abc123"
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    conn = _FakeConn([(token_hash, 3)])
    monkeypatch.setattr(db, "_conn", lambda: conn)
    assert db.verify_fsd_token("1001", challenge, _expected(token, challenge)) == 3
    # 允许 TTL 内重连复用；防重放靠每连接随机挑战


def test_verify_fsd_token_bad(monkeypatch):
    token_hash = hashlib.sha256(b"right").hexdigest()
    conn = _FakeConn([(token_hash, 1)])
    monkeypatch.setattr(db, "_conn", lambda: conn)
    assert db.verify_fsd_token("1001", "abc123", "0" * 64) is None
