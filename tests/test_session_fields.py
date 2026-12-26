"""R0 硬门禁：FlightLog 会话字段（sessionId / role / seat）补齐。

覆盖：
- write_online 新 INSERT 写入 sessionId/role/seat，且旧 3 参数调用仍可用；
- FlightLog 缺列（MySQL 1054）时回退旧 INSERT（只写原列），warning 只记一次；
- 非 1054 错误不回退；
- 每条连接 session_id 稳定、不同连接不同，重连（新 handler）是新 id；
- ATC 呼号后缀 → seat 的纯函数提取（TWR / CT→CTR / 无后缀为空）；
- 幂等迁移函数（已存在的列不重复 ALTER）。

全部离线，不连真实数据库。
"""
from __future__ import annotations

import asyncio
import logging
import re

import pytest

from fsd import client_handler, db
from fsd.client_handler import Client, ClientHandler


# ----------------------------- fake pymysql -----------------------------

class FakeCursor:
    def __init__(self, conn):
        self.conn = conn
        self.lastrowid = None
        self.rowcount = 0
        self._rows = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=None):
        self.conn.executed.append((sql, params))
        if self.conn.on_execute is not None:
            self.conn.on_execute(self, sql, params)
        self.lastrowid = self.conn.next_rowid

    def fetchall(self):
        return self.conn.fetch_rows

    def fetchone(self):
        return self.conn.fetch_rows[0] if self.conn.fetch_rows else None


class FakeConn:
    def __init__(self, on_execute=None, next_rowid=101, fetch_rows=()):
        self.executed = []
        self.commits = 0
        self.rollbacks = 0
        self.on_execute = on_execute
        self.next_rowid = next_rowid
        self.fetch_rows = list(fetch_rows)

    def cursor(self):
        return FakeCursor(self)

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1


def _unknown_column_1054(message="Unknown column 'sessionId' in 'field list'"):
    """与 pymysql.err.OperationalError(1054, msg) 相同的 args 形态。"""
    return RuntimeError(1054, message)


@pytest.fixture(autouse=True)
def _reset_column_state(monkeypatch):
    """每个用例从"新列已存在"状态开始，避免模块级探测缓存串用例。"""
    monkeypatch.setattr(db, "_SESSION_COLUMNS_OK", True)
    yield


# ----------------------------- write_online -----------------------------

def test_write_online_inserts_session_fields(monkeypatch):
    conn = FakeConn(next_rowid=321)
    monkeypatch.setattr(db, "_conn", lambda: conn)

    row_id = db.write_online("123456", "ZBAA_CT", "127.0.0.1",
                             "fsd-abc123", "controller", "CTR")

    assert row_id == 321
    assert conn.commits == 1
    sql, params = conn.executed[0]
    assert "INSERT INTO `FlightLog`" in sql
    for col in ("userId", "callsign", "createdIp", "createdAt", "sessionId", "role", "seat"):
        assert col in sql
    assert "sessionId, role, seat" in sql
    assert "NOW()" in sql
    assert params == ("1234", "ZBAA_CT", "127.0.0.1", "fsd-abc123", "controller", "CTR")
    assert conn.rollbacks == 0


def test_write_online_old_three_arg_call_still_works(monkeypatch):
    conn = FakeConn(next_rowid=11)
    monkeypatch.setattr(db, "_conn", lambda: conn)

    assert db.write_online("123456", "CES1234", "10.0.0.1") == 11

    sql, params = conn.executed[0]
    assert "sessionId" in sql
    # 未传的会话字段写空串，旧调用不报错
    assert params == ("1234", "CES1234", "10.0.0.1", "", "", "")
    assert conn.commits == 1


def test_write_online_without_callsign_skips_db(monkeypatch):
    called = []

    def fake_conn():
        called.append(1)
        return FakeConn()

    monkeypatch.setattr(db, "_conn", fake_conn)
    assert db.write_online("1234", "", "1.1.1.1", "fsd-x", "pilot", "") is None
    assert called == []


def test_write_online_falls_back_to_legacy_insert_on_1054(monkeypatch, caplog):
    def on_execute(cur, sql, params):
        if "sessionId" in sql:
            raise _unknown_column_1054()

    conn = FakeConn(on_execute=on_execute, next_rowid=77)
    monkeypatch.setattr(db, "_conn", lambda: conn)

    with caplog.at_level(logging.WARNING, logger="fsd.db"):
        row_id = db.write_online("1234", "ZBAA_CT", "1.2.3.4",
                                 "fsd-x", "controller", "CTR")

    assert row_id == 77
    assert db._SESSION_COLUMNS_OK is False
    assert conn.rollbacks == 1          # 回退前清理失败语句
    assert conn.commits == 1
    assert len(conn.executed) == 2
    new_sql, _ = conn.executed[0]
    legacy_sql, legacy_params = conn.executed[1]
    assert "sessionId" in new_sql
    assert legacy_sql == db._INSERT_ONLINE_LEGACY_SQL
    assert all(c not in legacy_sql for c in ("sessionId", "role", "seat"))
    assert legacy_params == ("1234", "ZBAA_CT", "1.2.3.4")
    fallback_warnings = [
        r for r in caplog.records if "falling back to legacy INSERT" in r.getMessage()
    ]
    assert len(fallback_warnings) == 1

    # 之后同一进程内的调用直接走旧 INSERT，不再探测、不再刷 warning
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="fsd.db"):
        assert db.write_online("1234", "CES1234", "5.6.7.8", "fsd-y", "pilot", "") == 77
    assert len(conn.executed) == 3
    assert "sessionId" not in conn.executed[2][0]
    assert conn.executed[2][1] == ("1234", "CES1234", "5.6.7.8")
    assert not [r for r in caplog.records if "falling back to legacy INSERT" in r.getMessage()]


def test_write_online_does_not_fallback_on_other_errors(monkeypatch, caplog):
    def on_execute(cur, sql, params):
        raise RuntimeError(1045, "Access denied for user")

    conn = FakeConn(on_execute=on_execute)
    monkeypatch.setattr(db, "_conn", lambda: conn)

    with caplog.at_level(logging.WARNING, logger="fsd.db"):
        assert db.write_online("1234", "CES1234", "1.2.3.4", "fsd-x", "pilot", "") is None

    assert len(conn.executed) == 1          # 没有回退重试
    assert conn.rollbacks == 0
    assert db._SESSION_COLUMNS_OK is True
    assert any("FlightLog online insert failed" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize("exc", [
    RuntimeError(1054, "Unknown column 'sessionId' in 'field list'"),
    RuntimeError("Unknown column 'role' in 'field list'"),
    RuntimeError("(1054, \"Unknown column 'seat' in 'field list'\")"),
    RuntimeError("OperationalError: 1054 column seat not found"),
])
def test_unknown_column_error_detection(exc):
    assert db._is_unknown_column_error(exc) is True


@pytest.mark.parametrize("exc", [
    RuntimeError(1045, "Access denied for user"),
    RuntimeError("Table 'FlightLog' doesn't exist"),
    ValueError("unknown field"),
])
def test_non_unknown_column_errors_not_detected(exc):
    assert db._is_unknown_column_error(exc) is False


def test_write_online_truncates_and_normalizes_fields(monkeypatch):
    conn = FakeConn()
    monkeypatch.setattr(db, "_conn", lambda: conn)

    db.write_online("123456789", "LONGCALLSIGN", "255.255.255.255.12345",
                    "s" * 100, "CONTROLLER", "seat-is-way-too-long")

    _, params = conn.executed[0]
    assert params[0] == "1234"
    assert params[1] == "LONGCAL"          # 呼号仍按旧规则 ≤7
    assert len(params[2]) == 16
    assert len(params[3]) == 64
    assert params[4] == "controller"
    assert params[5] == "SEAT-IS-WAY-TOO-" and len(params[5]) == 16

    conn2 = FakeConn()
    monkeypatch.setattr(db, "_conn", lambda: conn2)
    db.write_online("1234", "CES1234", "1.1.1.1", "fsd-x", "admin", "TWR")
    assert conn2.executed[0][1][4] == ""   # 非法 role 归一为空串


# ----------------------------- seat extraction -----------------------------

@pytest.mark.parametrize("callsign,role,expected", [
    ("ZBAA_TWR", "controller", "TWR"),
    ("ZBAA_CT", "controller", "CTR"),
    ("ZBAA_CTR", "controller", "CTR"),
    ("ZSHA_APP", "controller", "APP"),
    ("ZBAA_APR", "controller", "APP"),
    ("ZBAA_GND", "controller", "GND"),
    ("ZBAA_DEL", "controller", "DEL"),
    ("ZBAA_TWR1", "controller", "TWR"),
    ("ZBAA_TWR_1", "controller", "TWR"),
    ("zbaa_twr", "controller", "TWR"),
    ("ZBAA_X", "controller", "X"),
    ("ZBAA_ABCDEFGHIJKLMNOPQRST", "controller", "ABCDEFGHIJKLMNOP"),
    ("CES1234", "pilot", ""),
    ("ZBAA_TWR", "pilot", ""),
    ("ZBAA_TWR", "", ""),
    ("ZBAA_TWR", "admin", ""),
    ("", "controller", ""),
    ("ZBAA_", "controller", ""),
    ("ZBAA_1", "controller", ""),
    ("CES1234", "controller", ""),
    ("CES1234", "pilot", ""),
])
def test_extract_seat(callsign, role, expected):
    assert db.extract_seat(callsign, role) == expected
    assert len(db.extract_seat(callsign, role)) <= 16


def test_extract_seat_default_role_is_controller():
    assert db.extract_seat("ZBAA_TWR") == "TWR"
    assert db.extract_seat("ZSHA_APP") == "APP"


def test_flightlog_role_mapping():
    assert client_handler.flightlog_role(client_handler.CLIENT_ATC) == "controller"
    assert client_handler.flightlog_role(client_handler.CLIENT_PILOT) == "pilot"
    assert client_handler.flightlog_role(0) == ""
    assert client_handler.flightlog_role(None) == ""


# ----------------------------- session id lifecycle -----------------------------

class _FakeWriter:
    def __init__(self, peer=("127.0.0.1", 33333)):
        self._peer = peer

    def get_extra_info(self, name, default=None):
        if name == "peername":
            return self._peer
        return default

    def close(self):
        pass

    def is_closing(self):
        return False

    def write(self, data):
        pass

    async def drain(self):
        pass


def _new_handler(peer=("127.0.0.1", 33333)):
    return ClientHandler(server=object(), reader=object(), writer=_FakeWriter(peer))


def test_session_id_is_stable_and_unique_per_connection():
    h1 = _new_handler()
    h2 = _new_handler()

    assert h1.session_id.startswith("fsd-")
    assert len(h1.session_id) <= 64
    assert h1.session_id == h1.session_id
    assert h1._ensure_session_id() == h1.session_id
    assert h1.session_id != h2.session_id

    # 同一连接里反复取、重新设置 client 对象，id 不变
    before = h1.session_id
    h1.client = Client("1234", "CES1234", client_handler.CLIENT_PILOT, 1, "T", "9")
    assert h1._ensure_session_id() == before

    # 旧测试的 ClientHandler.__new__ 路径：惰性生成，且生成后稳定
    bare = object.__new__(ClientHandler)
    sid = bare._ensure_session_id()
    assert sid.startswith("fsd-")
    assert bare._ensure_session_id() == sid
    assert sid != before

    # Client 对象自身默认也有独立 session_id；显式传入则沿用
    c1 = Client("1", "A", client_handler.CLIENT_PILOT, 1, "T", "9")
    c2 = Client("2", "B", client_handler.CLIENT_PILOT, 1, "T", "9")
    assert c1.session_id != c2.session_id
    c3 = Client("3", "C", client_handler.CLIENT_PILOT, 1, "T", "9", 0, session_id=sid)
    assert c3.session_id == sid


@pytest.mark.parametrize("callsign,seat", [("ZBAA_TWR", "TWR"), ("ZBAA_CT", "CTR")])
def test_after_auth_passes_session_role_seat_for_atc(monkeypatch, callsign, seat):
    calls = []

    def fake_write_online(user_id, callsign, ip, session_id="", role="", seat=""):
        calls.append((user_id, callsign, ip, session_id, role, seat))
        return 501

    monkeypatch.setattr(db, "write_online", fake_write_online)
    h = _new_handler(("10.0.0.8", 4321))
    h.callsign = callsign
    h.cid = "5966"
    h.client_type = client_handler.CLIENT_ATC
    h.client = Client("5966", callsign, client_handler.CLIENT_ATC, 5, "Tester", "9", 0,
                      session_id=h.session_id)
    h._fire = lambda coro: coro.close()   # 不触发 ATIS 请求/计划广播

    asyncio.run(h._after_auth())

    assert calls == [("5966", callsign, "10.0.0.8", h.session_id, "controller", seat)]
    assert h.client.flightlog_id == 501
    assert h.client.session_id == h.session_id


def test_after_auth_passes_pilot_role_with_empty_seat(monkeypatch):
    calls = []

    def fake_write_online(user_id, callsign, ip, session_id="", role="", seat=""):
        calls.append((user_id, callsign, ip, session_id, role, seat))
        return 502

    monkeypatch.setattr(db, "write_online", fake_write_online)
    h = _new_handler(("10.0.0.9", 4321))
    h.callsign = "CES1234"
    h.cid = "1234"
    h.client_type = client_handler.CLIENT_PILOT
    h.client = Client("1234", "CES1234", client_handler.CLIENT_PILOT, 1, "Tester", "9", 0,
                      session_id=h.session_id)
    h._fire = lambda coro: coro.close()

    asyncio.run(h._after_auth())

    assert calls == [("1234", "CES1234", "10.0.0.9", h.session_id, "pilot", "")]
    assert h.client.flightlog_id == 502


def test_after_auth_system_bot_still_skips_flightlog(monkeypatch):
    calls = []
    monkeypatch.setattr(db, "write_online", lambda *a, **k: calls.append((a, k)) or 1)
    h = _new_handler()
    h.callsign = "CW-BOT"
    h.cid = "0000"
    h.client_type = client_handler.CLIENT_PILOT
    h.client = Client("0000", "CW-BOT", client_handler.CLIENT_PILOT, 1, "Bot", "9", 0,
                      session_id=h.session_id)
    h._fire = lambda coro: coro.close()

    asyncio.run(h._after_auth())

    assert calls == []
    assert h.client.flightlog_id == 0


def test_reconnect_resume_uses_new_session_id(monkeypatch):
    """register_client 重连恢复会复用旧 Client：新连接仍是新 session_id。"""
    calls = []

    def fake_write_online(user_id, callsign, ip, session_id="", role="", seat=""):
        calls.append((user_id, callsign, ip, session_id, role, seat))
        return 601

    monkeypatch.setattr(db, "write_online", fake_write_online)
    old_client = Client("5966", "ZBAA_TWR", client_handler.CLIENT_ATC, 5, "Tester", "9", 0)
    old_client.flightlog_id = 500

    h = _new_handler(("10.0.0.10", 5555))
    h.callsign = "ZBAA_TWR"
    h.cid = "5966"
    h.client_type = client_handler.CLIENT_ATC
    h.client = old_client              # 模拟重连恢复：新 handler 复用旧 Client
    h._fire = lambda coro: coro.close()

    assert h.session_id != old_client.session_id
    asyncio.run(h._after_auth())

    assert calls == [("5966", "ZBAA_TWR", "10.0.0.10", h.session_id, "controller", "TWR")]
    assert old_client.session_id == h.session_id      # Client 对齐到新连接
    assert old_client.flightlog_id == 601


# ----------------------------- idempotent migration -----------------------------

def test_ensure_flightlog_session_columns_is_idempotent(monkeypatch):
    existing = {"id", "userId", "callsign", "createdIp", "createdAt", "offlineAt"}
    alters = []

    class MigrationCursor(FakeCursor):
        def execute(self, sql, params=None):
            self.conn.executed.append((sql, params))
            if sql.startswith("SELECT COLUMN_NAME"):
                self._rows = [(c,) for c in sorted(existing)]
            elif sql.startswith("ALTER TABLE"):
                alters.append(sql)
                m = re.search(r"ADD COLUMN `(\w+)`", sql)
                if m:
                    existing.add(m.group(1))

        def fetchall(self):
            return self._rows

    class MigrationConn(FakeConn):
        def cursor(self):
            return MigrationCursor(self)

    conn = MigrationConn()
    monkeypatch.setattr(db, "_conn", lambda: conn)

    assert db.ensure_flightlog_session_columns() is True
    assert len(alters) == 3
    assert any("`sessionId` VARCHAR(64)" in a for a in alters)
    assert any("`role` VARCHAR(16)" in a for a in alters)
    assert any("`seat` VARCHAR(16)" in a for a in alters)
    assert conn.commits == 1

    # 再跑一次：三列已存在 → 不再 ALTER，仍返回 True
    assert db.ensure_flightlog_session_columns() is True
    assert len(alters) == 3
    assert conn.commits == 2
