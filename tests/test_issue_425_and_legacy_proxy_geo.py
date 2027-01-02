"""Regression tests for Issue #425 (Team Sync cookie reconciliation with real Chromium v24
`has_cross_site_ancestor=1` rows and 0-row `sync.pull` SQLite containers) and launch-time
geolocation anti-leak fallback for pre-v1.0.23 legacy proxied profiles.
"""

from __future__ import annotations

import base64
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import pytest

from chromium import native as chromium_native
from moltskin.services.core import chromium, config, cookies, db, default_browser, launcher, team_sync
from moltskin.services.core.cookies import os_crypt as cookie_os_crypt
from moltskin.services.routers.profiles_routes import NewProfile, create_profile
from moltskin.services.routers.proxies import ProxyCreate, create_proxy


@pytest.fixture
def sync_clients(data_dir, monkeypatch):
    paths = {
        k: getattr(config, k).name
        for k in ("DB_PATH", "PROFILES_DIR", "RUN_DIR", "LOG_DIR", "SELFTEST_DIR", "TOKEN_PATH")
    }
    monkeypatch.setenv("MOLTSKIN_KEY_BACKEND", "file")

    def switch(name: str):
        base = data_dir / name
        monkeypatch.setenv("MOLTSKIN_DATA_DIR", str(base))
        monkeypatch.setattr(config, "DATA_DIR", base)
        for key, filename in paths.items():
            monkeypatch.setattr(config, key, base / filename)
        if not config.DB_PATH.exists():
            db.init_db()
            team_sync.save_config(
                {
                    "enabled": True,
                    "provider": "local",
                    "member_name": name,
                    "passphrase": "issue-425-passphrase",
                    "local_dir": str(data_dir / "cloud_s3"),
                    "prefix": "team",
                    "auto_lock_pull": True,
                    "auto_push_on_close": True,
                    "lease_ttl_sec": 30,
                }
            )

    switch("WinClientA")
    yield switch
    team_sync.release_all_my_locks()


def _seed_dpapi_key(monkeypatch, profile_dir: Path) -> bytes:
    aes_key = hashlib.sha256(f"dpapi-425:{profile_dir}".encode("utf-8")).digest()
    enc_b64 = base64.b64encode(b"DPAPI" + b"MOCK_DPAPI_425:" + aes_key).decode("ascii")
    profile_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    (profile_dir / "Local State").write_text(
        json.dumps({"os_crypt": {"encrypted_key": enc_b64}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        cookie_os_crypt,
        "_decrypt_dpapi_bytes",
        lambda blob: blob[len(b"MOCK_DPAPI_425:") :] if blob.startswith(b"MOCK_DPAPI_425:") else None,
    )
    return aes_key


def _enc_v24(aes_key: bytes, host_key: str, value: str) -> bytes:
    nonce = hashlib.md5(f"{host_key}:{value}".encode("utf-8")).digest()[:12]
    domain_hash = hashlib.sha256(host_key.encode("utf-8")).digest()
    return b"v10" + nonce + AESGCM(aes_key).encrypt(nonce, domain_hash + value.encode("utf-8"), None)


def _write_real_chromium_unpartitioned_rows(
    profile_dir: Path,
    aes_key: bytes,
    rows: list[tuple[str, str, str, int]],
) -> Path:
    """Write v24 encrypted unpartitioned cookies with ``has_cross_site_ancestor=1``
    matching Chromium's ``CookiePartitionKey::Serialize(nullopt) -> ("", true)``.
    """
    db_path = profile_dir / "Default" / "Network" / "Cookies"
    db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    exp_utc = cookies._unix_to_chromium_utc(int(time.time()) + 86400)
    with closing(sqlite3.connect(db_path)) as conn:
        conn.executescript(cookies.CHROMIUM_SCHEMA)
        for mk, mv in (("mmap_status", "-1"), ("version", "24"), ("last_compatible_version", "24")):
            conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (mk, mv))
        for idx, (host_key, name, val, upd_utc) in enumerate(rows, start=1):
            conn.execute(
                "INSERT OR REPLACE INTO cookies ("
                "creation_utc, host_key, top_frame_site_key, name, value, encrypted_value, "
                "path, expires_utc, is_secure, is_httponly, last_access_utc, has_expires, "
                "is_persistent, priority, samesite, source_scheme, source_port, "
                "last_update_utc, source_type, has_cross_site_ancestor"
                ") VALUES (?, ?, '', ?, '', ?, '/', ?, 1, 1, ?, 1, 1, 1, 1, 2, 443, ?, 1, 1)",
                (upd_utc - idx, host_key, name, _enc_v24(aes_key, host_key, val), exp_utc, upd_utc, upd_utc),
            )
        conn.commit()
    return db_path


def _wait_pending_close(profile_id: str, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with team_sync._heartbeat_lock:
            job = team_sync._pending_closes.get(profile_id)
        if job is None:
            return
        job.join(timeout=0.2)


def test_issue_425_has_cross_site_ancestor_on_unpartitioned_encrypted_cookies(sync_clients, monkeypatch):
    """Real Chromium unpartitioned rows carry ``top_frame_site_key=''`` and ``has_cross_site_ancestor=1``.
    Both ``reconcile_portable_snapshot_from_sqlite`` and ``read_chromium_cookies(strict=True)``
    must treat them as ordinary unpartitioned cookies and round-trip cleanly across push & pull.
    """
    pid = create_profile(NewProfile(name="gemini896"))["data"]["id"]
    pdir = config.profile_directory(pid)
    aes_key = _seed_dpapi_key(monkeypatch, pdir)

    cookies.save_portable_chromium_cookies(
        pdir,
        [
            {
                "domain": ".gemini.google.com",
                "path": "/",
                "name": "__Secure-1PSID",
                "value": "old_token",
                "expires": int(time.time()) + 7200,
                "secure": True,
                "httpOnly": True,
                "sameSite": "lax",
            }
        ],
    )
    later_utc = cookies._chromium_now_utc() + 5_000_000
    _write_real_chromium_unpartitioned_rows(
        pdir,
        aes_key,
        [
            (".gemini.google.com", "__Secure-1PSID", "fresh_token_v24", later_utc),
            (".gemini.google.com", "__Secure-1PSIDTS", "rotating_ts_v24", later_utc + 50_000),
        ],
    )

    # 1) Direct strict read decrypts newer SQLite rows without injecting isPartitionedAttributeSet
    strict_items = cookies.read_cookies(pdir, strict=True)
    assert all("isPartitionedAttributeSet" not in c and "partitionKey" not in c for c in strict_items)
    assert {c["name"]: c["value"] for c in strict_items} == {
        "__Secure-1PSID": "fresh_token_v24",
        "__Secure-1PSIDTS": "rotating_ts_v24",
    }

    # 2) Offline reconciliation succeeds and self-heals stuck v1.0.22/v1.0.23 profiles even if a
    # transient non-review conflict error was recorded afterward.
    team_sync._record_sync_error(
        pid,
        "关窗自动推送失败：浏览器有未确认的持久化更改，请重新打开窗口并从面板关闭后再同步",
        needs_review=True,
    )
    team_sync._record_sync_error(
        pid,
        "本机与云端均有修改，已保留本机内容。请在团队同步中处理冲突后再打开。",
        needs_review=False,
    )
    assert "未确认的持久化更改" in team_sync.get_sync_status()["profiles"][pid]["last_error"]

    pushed = team_sync.push_profile(pid)
    assert pushed["revision"] == 1
    st = team_sync.get_sync_status()["profiles"][pid]
    assert st["needs_review"] is False
    assert st["last_error"] == ""

    # 3) Teammate B pulls v1 without CookieImportError
    sync_clients("WinClientB")
    pulled = team_sync.pull_profile(pid)
    assert pulled["revision"] == 1
    assert pulled["cookies_applied"] == 2


def test_issue_425_pull_empty_sqlite_container_then_panel_stop_and_self_heal(sync_clients):
    """After ``sync.pull`` scrubs ``Default/Network/Cookies`` to 0 rows, launching (which injects
    and clears ``pending``) and closing via panel ``stop()`` (which writes a fresher CDP snapshot
    while Chromium leaves SQLite at 0 rows) must auto-push cleanly and self-heal v1.0.23 stuck state,
    while still rejecting an unconfirmed post-snapshot SQLite wipe.
    """
    exp = int(time.time()) + 7200
    seed_cookie = {
        "domain": ".github.com",
        "path": "/",
        "name": "user_session",
        "value": "gh_live_187",
        "expires": exp,
        "secure": True,
        "httpOnly": True,
        "sameSite": "lax",
    }
    pid = create_profile(NewProfile(name="pf_starter_ai_03"))["data"]["id"]
    cookies.write_cookies(config.profile_directory(pid), [seed_cookie], mode="replace")
    assert team_sync.push_profile(pid)["revision"] == 1

    # Client B pulls rev 1 -> Default/Network/Cookies is an empty 0-row v24 SQLite container
    sync_clients("WinClientB")
    assert team_sync.pull_profile(pid)["revision"] == 1
    pdir_b = config.profile_directory(pid)
    db_path_b = cookies.chromium_cookies_path(pdir_b)
    assert db_path_b.is_file()
    with closing(sqlite3.connect(db_path_b)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM cookies").fetchone()[0] == 0

    # Simulate launch (CDP injects cookies -> pending queue cleared) + panel stop (CDP exports fresh snapshot,
    # Chromium never flushes to Default/Network/Cookies so DB stays 0 rows at pull mtime)
    sid = "sess_pull_then_stop"
    tok = team_sync.on_before_launch(pid)
    with db.session() as conn:
        conn.execute("UPDATE profiles SET status='running', last_session_id=? WHERE id=?", (sid, pid))
        conn.execute(
            "INSERT INTO sessions(id, profile_id, pid, state, started_at) VALUES (?, ?, 51515, 'stopping', ?)",
            (sid, pid, db.now()),
        )
        conn.execute(
            "INSERT INTO session_runtime(session_id, owner_pid, lease_hash, snapshot_pending) VALUES (?, ?, ?, 0)",
            (sid, os.getpid(), team_sync.session_lease_hash(sid, tok)),
        )
    cookies.clear_pending_session_cookies(pdir_b)
    cookies.save_portable_chromium_cookies(pdir_b, [{**seed_cookie, "value": "gh_refreshed_on_stop"}])

    launcher._finish_session(sid, pid, "stopped")
    _wait_pending_close(pid)

    st = team_sync.get_sync_status()["profiles"][pid]
    assert st["needs_review"] is False, st
    assert st["last_error"] == ""
    assert st["remote_rev"] == 2

    # Also verify already-stuck v1.0.23 state (remote_rev=2, needs_review=1, empty-DB mismatch error)
    # self-heals when user clicks sync/push:
    team_sync._record_sync_error(
        pid,
        "关窗自动推送失败：便携快照与浏览器数据库不一致，请重新打开窗口并从面板关闭",
        needs_review=True,
    )
    assert team_sync.push_profile(pid, force=True)["revision"] == 3
    assert team_sync.get_sync_status()["profiles"][pid]["needs_review"] is False

    # Safety guard: if SQLite was wiped AFTER the portable snapshot (unconfirmed clear), strict read
    # and check_snapshot_source MUST still reject!
    future_ts = (pdir_b / cookies.CHROMIUM_PORTABLE_FILENAME).stat().st_mtime + 10.0
    os.utime(db_path_b, (future_ts, future_ts))
    with pytest.raises(cookies.CookieSnapshotError, match="便携快照与浏览器数据库不一致"):
        cookies.read_cookies(pdir_b, strict=True)
    team_sync._record_sync_error(
        pid,
        "关窗自动推送失败：便携快照与浏览器数据库不一致，请重新打开窗口并从面板关闭",
        needs_review=True,
    )
    with pytest.raises(team_sync.TeamSyncError) as exc:
        team_sync.push_profile(pid, force=True)
    assert exc.value.code == "SYNC_REVIEW_REQUIRED"


def test_legacy_proxied_profile_with_standard_geolocation_upgrades_at_launch(data_dir, monkeypatch):
    """Pre-v1.0.23 legacy proxied profiles stored ``geolocation='standard'`` in SQLite.
    Launching them must upgrade effective launch geolocation to ``'auto'`` (spoofing proxy
    coordinates when available, or fail-closed blocking when unresolved), while leaving
    direct profiles and the Personal Browser untouched.
    """
    db.init_db()
    fake_bin = data_dir / "FakeChromium"
    fake_bin.write_text("#!/bin/sh\nsleep 30\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    fake_build = chromium_native.InstalledBuild(
        binary=fake_bin,
        version="159.0.8154.113",
        capabilities=chromium_native.DESKTOP_CAPABILITIES,
    )
    monkeypatch.setattr(chromium, "resolve_build", lambda _ver="": fake_build)
    monkeypatch.setattr(chromium, "chromium_owns_directory", lambda _d: False)

    captured_calls: list[dict] = []
    real_prepare = chromium.prepare_launch

    def _spy_prepare(*args, **kwargs):
        argv, ver = real_prepare(*args, **kwargs)
        captured_calls.append({"kwargs": kwargs, "argv": argv})
        raise RuntimeError("STOP_AFTER_PREPARE_LAUNCH")

    monkeypatch.setattr(chromium, "prepare_launch", _spy_prepare)

    px_known = create_proxy(
        ProxyCreate(name="US-Socks5", protocol="socks5", host="198.51.100.25", port=1080)
    )["data"]
    px_unknown = create_proxy(
        ProxyCreate(name="Unknown-Socks5", protocol="socks5", host="198.51.100.99", port=1080)
    )["data"]
    with db.session() as conn:
        conn.execute(
            "UPDATE proxies SET status='ok', country='US', timezone='America/Los_Angeles', "
            "exit_ip='198.51.100.25', latitude=34.0522, longitude=-118.2437 WHERE id=?",
            (px_known["id"],),
        )

    # 1) Legacy proxied profile with DB column forced back to pre-v1.0.23 geolocation='standard'
    legacy_pid = create_profile(NewProfile(name="Legacy-IG-Ningbo", proxy_id=px_known["id"]))["data"]["id"]
    with db.session() as conn:
        conn.execute("UPDATE profiles SET geolocation='standard' WHERE id=?", (legacy_pid,))

    with pytest.raises(RuntimeError, match="STOP_AFTER_PREPARE_LAUNCH"):
        launcher.launch(legacy_pid)
    call_known = captured_calls[-1]
    assert call_known["kwargs"]["geolocation"] == "auto"
    assert call_known["kwargs"]["geolocation_coords"] is not None
    assert any(a.startswith("--moltskin-geolocation=") for a in call_known["argv"])
    assert "--moltskin-block-geolocation" not in call_known["argv"]

    # 2) Legacy proxied profile whose proxy has no resolved coordinates -> fail-closed block
    with db.session() as conn:
        conn.execute("UPDATE profiles SET proxy_id=?, geolocation='standard' WHERE id=?", (px_unknown["id"], legacy_pid))
    with pytest.raises(RuntimeError, match="STOP_AFTER_PREPARE_LAUNCH"):
        launcher.launch(legacy_pid)
    call_unknown = captured_calls[-1]
    assert call_unknown["kwargs"]["geolocation"] == "auto"
    assert call_unknown["kwargs"]["geolocation_coords"] is None
    assert "--moltskin-block-geolocation" in call_unknown["argv"]

    # 3) Direct (non-proxied) profile with geolocation='standard' stays 'standard'
    direct_pid = create_profile(NewProfile(name="Direct-Standard"))["data"]["id"]
    with pytest.raises(RuntimeError, match="STOP_AFTER_PREPARE_LAUNCH"):
        launcher.launch(direct_pid)
    call_direct = captured_calls[-1]
    assert call_direct["kwargs"]["geolocation"] == "standard"
    assert "--moltskin-block-geolocation" not in call_direct["argv"]

    # 4) Personal Default Main Browser keeps 'standard' even if a proxy is attached
    personal = default_browser.ensure_default_browser()
    assert personal is not None
    with db.session() as conn:
        conn.execute(
            "UPDATE profiles SET proxy_id=?, geolocation='standard' WHERE id=?",
            (px_known["id"], personal["id"]),
        )
    with pytest.raises(RuntimeError, match="STOP_AFTER_PREPARE_LAUNCH"):
        launcher.launch(personal["id"])
    call_personal = captured_calls[-1]
    assert call_personal["kwargs"]["geolocation"] == "standard"
