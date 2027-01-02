"""Holistic regression tests for Issues #421, #422, and #423:

- #421: Graceful ``stop()`` flushes active web-tab ``pagehide`` / ``unload`` cookie rotations
  via CDP *before* ``Storage.getCookies`` (capturing rotated values even when OS Keychain blocks
  offline decryption), while ``align_portable_mtime_after_confirmed_stop`` strictly verifies
  values & attributes and never masks rotated/undecryptable post-snapshot rows.
- #422: ``handle_dialog`` defaults to ``accept=False`` (safe dismiss) across CDP / REST / MCP /
  Side Agent / CLI, and when ``target_id`` is omitted scopes strictly to the current active tab
  without ever confirming or dismissing a background tab's pending dialog.
- #423: Multi-step ``<select>`` keyboard selection stops immediately and raises ``SELECT_UNVERIFIED``
  when an intermediate ``addEventListener('change', ...)`` handler navigates away or unmounts the
  control before reaching the target option (never reporting fake ``verified=True``).
"""

from __future__ import annotations

import base64
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
from threading import Thread
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import pytest

from chromium.native import default_binary
from moltskin._platforms import current
from moltskin.services.core import cdp, cdp_dialogs, cdp_ops, config, cookies, db, launcher, team_sync
from moltskin.services.core.agent_tools import page_tools as agent_page_tools
from moltskin.services.core.cdp_common import CDPError
from moltskin.services.core.cdp_ops import forms_files, runner
from moltskin.services.core.cookies import os_crypt as cookie_os_crypt
from moltskin.services.routers.profiles_routes import NewProfile, create_profile


# ---------------------------------------------------------------------------
# Issue #421: pagehide cookie rotation capture & strict align value verification
# ---------------------------------------------------------------------------


def _seed_dpapi(monkeypatch: pytest.MonkeyPatch, profile_dir: Path) -> bytes:
    aes_key = hashlib.sha256(f"dpapi-421:{profile_dir}".encode("utf-8")).digest()
    enc_b64 = base64.b64encode(b"DPAPI" + b"MOCK421:" + aes_key).decode("ascii")
    profile_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    (profile_dir / "Local State").write_text(
        json.dumps({"os_crypt": {"encrypted_key": enc_b64}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        cookie_os_crypt,
        "_decrypt_dpapi_bytes",
        lambda blob: blob[len(b"MOCK421:") :] if blob.startswith(b"MOCK421:") else None,
    )
    return aes_key


def _enc_v24(aes_key: bytes, host_key: str, val: str) -> bytes:
    nonce = hashlib.md5(f"{host_key}:{val}".encode("utf-8")).digest()[:12]
    return b"v10" + nonce + AESGCM(aes_key).encrypt(
        nonce, hashlib.sha256(host_key.encode("utf-8")).digest() + val.encode("utf-8"), None
    )


def test_issue_421_align_rejects_rotated_value_and_undecryptable_keychain_blob(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    aes_key = _seed_dpapi(monkeypatch, tmp_path)
    exp = int(time.time()) + 7200
    stop_started_utc = cookies._chromium_now_utc()
    cookies.save_portable_chromium_cookies(
        tmp_path,
        [
            {
                "domain": ".auth.test",
                "path": "/",
                "name": "session_tok",
                "value": "old_pre_pagehide_value",
                "expires": exp,
                "secure": True,
                "httpOnly": True,
                "sameSite": "lax",
            }
        ],
    )
    snap_utc = cookies._unix_to_chromium_utc((tmp_path / cookies.CHROMIUM_PORTABLE_FILENAME).stat().st_mtime)
    exp_utc = cookies._unix_to_chromium_utc(exp)
    db_path = tmp_path / "Default" / "Network" / "Cookies"
    db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    # 1) Same key rotated its value during pagehide (+60ms): align MUST return False!
    with closing(sqlite3.connect(db_path)) as conn:
        conn.executescript(cookies.CHROMIUM_SCHEMA)
        for mk, mv in (("mmap_status", "-1"), ("version", "24"), ("last_compatible_version", "24")):
            conn.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (mk, mv))
        conn.execute(
            "INSERT INTO cookies ("
            "creation_utc, host_key, top_frame_site_key, name, value, encrypted_value, "
            "path, expires_utc, is_secure, is_httponly, last_access_utc, has_expires, "
            "is_persistent, priority, samesite, source_scheme, source_port, "
            "last_update_utc, source_type, has_cross_site_ancestor"
            ") VALUES (?, '.auth.test', '', 'session_tok', '', ?, '/', ?, 1, 1, ?, 1, 1, 1, 1, 2, 443, ?, 1, 1)",
            (
                snap_utc,
                _enc_v24(aes_key, ".auth.test", "rotated_post_pagehide_value"),
                exp_utc,
                snap_utc + 60_000,
                snap_utc + 60_000,
            ),
        )
        conn.commit()
    assert cookies.align_portable_mtime_after_confirmed_stop(tmp_path, stop_started_utc=stop_started_utc) is False

    # 2) Same value & attributes verified cryptographically -> align returns True
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            "UPDATE cookies SET encrypted_value=? WHERE name='session_tok'",
            (_enc_v24(aes_key, ".auth.test", "old_pre_pagehide_value"),),
        )
        conn.commit()
    assert cookies.align_portable_mtime_after_confirmed_stop(tmp_path, stop_started_utc=stop_started_utc) is True


@pytest.mark.skipif(os.getenv("MOLTSKIN_TEST_NATIVE_BROWSERS") != "1", reason="requires native Chromium")
def test_native_issue_421_stop_flushes_pagehide_rotated_cookie_without_offline_decrypt(
    data_dir: Path, monkeypatch: pytest.MonkeyPatch, disposable_chromium_keychain
):
    """Simulate real macOS Keychain (zero offline SQLite decryption keys available) while an open
    page rotates an existing persistent cookie's value inside ``pagehide``. Graceful ``launcher.stop()``
    closes web tabs against an ``about:blank`` anchor *before* ``Storage.getCookies`` so the rotated
    value is captured directly from live CDP and Team Sync publishes the fresh value cleanly.
    """
    monkeypatch.setenv("MOLTSKIN_KEY_BACKEND", "file")
    db.init_db()
    team_sync.save_config(
        {
            "enabled": True,
            "provider": "local",
            "member_name": "MacRealKeychain",
            "passphrase": "issue-421-passphrase",
            "local_dir": str(data_dir / "cloud_421"),
            "prefix": "team",
            "auto_lock_pull": True,
            "auto_push_on_close": True,
            "lease_ttl_sec": 30,
        }
    )
    # Disable all offline OS cookie decryption keys to mimic real macOS Keychain blocking Python decrypt.
    monkeypatch.setattr(cookie_os_crypt, "resolve_local_cookie_keys", lambda *_a, **_kw: [])
    monkeypatch.setattr("moltskin.services.core.cookies.sqlite_store.resolve_local_cookie_keys", lambda *_a, **_kw: [])

    html = (
        b"<!doctype html><html><body><script>"
        b'document.cookie = "ROT_TOKEN=v1_initial; max-age=7200; path=/";'
        b'window.addEventListener("pagehide", () => {'
        b'  document.cookie = "ROT_TOKEN=v2_rotated_in_pagehide; max-age=7200; path=/";'
        b"});"
        b"</script>ok</body></html>"
    )

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)

        def log_message(self, *_a):
            pass

    pid = create_profile(
        NewProfile(name="Mac-Keychain-421", locale_auto=False, headless=True, startup_page="blank")
    )["data"]["id"]
    pdir = config.profile_directory(pid)

    with ThreadingHTTPServer(("127.0.0.1", 0), _Handler) as srv:
        t = Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            sid = launcher.launch(pid, background=True)["session_id"]
            launcher.cdp.navigate(pdir, f"http://127.0.0.1:{srv.server_port}/", wait_until="load", timeout=10)
            launcher.stop(sid)
            deadline = time.monotonic() + 15.0
            while team_sync._current_token(pid) and time.monotonic() < deadline:
                time.sleep(0.05)
            with team_sync._heartbeat_lock:
                job = team_sync._pending_closes.get(pid)
            if job is not None:
                job.join(timeout=5.0)

            st = team_sync.get_sync_status()["profiles"][pid]
            assert st["needs_review"] is False, st
            assert st["last_error"] == ""
            assert st["remote_rev"] == 1
            items = cookies.read_cookies(pdir, strict=True)
            assert {c["name"]: c["value"] for c in items} == {"ROT_TOKEN": "v2_rotated_in_pagehide"}
        finally:
            team_sync.release_all_my_locks()
            srv.shutdown()
            t.join(5)


# ---------------------------------------------------------------------------
# Issue #422: handle_dialog safe-dismiss default & strict current-tab scoping
# ---------------------------------------------------------------------------


def test_issue_422_handle_dialog_defaults_to_dismiss_and_never_crosses_tabs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    watcher_calls: list[tuple[str, bool]] = []
    attached_calls: list[tuple[str, dict]] = []

    monkeypatch.setattr(cdp_dialogs, "has_watcher", lambda _pdir: True)
    # Simulate a pending dialog on BACKGROUND tab `tab_bg_danger`, while active tab is `tab_fg_safe`
    monkeypatch.setattr(
        cdp_dialogs,
        "handle_pending",
        lambda _pdir, tid, *, accept=False, prompt_text="": (
            watcher_calls.append((tid, accept)),
            {"target_id": tid, "handled": True, "accept": accept} if tid == "tab_bg_danger" else None,
        )[1],
    )

    class _MultiTabSession:
        profile_dir = tmp_path

        def resolve_page_target(self, target_id: str = "", *, create_if_empty: bool = True):
            return {"target_id": target_id or "tab_fg_safe"}

        def attach_page(self, target_id: str = "", *, activate: bool = False):
            return ("sid_fg", {"target_id": target_id or "tab_fg_safe"})

        def call(self, method: str, params: dict | None = None, *, session_id: str | None = None):
            attached_calls.append((method, dict(params or {})))
            if session_id == "sid_fg":
                raise CDPError("CDP_COMMAND_ERROR", "Page.handleJavaScriptDialog 调用失败：No dialog is showing", 422)
            return {}

    # Calling handle_dialog_op() with no target_id and no accept must target ONLY `tab_fg_safe` with accept=False
    with pytest.raises(CDPError, match="No dialog is showing"):
        runner.run_sync(_MultiTabSession(), cdp_ops.handle_dialog_op())

    assert watcher_calls == [("tab_fg_safe", False)]
    assert attached_calls == [("Page.handleJavaScriptDialog", {"accept": False, "promptText": ""})]

    # Side Agent tool wrapper also defaults accept to False when omitted
    from moltskin.services.core import agent as agent_mod

    seen_agent: list[tuple[bool, str]] = []
    monkeypatch.setattr(agent_mod, "_running_profile_dir", lambda _pid: tmp_path, raising=False)
    monkeypatch.setattr(agent_page_tools, "_effective_target_id", lambda _pid, _args: "tab_fg_safe")
    monkeypatch.setattr(
        cdp,
        "handle_dialog",
        lambda _pdir, *, accept=False, prompt_text="", target_id="": (
            seen_agent.append((accept, target_id)),
            {"target_id": target_id, "handled": True, "accept": accept},
        )[1],
    )
    agent_out = agent_page_tools._tool_handle_dialog({"profile_id": "pf_1"})
    assert seen_agent == [(False, "tab_fg_safe")]
    assert "取消" in agent_out["summary"]


# ---------------------------------------------------------------------------
# Issue #423: <select> multi-step intermediate navigation / unmount detection
# ---------------------------------------------------------------------------


def test_issue_423_multiselect_intermediate_navigation_aborts_and_raises_unverified(
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(forms_files.sys, "platform", "win32")

    class _IntermediateNavSession:
        def __init__(self):
            self.eval_step = 0
            self.keys_sent: list[str] = []

        def eval_isolated(self, sid, expr, await_promise=True):
            self.eval_step += 1
            if self.eval_step == 1:
                # Emoji labels -> no single_char / multi_prefix -> plans ["ArrowDown", "ArrowDown"]
                return {
                    "inspected": True,
                    "matched": True,
                    "already_selected": False,
                    "target_value": "opt3",
                    "target_index": 2,
                    "cur_enabled_idx": 0,
                    "target_enabled_idx": 2,
                    "enabled_count": 4,
                    "is_multiple": False,
                    "is_listbox": False,
                    "has_onchange_attr": False,
                    "page_url": "https://shop.test/order",
                    "single_char": "",
                    "multi_prefix": "",
                    "multi_changes": 0,
                }
            if self.eval_step in (2, 3):
                return None  # focus + WeakRef tag
            if self.eval_step == 4:
                # Right after ArrowDown #1 (intermediate option opt2), addEventListener('change') navigated!
                return {
                    "same_node": False,
                    "has_replacement": False,
                    "url": "https://shop.test/submitted?item=opt2",
                }
            return None

        def call(self, method, params=None, *, session_id=None):
            if method == "Input.dispatchKeyEvent" and (params or {}).get("type") in ("keyDown", "rawKeyDown"):
                self.keys_sent.append(str((params or {}).get("key") or ""))
            return {}

    sess = _IntermediateNavSession()
    with pytest.raises(CDPError) as exc_info:
        runner.run_sync(
            sess,
            forms_files._select_option_trusted_op(
                "sid_1", "#item", "opt3", find_expr="document.querySelector('#item')", speed=4.0
            ),
        )
    assert exc_info.value.code == "SELECT_UNVERIFIED"
    # Stopped after the 1st keystroke instead of typing stray keys into the new page or reporting True!
    assert sess.keys_sent == ["ArrowDown"]


@contextmanager
def _serve_422_423_page():
    html = """<!doctype html><html><head><meta charset="utf-8"></head><body>
      <select id="autoSub">
        <option value="p1">\U0001f1fa\U0001f1f8 Plan 1</option>
        <option value="p2">\U0001f1fa\U0001f1f8 Plan 2</option>
        <option value="p3">\U0001f1fa\U0001f1f8 Plan 3</option>
        <option value="p4">\U0001f1fa\U0001f1f8 Plan 4</option>
      </select>
      <button id="bgConfirm" onclick="setTimeout(() => { window.__bgResult = confirm('Delete Account?'); }, 80)">Danger</button>
      <script>
        const sel = document.getElementById('autoSub');
        sel.setAttribute('size', '4');
        sel.addEventListener('change', () => {
          // Framework listener (NOT inline onchange!) navigates immediately on first intermediate change!
          location.href = '/submitted?picked=' + encodeURIComponent(sel.value);
        });
      </script>
    </body></html>""".encode("utf-8")
    submitted_html = b"<!doctype html><html><body>submitted</body></html>"

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = submitted_html if self.path.startswith("/submitted") else html
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_a):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), _Handler) as srv:
        t = Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            yield srv.server_port
        finally:
            srv.shutdown()
            t.join()


@pytest.mark.skipif(os.getenv("MOLTSKIN_TEST_NATIVE_BROWSERS") != "1", reason="requires native Chromium")
def test_native_issues_422_and_423_live_chromium(tmp_path: Path):
    binary = current.resolve_chromium_binary(Path(os.getenv("MOLTSKIN_CHROMIUM_BINARY") or default_binary()))
    with _serve_422_423_page() as port:
        base_url = f"http://127.0.0.1:{port}/"
        proc = subprocess.Popen(
            [
                str(binary),
                f"--user-data-dir={tmp_path}",
                "--remote-debugging-port=0",
                "--headless=new",
                "--window-size=1280,800",
                "--no-first-run",
                "--no-default-browser-check",
                *current.disposable_keychain_args(),
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            # --- Live #423 verification: addEventListener('change') navigates on intermediate p2 before p3 ---
            tab1 = cdp.navigate(tmp_path, base_url, wait_until="load")["target_id"]
            with pytest.raises(CDPError) as sel_exc:
                cdp.fill(tmp_path, "#autoSub", "p3", target_id=tab1, humanize_input=True, speed=4.0)
            assert sel_exc.value.code == "SELECT_UNVERIFIED"

            # --- Live #422 verification: background tab confirm() untouched & default accept=False ---
            cdp.navigate(tmp_path, base_url, target_id=tab1, wait_until="load")
            cdp.click(tmp_path, "#bgConfirm", target_id=tab1, humanize_input="fast")
            time.sleep(0.25)
            assert cdp_dialogs.pending_dialog(tmp_path, tab1) is not None

            # Open foreground tab2 and activate it; bare handle_dialog() (no target_id) must NOT touch tab1!
            tab2 = cdp.new_page(tmp_path, base_url, background=False)["target_id"]
            cdp.activate_page(tmp_path, tab2)
            with pytest.raises(CDPError):
                cdp.handle_dialog(tmp_path)
            assert cdp_dialogs.pending_dialog(tmp_path, tab1) is not None, "background tab1 dialog must remain open!"

            # Explicit target_id=tab1 with default accept (omitted) safely dismisses (confirm === false)!
            res = cdp.handle_dialog(tmp_path, target_id=tab1)
            assert res["handled"] is True and res["accept"] is False
            assert cdp.evaluate(tmp_path, "window.__bgResult", target_id=tab1)["result"] is False
        finally:
            cdp_dialogs.stop_watcher(tmp_path)
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
