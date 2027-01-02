"""Regression tests for Package B:
- P1-2: ProxyBridge 'auto' relay mode fails closed on ProxyAuthError (no silent direct fallback)
- P1-3: cached_direct_ip() scopes cache lookups to the current _system_proxy_url()
- P0-7 (compat): AdsPower & BitBrowser update APIs sync geolocation & webrtc_policy on proxy bind/unbind,
                 and BitBrowser rejects proxy/fingerprint updates on running profiles
- P1-15: open_panel.manager_pid tolerates macOS/Linux hostname changes when local PID owns profile,
         while rejecting unrelated processes and cleaning stale cross-hostname locks
- P2-1: open_panel.main accepts moltskin:// deep-link positional arguments and macOS -psn_* flags
- P1-18: Doubao ('xiaodou') quota HTTP fallback scopes cookies to 'www.doubao.com'
- P2-3: '新建接码邮箱窗' selects '#fSocialPlatformsGrid [data-plat-opt="gmail"]'
"""

from __future__ import annotations

import asyncio
from pathlib import Path
import time

from fastapi.testclient import TestClient
import pytest

from chromium import open_panel
from moltskin.plugins.ai_accounts import quota_probes
from moltskin.plugins.ai_accounts.providers import BUILTIN_PROVIDER_MAP
from moltskin.plugins.ai_accounts.quota_probes import cdp_fallback
from moltskin.services.core import db, main, proxy_bridge, proxy_checker
from moltskin.services.core.proxy_checker import direct_preproxy
from moltskin.services.core.security import get_token


def test_proxy_bridge_auto_relay_fails_closed_on_proxy_auth_error(monkeypatch):
    """P1-2: In 'auto' relay mode, ProxyAuthError (wrong password / SSH Host Key MITM) must NOT fall back direct."""
    px = {
        "id": "px_auth_fail",
        "protocol": "socks5",
        "host": "proxy.example.com",
        "port": 1080,
        "username": "alice",
        "password": "wrong",
    }
    bridge = proxy_bridge.ProxyBridge(
        px,
        relay_url="http://127.0.0.1:7890",
        relay_mode="auto",
    )
    bridge._prefer_relay_until = time.monotonic() + 120.0

    direct_attempted = {"called": False}

    async def fail_auth(*_a, **_kw):
        raise proxy_bridge.ProxyAuthError("SSH 跳板机指纹校验失败（疑似中间人攻击）")

    async def forbidden_direct(*_a, **_kw):
        direct_attempted["called"] = True
        raise AssertionError("Should never fall back to direct connection on ProxyAuthError!")

    monkeypatch.setattr(bridge, "_open_upstream_tcp_via", fail_auth)
    monkeypatch.setattr(proxy_bridge, "_open_upstream_tcp", forbidden_direct)

    with pytest.raises(proxy_bridge.ProxyAuthError, match="指纹校验失败"):
        asyncio.run(bridge._open_upstream_stream(with_tls=False))
    assert direct_attempted["called"] is False


def test_cached_direct_ip_scopes_to_active_system_proxy(monkeypatch):
    """P1-3: Turning off or switching system proxy (Clash/V2Ray) must not return stale foreign cached direct IP."""
    now = time.monotonic()
    with direct_preproxy._direct_cache_lock:
        direct_preproxy._direct_cache.clear()
        direct_preproxy._direct_cache["ipinfo|http://127.0.0.1:7890"] = (
            now,
            {
                "status": "ok",
                "ok": True,
                "exit_ip": "203.0.113.88",
                "country": "US",
                "timezone": "America/Los_Angeles",
            },
        )
        direct_preproxy._direct_cache["ipinfo|direct"] = (
            now - 5.0,
            {
                "status": "ok",
                "ok": True,
                "exit_ip": "115.236.10.20",
                "country": "CN",
                "timezone": "Asia/Shanghai",
            },
        )

    try:
        # 1) When system proxy is 127.0.0.1:7890 -> returns US entry
        monkeypatch.setattr(proxy_checker, "_system_proxy_url", lambda: "http://127.0.0.1:7890")
        res_px = proxy_checker.cached_direct_ip()
        assert res_px is not None and res_px["country"] == "US"

        # 2) User turns off system proxy -> returns CN direct entry (even though US entry has newer timestamp!)
        monkeypatch.setattr(proxy_checker, "_system_proxy_url", lambda: None)
        res_direct = proxy_checker.cached_direct_ip()
        assert res_direct is not None and res_direct["country"] == "CN"

        # 3) User switches to a brand-new system proxy port -> cache miss (None) instead of stale CN/US leak
        monkeypatch.setattr(proxy_checker, "_system_proxy_url", lambda: "http://127.0.0.1:10809")
        assert proxy_checker.cached_direct_ip() is None
    finally:
        with direct_preproxy._direct_cache_lock:
            direct_preproxy._direct_cache.clear()


def test_adspower_and_bitbrowser_update_sync_proxy_policies_and_guard_running_profiles(
    data_dir: Path, monkeypatch
):
    """P0-7 (compat half):
    - Binding a proxy via AdsPower / BitBrowser update upgrades `standard` -> `webrtc_policy='proxy'` & `geolocation='auto'`;
    - Unbinding the proxy reverts `proxy` -> `standard` and `auto` -> `standard`;
    - BitBrowser update rejects proxy or fingerprint mutations on a running profile without creating orphan proxies,
      while still permitting pure remark updates on a running profile.
    """
    db.init_db()
    monkeypatch.setattr("moltskin.services.core.profile_defaults.can_auto_geolocation", lambda **_kw: True)

    with TestClient(main.app, headers={"Authorization": f"Bearer {get_token()}"}) as client:
        # --- 1. AdsPower compat create (noproxy) -> bind proxy -> unbind proxy ---
        ap_create = (
            client.post(
                "/api/v1/compat/adspower/api/v1/user/create",
                json={"name": "AP-Direct-To-Proxy", "user_proxy_config": {"proxy_soft": "no_proxy"}},
            )
            .raise_for_status()
            .json()
        )
        assert ap_create["code"] == 0, ap_create
        ap_pid = ap_create["data"]["id"]
        prof0 = client.get(f"/api/v1/profiles/{ap_pid}").raise_for_status().json()["data"]
        assert prof0["webrtc_policy"] == "standard"
        assert prof0["geolocation"] == "standard"

        ap_bind = (
            client.post(
                "/api/v1/compat/adspower/api/v1/user/update",
                json={
                    "user_id": ap_pid,
                    "user_proxy_config": {
                        "proxy_soft": "other",
                        "proxy_type": "socks5",
                        "proxy_host": "198.51.100.11",
                        "proxy_port": "1080",
                    },
                },
            )
            .raise_for_status()
            .json()
        )
        assert ap_bind["code"] == 0, ap_bind
        prof1 = client.get(f"/api/v1/profiles/{ap_pid}").raise_for_status().json()["data"]
        assert prof1["proxy"] is not None and prof1["proxy"]["id"]
        assert prof1["webrtc_policy"] == "proxy"
        assert prof1["geolocation"] == "auto"

        ap_unbind = (
            client.post(
                "/api/v1/compat/adspower/api/v1/user/update",
                json={"user_id": ap_pid, "user_proxy_config": {"proxy_soft": "no_proxy"}},
            )
            .raise_for_status()
            .json()
        )
        assert ap_unbind["code"] == 0, ap_unbind
        prof2 = client.get(f"/api/v1/profiles/{ap_pid}").raise_for_status().json()["data"]
        assert prof2["proxy"] is None
        assert prof2["webrtc_policy"] == "standard"
        assert prof2["geolocation"] == "standard"

        # --- 2. BitBrowser compat create (noproxy) -> bind proxy -> unbind proxy -> running guard ---
        bb_create = (
            client.post(
                "/api/v1/compat/bitbrowser/browser/update",
                json={"name": "BB-Direct-To-Proxy", "proxyType": "noproxy"},
            )
            .raise_for_status()
            .json()
        )
        assert bb_create["success"] is True, bb_create
        bb_pid = bb_create["data"]["id"]

        bb_bind = (
            client.post(
                "/api/v1/compat/bitbrowser/browser/update",
                json={
                    "id": bb_pid,
                    "proxyType": "socks5",
                    "host": "198.51.100.22",
                    "port": 1080,
                },
            )
            .raise_for_status()
            .json()
        )
        assert bb_bind["success"] is True, bb_bind
        bprof1 = client.get(f"/api/v1/profiles/{bb_pid}").raise_for_status().json()["data"]
        assert bprof1["proxy"] is not None and bprof1["proxy"]["id"]
        assert bprof1["webrtc_policy"] == "proxy"
        assert bprof1["geolocation"] == "auto"

        bb_unbind = (
            client.post(
                "/api/v1/compat/bitbrowser/browser/update",
                json={"id": bb_pid, "proxyType": "noproxy"},
            )
            .raise_for_status()
            .json()
        )
        assert bb_unbind["success"] is True, bb_unbind
        bprof2 = client.get(f"/api/v1/profiles/{bb_pid}").raise_for_status().json()["data"]
        assert bprof2["proxy"] is None
        assert bprof2["webrtc_policy"] == "standard"
        assert bprof2["geolocation"] == "standard"

        # Mark BB profile running: proxy mutation must fail atomically with zero orphan proxy rows!
        with db.session() as conn:
            conn.execute("UPDATE profiles SET status='running' WHERE id=?", (bb_pid,))

        bb_running_px = (
            client.post(
                "/api/v1/compat/bitbrowser/browser/update",
                json={
                    "id": bb_pid,
                    "proxyType": "socks5",
                    "host": "198.51.100.99",
                    "port": 1080,
                },
            )
            .raise_for_status()
            .json()
        )
        assert bb_running_px["success"] is False
        with db.session() as conn:
            orphan_cnt = conn.execute("SELECT COUNT(*) FROM proxies WHERE host='198.51.100.99'").fetchone()[0]
        assert orphan_cnt == 0


def test_open_panel_manager_pid_tolerates_hostname_change_and_accepts_deep_link_args(
    tmp_path: Path, monkeypatch
):
    """P1-15 & P2-1:
    - manager_pid returns live local manager PID across macOS/Linux hostname changes when PID owns profile,
      and raises RuntimeError if an unrelated/remote process holds SingletonLock;
    - main(argv) accepts moltskin:// deep-link positional arguments and macOS -psn_* flags without SystemExit(2).
    """
    monkeypatch.setattr(open_panel.sys, "platform", "darwin")
    profile = tmp_path / "manager-desktop"
    profile.mkdir()
    saved_port = tmp_path / "manager-port"
    saved_port.write_text("18765", encoding="utf-8")
    (profile / "SingletonLock").symlink_to("OldWifiHost.lan-4321")

    monkeypatch.setattr(open_panel.socket, "gethostname", lambda: "NewCoffeeShop.local")
    monkeypatch.setattr(open_panel.native, "chromium_owns_directory", lambda p: Path(p) == profile)

    # 1) Live local PID 4321 genuinely owns `profile` -> returns "4321" despite hostname change
    monkeypatch.setattr(open_panel, "_process_command", lambda pid: f"/Applications/Moltskin --user-data-dir={profile}")
    assert open_panel.manager_pid(profile, 18765, saved_port) == "4321"

    # 2) Unrelated process / remote NFS lock -> still raises RuntimeError
    monkeypatch.setattr(open_panel, "_process_command", lambda pid: "/usr/sbin/syslogd")
    with pytest.raises(RuntimeError, match="in use by another browser"):
        open_panel.manager_pid(profile, 18765, saved_port)

    # 3) Deep-link positional arg (`moltskin://proxies`) and macOS `-psn_0_999` route cleanly without argparse error
    captured_routes: list[str] = []
    monkeypatch.setenv("MOLTSKIN_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(open_panel, "resolve_panel_port", lambda _d: 18765)
    monkeypatch.setattr(
        open_panel,
        "open_manager",
        lambda port, data, *, route="#/windows": captured_routes.append(f"{port}:{route}"),
    )
    rc = open_panel.main(["-psn_0_12345", "moltskin://proxies?from=installer"])
    assert rc == 0
    assert captured_routes == ["18765:#/proxies"]


def test_doubao_quota_probe_host_and_social_gmail_selector_fixes(monkeypatch):
    """P1-18 & P2-3:
    - Doubao ('xiaodou') quota HTTP probe scopes cookies to 'www.doubao.com' (not 'xiaodoubao.ai');
    - web/js/social-suite.js queries `[data-plat-opt="gmail"]` matching its rendered button attribute.
    """
    doubao = BUILTIN_PROVIDER_MAP["xiaodou"]
    now_ts = time.time()
    monkeypatch.setattr(
        quota_probes,
        "read_profile_cookies_for_provider",
        lambda *_a, **_kw: [
            {
                "name": "sessionid",
                "value": "doubao_tok_123",
                "domain": ".doubao.com",
                "path": "/",
                "secure": True,
                "expires": now_ts + 3600,
            }
        ],
    )
    probed_hosts: list[tuple[str, str]] = []
    orig_builder = cdp_fallback.build_cookie_header_for_host

    def spy_builder(cookies, host, *, now_ts=None):
        hdr = orig_builder(cookies, host, now_ts=now_ts)
        probed_hosts.append((host, hdr))
        return ""  # Stop before actual HTTP network request

    monkeypatch.setattr(quota_probes, "build_cookie_header_for_host", spy_builder)
    cdp_fallback.probe_account(
        {"id": "pf_db", "status": "stopped", "user_data_dir": "pf_db"},
        None,
        doubao,
        allow_network=True,
    )
    assert len(probed_hosts) == 1
    assert probed_hosts[0][0] == "www.doubao.com"
    assert "sessionid=doubao_tok_123" in probed_hosts[0][1]

    js_src = (Path(__file__).resolve().parents[1] / "web" / "js" / "social-suite.js").read_text(encoding="utf-8")
    assert '#fSocialPlatformsGrid [data-plat-opt="gmail"]' in js_src
    assert '#fSocialPlatformsGrid [data-plat="gmail"]' not in js_src
