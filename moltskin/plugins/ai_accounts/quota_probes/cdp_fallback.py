"""Layer B zero-Runtime.enable CDP fallback and top-level probe_account orchestrator."""

from __future__ import annotations

from contextlib import nullcontext
import time
from typing import Any
from urllib.parse import urlparse

from moltskin.services.core import cdp, config, proxy_checker

from ..providers import ProviderSpec
from .http_probes import (
    _make_client,
    _probe_chatgpt_http,
    _probe_claude_http,
    _probe_cue_http,
    _probe_hark_http,
    _probe_muse_http,
    _probe_xiaodou_http,
    _resolve_proxy_url,
)
from .models_cookies import (
    ProbeProxyError,
    ProbeResult,
    _facade,
    _host_matches,
    _str,
    analyze_provider_cookies,
    build_cookie_header_for_host,
    read_profile_cookies_for_provider,
)
from .parsers import (
    parse_chatgpt_wham_usage,
    parse_claude_usage,
    parse_hark_billing_summary,
)


def _probe_via_cdp_live_tab(profile_row: dict[str, Any], provider: ProviderSpec, res: ProbeResult) -> bool:
    """When Chromium is running on a matching tab, probe same-origin endpoints via isolated world."""
    if str(profile_row.get("status") or "") != "running":
        return False
    pid = str(profile_row["id"])
    raw_dir = str(profile_row.get("user_data_dir") or "")
    pdir = config.stored_profile_directory(pid, raw_dir) if raw_dir else (config.PROFILES_DIR / pid)

    try:
        pages = cdp.list_pages(pdir, timeout=4.0)
    except Exception:  # noqa: BLE001
        return False

    target = None
    for pg in pages:
        url = str(pg.get("url") or "")
        host = (urlparse(url).hostname or "").lower()
        if host and _host_matches(host, provider.allowed_hosts):
            target = pg
            break
    if target is None:
        return False

    tid = str(target.get("target_id") or target.get("id") or "")
    if not tid:
        return False

    try:
        if provider.id == "chatgpt":
            expr = """(async () => {
                const s = await fetch('/api/auth/session', { credentials: 'include' });
                if (!s.ok) return { status: s.status };
                const sess = await s.json();
                let usage = null;
                if (sess && sess.accessToken) {
                    const u = await fetch('/backend-api/wham/usage', {
                        credentials: 'include',
                        headers: { Authorization: 'Bearer ' + sess.accessToken, 'oai-app-brand': 'codex' }
                    });
                    if (u.ok) usage = await u.json();
                }
                return { status: 200, sess, usage };
            })()"""
            out = cdp.evaluate(pdir, expr, target_id=tid, timeout=10.0).get("value")
            if isinstance(out, dict) and out.get("status") == 200:
                sess = out.get("sess") if isinstance(out.get("sess"), dict) else {}
                if not sess.get("accessToken"):
                    res.auth_state = "logged_out"
                    res.probe_source = "cdp"
                    return True
                user = sess.get("user") if isinstance(sess.get("user"), dict) else {}
                acct = sess.get("account") if isinstance(sess.get("account"), dict) else {}
                res.auth_state = "authenticated"
                res.email = _str(user, ("email",)).lower()
                res.display_name = _str(user, ("name",))
                res.probe_source = "cdp"
                parsed = parse_chatgpt_wham_usage(out.get("usage"), fallback_plan_type=_str(acct, ("planType",)))
                if parsed is not None:
                    qt, rem, detail = parsed
                    res.quota_text = qt
                    res.quota_remaining_percent = rem
                    res.quota_used_percent = detail.plan_used_percent
                    res.quota_detail = detail
                    res.reset_text = detail.plan_subtext or ""
                return True

        if provider.id == "claude":
            expr = """(async () => {
                const r = await fetch('/api/organizations', { credentials: 'include' });
                if (!r.ok) return { status: r.status };
                const orgs = await r.json();
                const chat = Array.isArray(orgs) ? (orgs.find(o => (o.capabilities || []).includes('chat')) || orgs[0]) : null;
                let usage = null;
                if (chat && chat.uuid) {
                    const u = await fetch('/api/organizations/' + chat.uuid + '/usage', { credentials: 'include' });
                    if (u.ok) usage = await u.json();
                }
                return { status: 200, org: chat, usage };
            })()"""
            out = cdp.evaluate(pdir, expr, target_id=tid, timeout=10.0).get("value")
            if isinstance(out, dict) and out.get("status") == 200 and isinstance(out.get("org"), dict):
                org = out["org"]
                org_name = _str(org, ("name",))
                billing = _str(org, ("billing_type", "rate_limit_tier")).lower()
                plan_label = "Max" if "max" in billing else ("Pro" if "pro" in billing else ("Team" if "team" in billing else "Claude"))
                res.auth_state = "authenticated"
                if "@" in org_name:
                    res.email = org_name.split("'s")[0].strip().lower()
                res.display_name = org_name
                res.probe_source = "cdp"
                parsed = parse_claude_usage(out.get("usage"), plan_label=plan_label)
                if parsed is not None:
                    qt, rem, detail = parsed
                    res.quota_text = qt
                    res.quota_remaining_percent = rem
                    res.quota_used_percent = detail.plan_used_percent
                    res.quota_detail = detail
                    res.reset_text = detail.plan_subtext or ""
                return True

        if provider.id == "hark":
            expr = """(async () => {
                const s = await fetch('/api/auth/get-session', { credentials: 'include' });
                if (!s.ok) return { status: s.status };
                const sess = await s.json();
                let bill = null;
                const b = await fetch('/api/billing/summary', { credentials: 'include' });
                if (b.ok) bill = await b.json();
                return { status: 200, sess, bill };
            })()"""
            out = cdp.evaluate(pdir, expr, target_id=tid, timeout=10.0).get("value")
            if isinstance(out, dict) and out.get("status") == 200 and isinstance(out.get("sess"), dict):
                user = out["sess"].get("user") if isinstance(out["sess"].get("user"), dict) else {}
                res.auth_state = "authenticated"
                res.email = _str(user, ("email",)).lower()
                res.display_name = _str(user, ("name",))
                res.probe_source = "cdp"
                parsed = parse_hark_billing_summary(out.get("bill"))
                if parsed is not None:
                    qt, rem, detail = parsed
                    res.quota_text = qt
                    res.quota_remaining_percent = rem
                    res.quota_used_percent = detail.plan_used_percent
                    res.quota_detail = detail
                    res.reset_text = detail.plan_subtext or ""
                return True
    except Exception:  # noqa: BLE001
        return False
    return False


def probe_account(
    profile_row: dict[str, Any],
    proxy_row: dict[str, Any] | None,
    provider: ProviderSpec,
    *,
    allow_network: bool = True,
) -> ProbeResult:
    """Probe an AI account's cookies, login status, identity, and quota."""
    res = ProbeResult()
    read_cookies_fn = _facade("read_profile_cookies_for_provider", read_profile_cookies_for_provider)
    analyze_fn = _facade("analyze_provider_cookies", analyze_provider_cookies)
    all_cookies = read_cookies_fn(profile_row, provider)
    cinfo = analyze_fn(all_cookies, provider)
    res.cookie_count = int(cinfo["count"])
    res.cookie_expires_at = cinfo["cookie_expires_at"]
    res.cookie_session_only = bool(cinfo["cookie_session_only"])

    now = time.time()
    cookie_header = str(cinfo["header"] or "")
    has_live_cookies = bool(cookie_header)

    if not has_live_cookies:
        # 0 cookies means the account has never signed in yet (pending login),
        # whereas >0 cookies with no live cookie means all stored cookies expired.
        res.auth_state = "unknown" if res.cookie_count == 0 else "logged_out"
        res.probe_source = "cookies"
        return res

    # Heuristic baseline from cookies (upgraded below if protocol/CDP probe succeeds)
    if res.cookie_expires_at is not None and res.cookie_expires_at <= now:
        res.auth_state = "logged_out"
    elif cinfo["has_auth_hint"]:
        res.auth_state = "authenticated"
    else:
        res.auth_state = "unknown"

    if not allow_network:
        return res

    # Layer A: Protocol HTTP probe strictly via profile's proxy with per-host Cookie scoping
    http_probes = {
        "hark": ("_probe_hark_http", _probe_hark_http, "app.hark.com"),
        "chatgpt": ("_probe_chatgpt_http", _probe_chatgpt_http, "chatgpt.com"),
        "claude": ("_probe_claude_http", _probe_claude_http, "claude.ai"),
        "muse": ("_probe_muse_http", _probe_muse_http, "muse.ai"),
        "xiaodou": ("_probe_xiaodou_http", _probe_xiaodou_http, "www.doubao.com"),
        "cue": ("_probe_cue_http", _probe_cue_http, "api.manus.im"),
    }
    probe_spec = http_probes.get(provider.id)
    probed = False

    if probe_spec is not None:
        probe_attr, default_probe_fn, probe_host = probe_spec
        probe_fn = _facade(probe_attr, default_probe_fn)
        build_hdr_fn = _facade("build_cookie_header_for_host", build_cookie_header_for_host)
        scoped_cookie_header = build_hdr_fn(cinfo["cookies"], probe_host, now_ts=now)
        if scoped_cookie_header:
            try:
                resolve_px = _facade("_resolve_proxy_url", _resolve_proxy_url)
                make_cli = _facade("_make_client", _make_client)
                proxy_url = resolve_px(profile_row, proxy_row)
                ua = str(profile_row.get("chromium_user_agent") or "")
                route = proxy_checker.routed_proxy_url(proxy_url) if profile_row.get("proxy_id") else nullcontext(proxy_url)
                with route as url, make_cli(url, user_agent=ua) as client:
                    probed = bool(probe_fn(client, scoped_cookie_header, res))
            except ProbeProxyError as exc:
                res.error = str(exc)
                return res
            except Exception as exc:  # noqa: BLE001
                # Never leak credentials/cookies in error strings
                res.error = f"协议检测失败：{type(exc).__name__}"

    # Layer B: Zero-Runtime.enable CDP fallback on running tab
    if not probed and str(profile_row.get("status") or "") == "running":
        cdp_probe = _facade("_probe_via_cdp_live_tab", _probe_via_cdp_live_tab)
        if cdp_probe(profile_row, provider, res):
            res.error = ""

    return res
