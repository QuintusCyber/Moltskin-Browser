"""Stealth page-level control, downloads, uploads, and raw CDP mixin for MoltskinClient."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from moltskin.input_mode import normalize_input_mode

from .errors import MoltskinError


class _PagesMixin:
    """Page navigation, DOM snapshots, mouse/keyboard input, downloads, uploads, and CDP."""

    def list_pages(self, profile_id: str) -> list[dict[str, Any]]:
        return self._request("GET", f"/profiles/{profile_id}/pages")["pages"]

    def new_page(self, profile_id: str, url: str = "about:blank", *, background: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {"url": url}
        if background:
            payload["background"] = True
        return self._request("POST", f"/profiles/{profile_id}/pages", json=payload)

    def close_page(self, profile_id: str, target_id: str) -> dict[str, Any]:
        return self._request("DELETE", f"/profiles/{profile_id}/pages/{target_id}")

    def navigate(
        self,
        profile_id: str,
        url: str,
        *,
        target_id: str = "",
        wait_until: str = "load",
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/profiles/{profile_id}/pages/navigate",
            json={
                "url": url,
                "target_id": target_id,
                "wait_until": wait_until,
                "timeout": timeout,
            },
        )

    def capture_network_json(
        self,
        profile_id: str,
        url: str,
        url_patterns: list[str] | tuple[str, ...] | str,
        *,
        target_id: str = "",
        timeout: float = 8.0,
        min_captures: int = 1,
        max_captures: int = 6,
        settle_seconds: float = 0.35,
    ) -> dict[str, Any]:
        pats = [url_patterns] if isinstance(url_patterns, str) else list(url_patterns)
        return self._request(
            "POST",
            f"/profiles/{profile_id}/pages/capture-network",
            json={
                "url": url,
                "url_patterns": pats,
                "target_id": target_id,
                "timeout": timeout,
                "min_captures": min_captures,
                "max_captures": max_captures,
                "settle_seconds": settle_seconds,
            },
        )

    def navigate_history(
        self,
        profile_id: str,
        action: str = "back",
        *,
        target_id: str = "",
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/profiles/{profile_id}/pages/history",
            json={"action": action, "target_id": target_id, "timeout": timeout},
        )

    def wait_for(
        self,
        profile_id: str,
        *,
        selector: str = "",
        text: str = "",
        url_contains: str = "",
        state: str = "visible",
        timeout: float = 15.0,
        target_id: str = "",
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/profiles/{profile_id}/pages/wait",
            json={
                "selector": selector,
                "text": text,
                "url_contains": url_contains,
                "state": state,
                "timeout": timeout,
                "target_id": target_id,
            },
        )

    def snapshot(
        self,
        profile_id: str,
        *,
        target_id: str = "",
        max_elements: int = 120,
        include_text: bool = True,
        text_offset: int = 0,
        requested_fields: list[str] | None = None,
        scope: str = "all",
    ) -> dict[str, Any]:
        """Read text and controls. Scope limits controls, not the text cursor."""
        return self._request(
            "POST",
            f"/profiles/{profile_id}/pages/snapshot",
            json={
                "target_id": target_id,
                "max_elements": max_elements,
                "include_text": include_text,
                "text_offset": text_offset,
                "requested_fields": requested_fields,
                "scope": scope,
            },
        )

    @staticmethod
    def _apply_input_mode(
        payload: dict[str, Any],
        *,
        humanize: bool | str | None = None,
        input_mode: str | None = None,
    ) -> dict[str, Any]:
        mode = normalize_input_mode(
            input_mode if (input_mode is not None and str(input_mode).strip()) else humanize,
            default="auto",
        )
        payload["input_mode"] = mode
        if mode == "human":
            payload["humanize"] = True
        elif mode == "fast":
            payload["humanize"] = False
        return payload

    def move_mouse(
        self,
        profile_id: str,
        x: float,
        y: float,
        *,
        target_id: str = "",
        humanize: bool | str | None = None,
        input_mode: str | None = None,
        speed: float = 1.0,
    ) -> dict[str, Any]:
        payload = self._apply_input_mode(
            {"x": x, "y": y, "target_id": target_id, "speed": speed},
            humanize=humanize,
            input_mode=input_mode,
        )
        return self._request("POST", f"/profiles/{profile_id}/pages/move", json=payload)

    def click(
        self,
        profile_id: str,
        selector: str | None = None,
        *,
        x: float | None = None,
        y: float | None = None,
        target_id: str = "",
        button: str = "left",
        click_count: int = 1,
        humanize: bool | str | None = None,
        input_mode: str | None = None,
        speed: float = 1.0,
        dialog: str | None = None,
        prompt_text: str = "",
    ) -> dict[str, Any]:
        payload = self._apply_input_mode(
            {
                "selector": selector,
                "x": x,
                "y": y,
                "target_id": target_id,
                "button": button,
                "click_count": click_count,
                "speed": speed,
            },
            humanize=humanize,
            input_mode=input_mode,
        )
        if dialog is not None:
            payload["dialog"] = dialog
            payload["prompt_text"] = prompt_text
        return self._request("POST", f"/profiles/{profile_id}/pages/click", json=payload)

    def hover(
        self,
        profile_id: str,
        selector: str | None = None,
        *,
        x: float | None = None,
        y: float | None = None,
        target_id: str = "",
        humanize: bool | str | None = None,
        input_mode: str | None = None,
        speed: float = 1.0,
    ) -> dict[str, Any]:
        payload = self._apply_input_mode(
            {
                "selector": selector,
                "x": x,
                "y": y,
                "target_id": target_id,
                "speed": speed,
            },
            humanize=humanize,
            input_mode=input_mode,
        )
        return self._request("POST", f"/profiles/{profile_id}/pages/hover", json=payload)

    def drag(
        self,
        profile_id: str,
        *,
        source_selector: str | None = None,
        target_selector: str | None = None,
        source_x: float | None = None,
        source_y: float | None = None,
        target_x: float | None = None,
        target_y: float | None = None,
        target_id: str = "",
        humanize: bool | str | None = None,
        input_mode: str | None = None,
        speed: float = 1.0,
    ) -> dict[str, Any]:
        payload = self._apply_input_mode(
            {
                "source_selector": source_selector,
                "target_selector": target_selector,
                "source_x": source_x,
                "source_y": source_y,
                "target_x": target_x,
                "target_y": target_y,
                "target_id": target_id,
                "speed": speed,
            },
            humanize=humanize,
            input_mode=input_mode,
        )
        return self._request("POST", f"/profiles/{profile_id}/pages/drag", json=payload)

    def scroll(
        self,
        profile_id: str,
        *,
        delta_x: float = 0.0,
        delta_y: float = 600.0,
        selector: str | None = None,
        x: float | None = None,
        y: float | None = None,
        target_id: str = "",
        humanize: bool | str | None = None,
        input_mode: str | None = None,
        speed: float = 1.0,
    ) -> dict[str, Any]:
        payload = self._apply_input_mode(
            {
                "delta_x": delta_x,
                "delta_y": delta_y,
                "selector": selector,
                "x": x,
                "y": y,
                "target_id": target_id,
                "speed": speed,
            },
            humanize=humanize,
            input_mode=input_mode,
        )
        return self._request("POST", f"/profiles/{profile_id}/pages/scroll", json=payload)

    def fill(
        self,
        profile_id: str,
        selector: str,
        value: str,
        *,
        target_id: str = "",
        clear: bool = True,
        submit: bool = False,
        humanize: bool | str | None = None,
        input_mode: str | None = None,
        speed: float = 1.0,
    ) -> dict[str, Any]:
        payload = self._apply_input_mode(
            {
                "selector": selector,
                "value": value,
                "target_id": target_id,
                "clear": clear,
                "submit": submit,
                "speed": speed,
            },
            humanize=humanize,
            input_mode=input_mode,
        )
        return self._request("POST", f"/profiles/{profile_id}/pages/fill", json=payload)

    def press_key(
        self,
        profile_id: str,
        key: str,
        *,
        target_id: str = "",
        humanize: bool | str | None = None,
        input_mode: str | None = None,
        speed: float = 1.0,
    ) -> dict[str, Any]:
        payload = self._apply_input_mode(
            {"key": key, "target_id": target_id, "speed": speed},
            humanize=humanize,
            input_mode=input_mode,
        )
        return self._request("POST", f"/profiles/{profile_id}/pages/press", json=payload)

    def activate_page(self, profile_id: str, target_id: str = "") -> dict[str, Any]:
        return self._request("POST", f"/profiles/{profile_id}/pages/activate", json={"target_id": target_id})

    def handle_dialog(
        self,
        profile_id: str,
        *,
        accept: bool = False,
        prompt_text: str = "",
        target_id: str = "",
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/profiles/{profile_id}/pages/dialog",
            json={"accept": accept, "prompt_text": prompt_text, "target_id": target_id},
        )

    def set_download_dir(
        self,
        profile_id: str,
        download_dir: str,
        *,
        behavior: str = "allow",
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/profiles/{profile_id}/pages/download-dir",
            json={"download_dir": download_dir, "behavior": behavior},
        )

    @contextmanager
    def download_scope(self, profile_id: str, download_dir: str) -> Iterator[bool]:
        """Hold the browser download override for the lifetime of a callback."""
        with self._client.stream(
            "POST", f"/profiles/{profile_id}/pages/download-dir",
            json={"download_dir": download_dir, "scope": "callback-v1"},
        ) as response:
            if response.status_code >= 400:
                response.read()
                self._check_api_response(response)
            media_type = response.headers.get("content-type", "").split(";")[0]
            if media_type == "application/json":
                # Older services acknowledge the directory but cannot hold the CDP connection.
                response.read()
                try:
                    body = response.json()
                except ValueError:
                    body = None
                receipt = body.get("data") if isinstance(body, dict) else None
                destination = str(Path(download_dir).expanduser().resolve())
                if (
                    isinstance(receipt, dict) and receipt.get("behavior") == "allow"
                    and receipt.get("download_dir") == destination
                ):
                    yield False
                    return
            if media_type != "application/x-moltskin-download-scope":
                raise MoltskinError(
                    "DOWNLOAD_SCOPE_UNSUPPORTED", "The service did not acknowledge the download directory.",
                )
            # Keep the iterator alive with the response: closing its transport drops the override.
            lines = response.iter_lines()
            if next(lines, None) != "ready-v1":
                raise MoltskinError("DOWNLOAD_SCOPE_CLOSED", "The download service disconnected before the callback.")
            yield True

    def download_click(
        self,
        profile_id: str,
        selector: str | None = None,
        *,
        download_dir: str = "",
        x: float | None = None,
        y: float | None = None,
        target_id: str = "",
        humanize: bool | str | None = None,
        input_mode: str | None = None,
        speed: float = 1.0,
        timeout: float = 30.0,
        stage_to_media_vault: bool = False,
    ) -> dict[str, Any]:
        eff_timeout = float(timeout or 30.0)
        payload = self._apply_input_mode(
            {
                "selector": selector,
                "download_dir": download_dir,
                "x": x,
                "y": y,
                "target_id": target_id,
                "speed": speed,
                "timeout": eff_timeout,
                "stage_to_media_vault": bool(stage_to_media_vault),
            },
            humanize=humanize,
            input_mode=input_mode,
        )
        req_kwargs: dict[str, Any] = {"json": payload}
        if eff_timeout > 150.0:
            req_kwargs["timeout"] = max(180.0, eff_timeout + 30.0)
        return self._request("POST", f"/profiles/{profile_id}/pages/download", **req_kwargs)

    def raw_cdp(
        self,
        profile_id: str,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        target_id: str = "",
        browser_level: bool = False,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/profiles/{profile_id}/pages/cdp",
            json={
                "method": method,
                "params": params or {},
                "target_id": target_id,
                "browser_level": browser_level,
            },
        )

    def evaluate(
        self,
        profile_id: str,
        expression: str,
        *,
        target_id: str = "",
        isolated: bool = False,
        await_promise: bool = True,
    ) -> Any:
        return self._request(
            "POST",
            f"/profiles/{profile_id}/pages/evaluate",
            json={
                "expression": expression,
                "target_id": target_id,
                "isolated": isolated,
                "await_promise": await_promise,
            },
        )

    def screenshot(
        self,
        profile_id: str,
        *,
        target_id: str = "",
        full_page: bool = False,
        format: str = "png",
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/profiles/{profile_id}/pages/screenshot",
            json={"target_id": target_id, "full_page": full_page, "format": format},
        )

    def upload_files(
        self,
        profile_id: str,
        files: list[str],
        *,
        selector: str = "input[type='file']",
        target_id: str = "",
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/profiles/{profile_id}/pages/upload",
            json={"files": files, "selector": selector, "target_id": target_id},
        )

    # MCP-matching method aliases for ergonomic parity ------------------------
    upload_file_to_page = upload_files
    navigate_page = navigate
    snapshot_page = snapshot
    click_page = click
    hover_page = hover
    drag_page = drag
    scroll_page = scroll
    wait_for_page = wait_for
    fill_page = fill
    evaluate_page = evaluate
    screenshot_page = screenshot
