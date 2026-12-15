import asyncio
import ctypes
try:
    from ctypes import wintypes
except (ImportError, ValueError):  # 非 Windows（如 Android）的部分 Python 版本無法載入 wintypes
    wintypes = None
import datetime
import os
import secrets
import string
import time
from typing import Callable
import flet as ft

from backend.vault_manager import SmartVaultManager


def _win32_clipboard_apis():
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = wintypes.LPVOID
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalUnlock.restype = wintypes.BOOL
    kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalFree.restype = wintypes.HGLOBAL

    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.EmptyClipboard.argtypes = []
    user32.EmptyClipboard.restype = wintypes.BOOL
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = wintypes.BOOL
    user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
    user32.SetClipboardData.restype = wintypes.HANDLE
    user32.GetClipboardData.argtypes = [wintypes.UINT]
    user32.GetClipboardData.restype = wintypes.HANDLE
    user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
    user32.RegisterClipboardFormatW.restype = wintypes.UINT
    return user32, kernel32


def _set_windows_secure_clipboard(text: str, exclude_history: bool = True) -> bool:
    if os.name != "nt":
        return False
    user32, kernel32 = _win32_clipboard_apis()
    CF_UNICODETEXT = 13
    GMEM_MOVEABLE = 0x0002

    opened = False
    for _ in range(5):
        if user32.OpenClipboard(None):
            opened = True
            break
        time.sleep(0.01)
    if not opened:
        return False

    try:
        user32.EmptyClipboard()
        encoded = text.encode("utf-16-le") + b"\x00\x00"
        h_text = kernel32.GlobalAlloc(GMEM_MOVEABLE, len(encoded))
        if not h_text:
            return False
        ptr = kernel32.GlobalLock(h_text)
        ctypes.memmove(ptr, encoded, len(encoded))
        kernel32.GlobalUnlock(h_text)
        if not user32.SetClipboardData(CF_UNICODETEXT, h_text):
            kernel32.GlobalFree(h_text)
            return False

        if exclude_history:
            for fmt_name in ("CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"):
                cf_id = user32.RegisterClipboardFormatW(fmt_name)
                if cf_id:
                    h_flag = kernel32.GlobalAlloc(GMEM_MOVEABLE, 4)
                    if h_flag:
                        f_ptr = kernel32.GlobalLock(h_flag)
                        ctypes.memmove(f_ptr, ctypes.byref(ctypes.c_uint32(0)), 4)
                        kernel32.GlobalUnlock(h_flag)
                        if not user32.SetClipboardData(cf_id, h_flag):
                            kernel32.GlobalFree(h_flag)
        return True
    finally:
        user32.CloseClipboard()


def _clear_windows_clipboard_if_match(expected_text: str) -> None:
    if os.name != "nt":
        return
    user32, kernel32 = _win32_clipboard_apis()
    CF_UNICODETEXT = 13

    if not user32.OpenClipboard(None):
        return
    try:
        h_data = user32.GetClipboardData(CF_UNICODETEXT)
        if not h_data:
            return
        ptr = kernel32.GlobalLock(h_data)
        if not ptr:
            return
        try:
            current = ctypes.wstring_at(ptr)
        finally:
            kernel32.GlobalUnlock(h_data)

        if current == expected_text:
            user32.EmptyClipboard()
    finally:
        user32.CloseClipboard()


def _generate_strong_password(length: int = 20) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*-_=+"
    while True:
        pwd = "".join(secrets.choice(alphabet) for _ in range(length))
        if (
            any(c.islower() for c in pwd)
            and any(c.isupper() for c in pwd)
            and any(c.isdigit() for c in pwd)
            and any(c in "!@#$%^&*-_=+" for c in pwd)
        ):
            return pwd


class VaultView:
    def __init__(
        self,
        page: ft.Page,
        vault_mgr: SmartVaultManager,
        notify: Callable[[str, bool], None],
    ):
        self.page = page
        self.vault_mgr = vault_mgr
        self.notify = notify
        self.search_query = ""
        self._revealed_ids: set[str] = set()
        self._expanded_history_ids: set[str] = set()
        self._revealed_history_keys: set[str] = set()
        self._list_col = ft.Column(spacing=12, scroll=ft.ScrollMode.AUTO, expand=True)

    def _copy_with_auto_clear(self, secret_text: str, label: str, auto_clear: bool = True) -> None:
        async def _write_clip(val: str) -> None:
            if os.name == "nt" and _set_windows_secure_clipboard(val, exclude_history=auto_clear):
                return
            if hasattr(ft, "Clipboard"):
                await ft.Clipboard().set(val)
            elif hasattr(self.page, "set_clipboard"):
                self.page.set_clipboard(val)

        self.page.run_task(_write_clip, secret_text)
        self.notify(
            f"已複製{label}" + ("（已排除系統剪貼簿歷史，20 秒後自動清空）" if auto_clear else ""),
            False,
        )
        if auto_clear:
            async def _clear_task():
                await asyncio.sleep(20)
                if os.name == "nt":
                    _clear_windows_clipboard_if_match(secret_text)
                elif hasattr(ft, "Clipboard"):
                    await ft.Clipboard().set("")
            self.page.run_task(_clear_task)

    def _open_edit_dialog(self, entry: dict | None = None) -> None:
        is_edit = entry is not None
        domain_tf = ft.TextField(
            label="網域 / 識別名稱 (例如 github.com)",
            value=entry["domain"] if is_edit else "",
            autofocus=True,
        )
        user_tf = ft.TextField(
            label="帳號 / Email",
            value=entry["username"] if is_edit else "",
        )
        pwd_tf = ft.TextField(
            label="密碼",
            value=entry["password"] if is_edit else "",
            password=True,
            can_reveal_password=True,
            expand=True,
        )
        err_lbl = ft.Text("", color=ft.Colors.RED_400, size=12)

        def fill_random(_e) -> None:
            pwd_tf.value = _generate_strong_password(20)
            pwd_tf.password = False
            pwd_tf.update()

        def close_dlg(dlg: ft.AlertDialog) -> None:
            if hasattr(self.page, "pop_dialog"):
                self.page.pop_dialog()
            elif hasattr(self.page, "close"):
                self.page.close(dlg)
            else:
                dlg.open = False
            self.page.update()

        def save_entry(_e) -> None:
            dom = (domain_tf.value or "").strip()
            usr = (user_tf.value or "").strip()
            pwd = pwd_tf.value or ""
            if not dom or not pwd:
                err_lbl.value = "網域與密碼不可為空"
                err_lbl.update()
                return
            try:
                self.vault_mgr.add_or_update_credential(
                    domain=dom,
                    username=usr,
                    password=pwd,
                    item_id=entry["id"] if is_edit else None,
                )
                close_dlg(dlg)
                self.refresh()
                self.notify("已更新憑證（舊密碼已保留 30 天）" if is_edit else "已新增加密憑證", False)
            except Exception as exc:
                err_lbl.value = f"儲存失敗: {exc}"
                err_lbl.update()

        dlg = ft.AlertDialog(
            modal=True,
            title=ft.Text("編輯憑證" if is_edit else "新增憑證"),
            content=ft.Container(
                width=420,
                content=ft.Column(
                    [
                        domain_tf,
                        user_tf,
                        ft.Row(
                            [
                                pwd_tf,
                                ft.IconButton(
                                    icon=ft.Icons.CASINO_OUTLINED,
                                    tooltip="產生 20 位高強度隨機密碼",
                                    on_click=fill_random,
                                ),
                            ],
                            spacing=6,
                        ),
                        err_lbl,
                    ],
                    tight=True,
                    spacing=12,
                ),
            ),
            actions=[
                ft.TextButton("取消", on_click=lambda _: close_dlg(dlg)),
                ft.FilledButton("儲存", on_click=save_entry),
            ],
        )

        if hasattr(self.page, "show_dialog"):
            self.page.show_dialog(dlg)
        elif hasattr(self.page, "open"):
            self.page.open(dlg)
        else:
            self.page.overlay.append(dlg)
            dlg.open = True
            self.page.update()

    def _build_history_panel(self, entry: dict) -> ft.Control:
        history = entry.get("history") or []
        if not history:
            return ft.Container()

        item_id = entry["id"]
        is_expanded = item_id in self._expanded_history_ids

        def toggle_expand(_e) -> None:
            if item_id in self._expanded_history_ids:
                self._expanded_history_ids.remove(item_id)
            else:
                self._expanded_history_ids.add(item_id)
            self.refresh()

        rows: list[ft.Control] = []
        if is_expanded:
            for h in reversed(history):
                h_key = f"{item_id}:{h['index']}"
                revealed = h_key in self._revealed_history_keys
                dt_str = datetime.datetime.fromtimestamp(h["archived_at"]).strftime("%Y-%m-%d %H:%M")

                def make_toggle_h(key: str):
                    def _fn(_e):
                        if key in self._revealed_history_keys:
                            self._revealed_history_keys.remove(key)
                        else:
                            self._revealed_history_keys.add(key)
                        self.refresh()
                    return _fn

                def make_restore_h(cid: str, idx: int):
                    def _fn(_e):
                        self.vault_mgr.restore_history_version(cid, idx)
                        self.refresh()
                        self.notify("已將舊密碼還原為目前啟用密碼", False)
                    return _fn

                rows.append(
                    ft.Container(
                        bgcolor=ft.Colors.SURFACE_CONTAINER_LOW,
                        border_radius=8,
                        padding=10,
                        content=ft.Row(
                            [
                                ft.Column(
                                    [
                                        ft.Text(
                                            h["password"] if revealed else "••••••••••••",
                                            weight=ft.FontWeight.W_500,
                                            size=13,
                                        ),
                                        ft.Text(
                                            f"封存於 {dt_str} · 剩餘 {h['remaining_days']} 天自動銷毀",
                                            size=11,
                                            color=ft.Colors.AMBER_300,
                                        ),
                                    ],
                                    spacing=2,
                                    expand=True,
                                ),
                                ft.IconButton(
                                    icon=ft.Icons.VISIBILITY_OFF if revealed else ft.Icons.VISIBILITY,
                                    icon_size=18,
                                    tooltip="顯示／隱藏舊密碼",
                                    on_click=make_toggle_h(h_key),
                                ),
                                ft.IconButton(
                                    icon=ft.Icons.COPY,
                                    icon_size=18,
                                    tooltip="複製舊密碼",
                                    on_click=lambda _e, p=h["password"]: self._copy_with_auto_clear(p, "歷史舊密碼"),
                                ),
                                ft.TextButton(
                                    "還原",
                                    icon=ft.Icons.RESTORE,
                                    on_click=make_restore_h(item_id, h["index"]),
                                ),
                            ],
                            alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                        ),
                    )
                )

        return ft.Column(
            [
                ft.Divider(height=8),
                ft.Row(
                    [
                        ft.Icon(ft.Icons.HISTORY, size=16, color=ft.Colors.AMBER_400),
                        ft.Text(
                            f"30 天內歷史舊密碼（共 {len(history)} 筆）",
                            size=12,
                            color=ft.Colors.AMBER_300,
                        ),
                        ft.TextButton(
                            "收合紀錄" if is_expanded else "檢視／還原舊密碼",
                            on_click=toggle_expand,
                        ),
                    ],
                    spacing=6,
                ),
                *rows,
            ],
            spacing=6,
        )

    def _build_entry_card(self, entry: dict) -> ft.Control:
        item_id = entry["id"]
        revealed = item_id in self._revealed_ids

        def toggle_reveal(_e) -> None:
            if item_id in self._revealed_ids:
                self._revealed_ids.remove(item_id)
            else:
                self._revealed_ids.add(item_id)
            self.refresh()

        def delete_item(_e) -> None:
            self.vault_mgr.delete_credential(item_id)
            self.refresh()
            self.notify("已標記刪除憑證（Tombstone）", False)

        return ft.Card(
            content=ft.Container(
                padding=16,
                content=ft.Column(
                    [
                        ft.Row(
                            [
                                ft.Column(
                                    [
                                        ft.Text(entry["domain"], size=16, weight=ft.FontWeight.BOLD),
                                        ft.Text(
                                            entry["username"] or "(無帳號名稱)",
                                            size=13,
                                            color=ft.Colors.GREY_400,
                                        ),
                                        ft.Text(
                                            entry["password"] if revealed else "••••••••••••",
                                            size=13,
                                            color=ft.Colors.TEAL_300 if revealed else ft.Colors.GREY_500,
                                        ),
                                    ],
                                    spacing=3,
                                    expand=True,
                                ),
                                ft.Row(
                                    [
                                        ft.IconButton(
                                            icon=ft.Icons.VISIBILITY_OFF if revealed else ft.Icons.VISIBILITY,
                                            tooltip="顯示／隱藏密碼",
                                            on_click=toggle_reveal,
                                        ),
                                        ft.IconButton(
                                            icon=ft.Icons.PERSON_OUTLINE,
                                            tooltip="複製帳號",
                                            on_click=lambda _e, u=entry["username"]: self._copy_with_auto_clear(
                                                u, "帳號", auto_clear=False
                                            ),
                                        ),
                                        ft.IconButton(
                                            icon=ft.Icons.KEY,
                                            tooltip="複製密碼",
                                            on_click=lambda _e, p=entry["password"]: self._copy_with_auto_clear(
                                                p, "密碼", auto_clear=True
                                            ),
                                        ),
                                        ft.IconButton(
                                            icon=ft.Icons.EDIT_OUTLINED,
                                            tooltip="編輯",
                                            on_click=lambda _e, item=entry: self._open_edit_dialog(item),
                                        ),
                                        ft.IconButton(
                                            icon=ft.Icons.DELETE_OUTLINE,
                                            icon_color=ft.Colors.RED_400,
                                            tooltip="刪除",
                                            on_click=delete_item,
                                        ),
                                    ],
                                    spacing=2,
                                ),
                            ],
                            alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                        ),
                        self._build_history_panel(entry),
                    ],
                    spacing=6,
                ),
            )
        )

    def refresh(self) -> None:
        if not self.vault_mgr.is_unlocked:
            return
        entries = self.vault_mgr.list_all_entries()
        q = self.search_query.lower().strip()
        if q:
            entries = [
                e for e in entries if q in e["domain"].lower() or q in e["username"].lower()
            ]

        self._list_col.controls.clear()
        if not entries:
            self._list_col.controls.append(
                ft.Container(
                    padding=36,
                    alignment=ft.Alignment(0, 0),
                    content=ft.Text(
                        "目前無符合條件的憑證紀錄，可點擊右上角「新增憑證」或在瀏覽器登入自動儲存。",
                        color=ft.Colors.GREY_400,
                    ),
                )
            )
        else:
            for item in entries:
                self._list_col.controls.append(self._build_entry_card(item))
        self.page.update()

    def build(self) -> ft.Control:
        def on_search_change(e) -> None:
            self.search_query = e.control.value or ""
            self.refresh()

        header = ft.Row(
            [
                ft.TextField(
                    hint_text="搜尋網域或帳號...",
                    prefix_icon=ft.Icons.SEARCH,
                    value=self.search_query,
                    on_change=on_search_change,
                    expand=True,
                ),
                ft.FilledButton(
                    "新增憑證",
                    icon=ft.Icons.ADD,
                    height=46,
                    on_click=lambda _: self._open_edit_dialog(None),
                ),
            ],
            spacing=12,
        )
        self.refresh()
        return ft.Column([header, self._list_col], expand=True, spacing=14)