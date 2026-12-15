import asyncio
import os
from typing import Callable
import flet as ft

from backend.password_policy import check_rules, validate_master_password
from backend.vault_manager import SmartVaultManager


class UnlockView:
    def __init__(
        self,
        page: ft.Page,
        vault_mgr: SmartVaultManager,
        on_unlocked: Callable[[], None],
        on_reset: Callable[[], None] | None = None,
    ):
        self.page = page
        self.vault_mgr = vault_mgr
        self.on_unlocked = on_unlocked
        self.on_reset = on_reset
        self._busy = False

    def _open_reset_dialog(self) -> None:
        confirm_tf = ft.TextField(
            label="請輸入 RESET 以確認重置",
            hint_text="RESET",
            autofocus=True,
        )
        backup_cb = ft.Checkbox(
            label="將舊加密檔案備份至 data/backup_...（以防日後想起來密碼）",
            value=True,
        )
        err_text = ft.Text("", color=ft.Colors.RED_400, size=12)

        def close_dlg(dlg: ft.AlertDialog) -> None:
            if hasattr(self.page, "pop_dialog"):
                self.page.pop_dialog()
            elif hasattr(self.page, "close"):
                self.page.close(dlg)
            else:
                dlg.open = False
                self.page.update()

        def execute_reset(_e) -> None:
            if (confirm_tf.value or "").strip().upper() != "RESET":
                err_text.value = "請完整輸入 RESET 後再點擊確認"
                err_text.update()
                return

            self.vault_mgr.reset_vault(keep_backup=bool(backup_cb.value))
            close_dlg(dlg)
            if self.on_reset:
                self.on_reset()
            else:
                self.page.controls.clear()
                self.page.add(
                    ft.Container(
                        content=self.build(),
                        alignment=ft.Alignment(0, 0),
                        expand=True,
                        padding=24,
                    )
                )
                self.page.update()

        dlg = ft.AlertDialog(
            modal=True,
            title=ft.Row(
                [
                    ft.Icon(ft.Icons.WARNING_AMBER_ROUNDED, color=ft.Colors.AMBER_400),
                    ft.Text("重置零知識密碼庫"),
                ],
                spacing=8,
            ),
            content=ft.Container(
                width=420,
                content=ft.Column(
                    [
                        ft.Text(
                            "由於採用零知識本地加密，忘記主密碼且無法通過硬體驗證時，現有加密資料將無法解密。重置後將清除目前密碼庫與 Windows Hello 綁定並重新建立。",
                            size=13,
                            color=ft.Colors.GREY_300,
                        ),
                        confirm_tf,
                        backup_cb,
                        err_text,
                    ],
                    tight=True,
                    spacing=12,
                ),
            ),
            actions=[
                ft.TextButton("取消", on_click=lambda _: close_dlg(dlg)),
                ft.FilledButton(
                    "確認重置",
                    bgcolor=ft.Colors.RED_700,
                    color=ft.Colors.WHITE,
                    on_click=execute_reset,
                ),
            ],
        )

        # 開啟與關閉必須使用同一組 API：Flet 1.x 為 show_dialog/pop_dialog，舊版為 open/close
        if hasattr(self.page, "show_dialog"):
            self.page.show_dialog(dlg)
        elif hasattr(self.page, "open"):
            self.page.open(dlg)
        else:
            self.page.overlay.append(dlg)
            dlg.open = True
            self.page.update()

    def build(self) -> ft.Control:
        is_new = not self.vault_mgr.vault_path.exists()
        has_hw = (not is_new) and self.vault_mgr.hw_auth.is_enrolled()

        status_text = ft.Text("", color=ft.Colors.RED_400, size=13)
        spinner = ft.ProgressRing(width=20, height=20, stroke_width=2.5, visible=False)

        pwd_field = ft.TextField(
            label="主密碼 (Master Password)",
            password=True,
            can_reveal_password=True,
            autofocus=not has_hw,
            width=360,
        )
        confirm_field = ft.TextField(
            label="確認主密碼",
            password=True,
            can_reveal_password=True,
            width=360,
            visible=is_new,
        )
        enroll_hw_cb = ft.Checkbox(
            label="同時綁定 Windows Hello 硬體信任根（免重複輸入主密碼）",
            value=True,
            visible=is_new and os.name == "nt",
        )

        # 即時規則檢查清單（僅建立新密碼庫時顯示）
        rule_rows: list[tuple[ft.Icon, ft.Text]] = []
        for label, _ok in check_rules(""):
            rule_rows.append(
                (
                    ft.Icon(ft.Icons.RADIO_BUTTON_UNCHECKED, size=16, color=ft.Colors.GREY_500),
                    ft.Text(label, size=12, color=ft.Colors.GREY_500),
                )
            )
        match_icon = ft.Icon(ft.Icons.RADIO_BUTTON_UNCHECKED, size=16, color=ft.Colors.GREY_500)
        match_text = ft.Text("兩次輸入一致", size=12, color=ft.Colors.GREY_500)
        rules_panel = ft.Container(
            width=360,
            visible=is_new,
            content=ft.Column(
                [ft.Row([icon, text], spacing=6) for icon, text in rule_rows]
                + [ft.Row([match_icon, match_text], spacing=6)],
                spacing=2,
            ),
        )

        def _paint(icon: ft.Icon, text: ft.Text, ok: bool, touched: bool) -> None:
            if ok:
                icon_data, color = ft.Icons.CHECK_CIRCLE, ft.Colors.TEAL_300
            elif touched:
                icon_data, color = ft.Icons.CANCEL, ft.Colors.RED_400
            else:
                icon_data, color = ft.Icons.RADIO_BUTTON_UNCHECKED, ft.Colors.GREY_500
            icon.icon = icon_data
            icon.color = color
            text.color = color

        def refresh_rules(_e=None) -> None:
            if not is_new:
                return
            pwd = pwd_field.value or ""
            confirm = confirm_field.value or ""
            for (icon, text), (_label, ok) in zip(rule_rows, check_rules(pwd)):
                # 空白時一律顯示未檢查（否則「不含不允許字元」對空字串會顯示為通過）
                _paint(icon, text, ok and bool(pwd), touched=bool(pwd))
            _paint(match_icon, match_text, bool(pwd) and pwd == confirm, touched=bool(confirm))
            self.page.update()

        if is_new:
            pwd_field.on_change = refresh_rules
            confirm_field.on_change = refresh_rules

        def set_loading(loading: bool, msg: str = "", is_err: bool = True) -> None:
            self._busy = loading
            spinner.visible = loading
            status_text.value = msg
            status_text.color = ft.Colors.RED_400 if is_err else ft.Colors.TEAL_300
            self.page.update()

        async def handle_password_submit(_e) -> None:
            if self._busy:
                return
            pwd = pwd_field.value or ""

            if is_new:
                errors = validate_master_password(pwd)
                if errors:
                    refresh_rules()
                    set_loading(False, "主密碼不符合規則，請參考上方清單")
                    return
                if pwd != (confirm_field.value or ""):
                    set_loading(False, "兩次輸入的主密碼不一致")
                    return
                set_loading(True, "正在執行 Argon2id (128 MiB) 金鑰衍生...", is_err=False)
                try:
                    await asyncio.to_thread(
                        self.vault_mgr.initialize_new_vault,
                        pwd,
                        bool(enroll_hw_cb.value),
                    )
                    pwd_field.value = ""
                    confirm_field.value = ""
                    self._busy = False
                    self.on_unlocked()
                except Exception as exc:
                    set_loading(False, f"初始化失敗: {exc}")
            else:
                # 解鎖既有密碼庫不套用新規則，避免舊規則建立的主密碼無法解鎖
                if not pwd:
                    set_loading(False, "請輸入主密碼")
                    return
                set_loading(True, "正在衍生主金鑰並解密本地密碼庫...", is_err=False)
                try:
                    await asyncio.to_thread(self.vault_mgr.unlock_with_password, pwd)
                    pwd_field.value = ""
                    self._busy = False
                    self.on_unlocked()
                except Exception:
                    set_loading(False, "主密碼錯誤或密碼庫密文驗證失敗")

        async def handle_hw_unlock(_e) -> None:
            if self._busy:
                return
            set_loading(True, "等待 Windows Hello 生物辨識／PIN 授權...", is_err=False)
            try:
                await asyncio.to_thread(self.vault_mgr.unlock_with_windows_hello)
                self._busy = False
                self.on_unlocked()
            except PermissionError:
                set_loading(False, "已取消 Windows Hello 驗證")
            except Exception as exc:
                set_loading(False, f"硬體驗證失敗，請改用主密碼解鎖 ({exc})")

        pwd_field.on_submit = handle_password_submit
        confirm_field.on_submit = handle_password_submit

        controls: list[ft.Control] = [
            ft.Icon(ft.Icons.SHIELD_MOON, size=52, color=ft.Colors.TEAL_400),
            ft.Text(
                "建立零知識本地密碼庫" if is_new else "解鎖零知識本地密碼庫",
                size=22,
                weight=ft.FontWeight.BOLD,
            ),
            ft.Text(
                "Argon2id (128 MiB) · AES-256-GCM · 實體記憶體分頁鎖定",
                size=12,
                color=ft.Colors.GREY_400,
            ),
            ft.Divider(height=12, color=ft.Colors.TRANSPARENT),
        ]

        if has_hw:
            controls.append(
                ft.FilledButton(
                    "使用 Windows Hello 一鍵解鎖",
                    icon=ft.Icons.FINGERPRINT,
                    width=360,
                    height=44,
                    on_click=handle_hw_unlock,
                )
            )
            controls.append(ft.Text("或輸入主密碼解鎖", size=12, color=ft.Colors.GREY_500))

        controls.extend(
            [
                pwd_field,
                confirm_field,
                rules_panel,
                enroll_hw_cb,
                ft.FilledTonalButton(
                    "初始化密碼庫" if is_new else "以主密碼解鎖",
                    icon=ft.Icons.KEY,
                    width=360,
                    height=44,
                    on_click=handle_password_submit,
                ),
                ft.Row([spinner, status_text], alignment=ft.MainAxisAlignment.CENTER),
            ]
        )

        if not is_new:
            controls.extend(
                [
                    ft.Divider(height=4),
                    ft.TextButton(
                        "忘記密碼或無法使用硬體驗證？重置密碼庫",
                        icon=ft.Icons.DELETE_FOREVER_OUTLINED,
                        style=ft.ButtonStyle(color=ft.Colors.RED_400),
                        on_click=lambda _: self._open_reset_dialog(),
                    ),
                ]
            )

        return ft.Card(
            content=ft.Container(
                width=440,
                padding=32,
                content=ft.Column(
                    controls,
                    horizontal_alignment=ft.CrossAxisAlignment.CENTER,
                    spacing=14,
                ),
            )
        )