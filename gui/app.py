import os
from pathlib import Path
import flet as ft

from backend.vault_manager import SmartVaultManager
from gui.desktop_daemon import DesktopVaultDaemon
from gui.views.security_view import SecurityView
from gui.views.sync_view import SyncView
from gui.views.unlock_view import UnlockView
from gui.views.vault_view import VaultView


class VaultApp:
    def __init__(self, page: ft.Page, data_dir: Path):
        self.page = page
        self.data_dir = data_dir
        self.vault_mgr = SmartVaultManager(data_dir)
        self.daemon = DesktopVaultDaemon(
            vault_mgr=self.vault_mgr,
            auto_lock_minutes=15,
            on_lock_state_changed=self._on_daemon_lock_changed,
            on_vault_updated=self._on_daemon_vault_updated,
        )
        self.current_tab = 0

        self.unlock_view = UnlockView(
            self.page,
            self.vault_mgr,
            self._handle_unlocked,
            on_reset=self._handle_vault_reset,
        )
        self.vault_view = VaultView(self.page, self.vault_mgr, self._show_snack)
        self.sync_view = SyncView(
            self.page,
            self.vault_mgr,
            on_synced=self.vault_view.refresh,
            notify=self._show_snack,
        )
        self.security_view = SecurityView(
            self.page,
            self.vault_mgr,
            self.daemon,
            on_lock_now=self._handle_lock_now,
            notify=self._show_snack,
        )

        self.content_area = ft.Container(expand=True, padding=20)
        self.nav_rail = ft.NavigationRail(
            selected_index=0,
            label_type=ft.NavigationRailLabelType.ALL,
            min_width=84,
            min_extended_width=180,
            destinations=[
                ft.NavigationRailDestination(
                    icon=ft.Icons.LOCK_OUTLINE,
                    selected_icon=ft.Icons.LOCK_OPEN,
                    label="密碼庫",
                ),
                ft.NavigationRailDestination(
                    icon=ft.Icons.SYNC_ALT,
                    selected_icon=ft.Icons.SYNC,
                    label="P2P 同步",
                ),
                ft.NavigationRailDestination(
                    icon=ft.Icons.SHIELD_OUTLINED,
                    selected_icon=ft.Icons.SHIELD,
                    label="安全設定",
                ),
            ],
            on_change=self._on_nav_change,
        )
        self.nav_bar = ft.NavigationBar(
            selected_index=0,
            destinations=[
                ft.NavigationBarDestination(icon=ft.Icons.LOCK_OUTLINE, label="密碼庫"),
                ft.NavigationBarDestination(icon=ft.Icons.SYNC_ALT, label="P2P 同步"),
                ft.NavigationBarDestination(icon=ft.Icons.SHIELD_OUTLINED, label="安全設定"),
            ],
            on_change=self._on_nav_change,
            visible=False,
        )

    def mount(self) -> None:
        self.page.title = "Zero-Knowledge Edge-AI Vault"
        self.page.theme_mode = ft.ThemeMode.DARK
        self.page.padding = 0
        if self.page.platform in (ft.PagePlatform.WINDOWS, ft.PagePlatform.LINUX, ft.PagePlatform.MACOS):
            self.page.window.width = 1040
            self.page.window.height = 700
            self.page.window.min_width = 760
            self.page.window.min_height = 540

        self.page.on_resize = self._on_resize
        self.daemon.start()
        self._render_shell()
        self._apply_responsive_layout()

    def _is_mobile_width(self) -> bool:
        width = self.page.width or 1040
        return width < 720

    def _on_resize(self, _e) -> None:
        self._apply_responsive_layout()

    def _apply_responsive_layout(self) -> None:
        if not self.vault_mgr.is_unlocked:
            return
        mobile = self._is_mobile_width()
        self.nav_rail.visible = not mobile
        self.nav_bar.visible = mobile
        self.page.update()

    def _show_snack(self, message: str, is_error: bool = False) -> None:
        snack = ft.SnackBar(
            content=ft.Text(message, color=ft.Colors.WHITE),
            bgcolor=ft.Colors.RED_700 if is_error else ft.Colors.TEAL_700,
        )
        if hasattr(self.page, "show_dialog"):
            self.page.show_dialog(snack)
        elif hasattr(self.page, "open"):
            self.page.open(snack)
        else:
            self.page.overlay.append(snack)
            snack.open = True
            self.page.update()

    def _handle_unlocked(self) -> None:
        self.daemon.notify_unlocked()
        self.current_tab = 0
        self.nav_rail.selected_index = 0
        self.nav_bar.selected_index = 0
        self._render_shell()
        self._apply_responsive_layout()

    def _handle_vault_reset(self) -> None:
        self._render_shell()
        self._show_snack("已重置密碼庫，請設定新的主密碼")

    def _handle_lock_now(self) -> None:
        self.sync_view.stop_host_if_running()
        self.daemon.lock_now(reason="user_manual")
        self._render_shell()

    def _on_daemon_lock_changed(self, is_unlocked: bool) -> None:
        if not is_unlocked:
            self.sync_view.stop_host_if_running()
            async def _ui_lock():
                self._render_shell()
                self._show_snack("密碼庫已自動上鎖並清零記憶體金鑰")
            self.page.run_task(_ui_lock)

    def _on_daemon_vault_updated(self) -> None:
        async def _ui_refresh():
            if self.vault_mgr.is_unlocked and self.current_tab == 0:
                self.vault_view.refresh()
                self._show_snack("已從瀏覽器自動儲存／更新網頁憑證")
        self.page.run_task(_ui_refresh)

    def _on_nav_change(self, e) -> None:
        self.current_tab = e.control.selected_index
        self.nav_rail.selected_index = self.current_tab
        self.nav_bar.selected_index = self.current_tab
        self._render_active_tab()
        self.page.update()

    def _render_active_tab(self) -> None:
        if self.current_tab == 0:
            self.content_area.content = self.vault_view.build()
        elif self.current_tab == 1:
            self.content_area.content = self.sync_view.build()
        else:
            self.content_area.content = self.security_view.build()

    def _render_shell(self) -> None:
        self.page.controls.clear()

        if not self.vault_mgr.is_unlocked:
            self.page.appbar = None
            self.page.navigation_bar = None
            self.page.add(
                ft.Container(
                    content=self.unlock_view.build(),
                    alignment=ft.Alignment(0, 0),
                    expand=True,
                    padding=24,
                )
            )
            self.page.update()
            return

        ipc_label = "Named Pipe 常駐中" if os.name == "nt" else "Unix Socket 常駐中"
        self.page.appbar = ft.AppBar(
            leading=ft.Icon(ft.Icons.VERIFIED_USER, color=ft.Colors.TEAL_400),
            title=ft.Text("Zero-Knowledge Edge-AI Vault", size=18, weight=ft.FontWeight.W_600),
            bgcolor=ft.Colors.SURFACE_CONTAINER_HIGHEST,
            actions=[
                ft.Container(
                    content=ft.Row(
                        [
                            ft.Icon(ft.Icons.CIRCLE, size=10, color=ft.Colors.GREEN_400),
                            ft.Text(ipc_label, size=12, color=ft.Colors.GREY_300),
                        ],
                        spacing=6,
                    ),
                    padding=10,
                ),
                ft.IconButton(
                    icon=ft.Icons.LOCK_OUTLINE,
                    tooltip="立即上鎖並抹除記憶體金鑰",
                    on_click=lambda _: self._handle_lock_now(),
                ),
            ],
        )

        self._render_active_tab()
        self.page.navigation_bar = self.nav_bar
        self.page.add(
            ft.Row(
                [
                    self.nav_rail,
                    ft.VerticalDivider(width=1),
                    self.content_area,
                ],
                expand=True,
                spacing=0,
            )
        )
        self.page.update()