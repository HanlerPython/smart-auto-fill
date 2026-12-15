import os
from typing import Callable
import flet as ft

from backend.vault_manager import SmartVaultManager
from gui.desktop_daemon import DesktopVaultDaemon


class SecurityView:
    def __init__(
        self,
        page: ft.Page,
        vault_mgr: SmartVaultManager,
        daemon: DesktopVaultDaemon,
        on_lock_now: Callable[[], None],
        notify: Callable[[str, bool], None],
    ):
        self.page = page
        self.vault_mgr = vault_mgr
        self.daemon = daemon
        self.on_lock_now = on_lock_now
        self.notify = notify

    def build(self) -> ft.Control:
        mem_api = "Windows VirtualLock (實體分頁鎖定)" if os.name == "nt" else "POSIX mlock (實體分頁鎖定)"
        ipc_api = (
            r"Windows Named Pipe (\\.\pipe\ZKVaultDaemonIPC, 僅限目前使用者 SID)"
            if os.name == "nt"
            else "Unix Domain Socket (權限 0600)"
        )
        hw_status = "已綁定硬體信任根" if self.vault_mgr.hw_auth.is_enrolled() else "尚未綁定"

        timeout_dropdown = ft.Dropdown(
            label="背景閒置自動上鎖時間",
            value=str(self.daemon.auto_lock_minutes),
            width=280,
            options=[
                ft.dropdown.Option("5", "5 分鐘"),
                ft.dropdown.Option("15", "15 分鐘（預設）"),
                ft.dropdown.Option("30", "30 分鐘"),
                ft.dropdown.Option("60", "60 分鐘"),
                ft.dropdown.Option("0", "永不自動逾時（僅螢幕鎖定時上鎖）"),
            ],
            on_select=lambda e: (
                self.daemon.set_auto_lock_minutes(int(e.control.value or 15)),
                self.notify("已更新閒置自動上鎖策略", False),
            ),
        )

        def run_manual_gc(_e) -> None:
            report = self.vault_mgr.run_gc(trusted_devices=[self.vault_mgr.device_id], retention_days=30)
            self.notify(f"已完成 CRDT 垃圾回收與 30 天歷史密碼清理: {report}", False)

        return ft.Column(
            [
                ft.Card(
                    content=ft.Container(
                        padding=20,
                        content=ft.Column(
                            [
                                ft.Text("執行期記憶體與 IPC 安全防護狀態", size=16, weight=ft.FontWeight.BOLD),
                                ft.ListTile(
                                    leading=ft.Icon(ft.Icons.MEMORY, color=ft.Colors.TEAL_400),
                                    title=ft.Text("主金鑰實體記憶體鎖定"),
                                    subtitle=ft.Text(f"{mem_api} · 裝置識別碼: {self.vault_mgr.device_id}"),
                                ),
                                ft.ListTile(
                                    leading=ft.Icon(ft.Icons.VPN_KEY, color=ft.Colors.TEAL_400),
                                    title=ft.Text("本地擴充功能通訊隔離"),
                                    subtitle=ft.Text(ipc_api),
                                ),
                                ft.ListTile(
                                    leading=ft.Icon(ft.Icons.FINGERPRINT, color=ft.Colors.TEAL_400),
                                    title=ft.Text("Windows Hello 無密碼解鎖狀態"),
                                    subtitle=ft.Text(hw_status),
                                ),
                            ],
                            spacing=4,
                        ),
                    )
                ),
                ft.Card(
                    content=ft.Container(
                        padding=20,
                        content=ft.Column(
                            [
                                ft.Text("自動上鎖與資料保留策略", size=16, weight=ft.FontWeight.BOLD),
                                ft.Text(
                                    "Windows 系統鎖定畫面 (Win + L) 時將立即清零實體記憶體金鑰；網頁更新密碼時自動保留舊密碼 30 天。",
                                    size=12,
                                    color=ft.Colors.GREY_400,
                                ),
                                timeout_dropdown,
                                ft.Row(
                                    [
                                        ft.FilledButton(
                                            "立即上鎖並抹除記憶體",
                                            icon=ft.Icons.LOCK,
                                            on_click=lambda _: self.on_lock_now(),
                                        ),
                                        ft.OutlinedButton(
                                            "執行 30 天過期歷史與墓碑清理",
                                            icon=ft.Icons.CLEANING_SERVICES,
                                            on_click=run_manual_gc,
                                        ),
                                    ],
                                    spacing=12,
                                ),
                            ],
                            spacing=12,
                        ),
                    )
                ),
            ],
            spacing=16,
            scroll=ft.ScrollMode.AUTO,
            expand=True,
        )