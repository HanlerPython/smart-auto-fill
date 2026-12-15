import asyncio
import io
import threading
from typing import Callable
import flet as ft

from backend.p2p_sync import P2PSyncNode
from backend.vault_manager import SmartVaultManager


def _build_qr_bytes(data: str) -> bytes | None:
    try:
        import qrcode
        img = qrcode.make(data)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return buf.getvalue()
    except Exception:
        return None


def _summarize_merge(stats: dict) -> tuple[int, int]:
    """將 CRDT merge_remote_state 的統計轉為（新增, 更新）筆數"""
    added = len(stats.get("inserted", []))
    updated = len(stats.get("causal_updated", [])) + len(stats.get("conflict_resolved", []))
    return added, updated


class SyncView:
    def __init__(
        self,
        page: ft.Page,
        vault_mgr: SmartVaultManager,
        on_synced: Callable[[], None],
        notify: Callable[[str, bool], None],
    ):
        self.page = page
        self.vault_mgr = vault_mgr
        self.on_synced = on_synced
        self.notify = notify
        self._host_node: P2PSyncNode | None = None
        self._pairing_uri = ""

    @staticmethod
    def _stop_node(node: P2PSyncNode) -> None:
        try:
            node.stop()
        except Exception:
            pass

    def stop_host_if_running(self, wait: bool = False) -> None:
        """停止同步接收端。zeroconf 的同步 API 不可在 Flet 的事件迴圈執行緒上呼叫
        （會卡住並拋出 EventLoopBlocked），因此一律在背景執行緒停止；wait=True 時等待完成。"""
        node = self._host_node
        self._host_node = None
        self._pairing_uri = ""
        if node is None:
            return
        if wait:
            self._stop_node(node)
        else:
            threading.Thread(target=self._stop_node, args=(node,), daemon=True).start()

    def build(self) -> ft.Control:
        uri_display = ft.TextField(
            label="帶外配對 URI (X25519 公鑰 + 區域網路端點)",
            value=self._pairing_uri,
            read_only=True,
            multiline=True,
            min_lines=2,
            max_lines=3,
            expand=True,
        )
        qr_bytes = _build_qr_bytes(self._pairing_uri) if self._pairing_uri else None
        qr_holder = ft.Container(
            content=ft.Image(src=qr_bytes, width=180, height=180) if qr_bytes else None,
            visible=bool(qr_bytes),
        )
        peer_uri_input = ft.TextField(
            label="貼上對端裝置的配對 URI",
            hint_text="saf-pair://...",
            expand=True,
        )
        sync_log = ft.Text("", size=13, color=ft.Colors.TEAL_300)

        def on_host_synced(stats: dict) -> None:
            # 由背景執行緒呼叫：切回 UI 事件迴圈更新畫面
            added, updated = _summarize_merge(stats)

            async def _ui() -> None:
                sync_log.value = f"已接收對端同步：新增 {added} 筆、更新 {updated} 筆"
                self.on_synced()
                self.notify(f"對端裝置已完成同步（新增 {added} 筆、更新 {updated} 筆）", False)
                self.page.update()

            self.page.run_task(_ui)

        def _start_host_blocking():
            # 於背景執行緒執行：先確實停止舊的接收端（避免 mDNS 名稱衝突），再啟動新的
            self.stop_host_if_running(wait=True)
            return self.vault_mgr.start_p2p_sync_host(on_synced=on_host_synced)

        async def start_host(_e) -> None:
            try:
                node, uri = await asyncio.to_thread(_start_host_blocking)
                self._host_node = node
                self._pairing_uri = uri
                uri_display.value = uri
                png_bytes = _build_qr_bytes(uri)
                if png_bytes:
                    qr_holder.content = ft.Image(src=png_bytes, width=180, height=180)
                    qr_holder.visible = True
                self.page.update()
                self.notify("已啟動區域網路 mDNS 與 X25519 同步接收端", False)
            except Exception as exc:
                detail = str(exc) or type(exc).__name__
                self.notify(f"啟動同步服務失敗: {detail}", True)

        def stop_host(_e) -> None:
            self.stop_host_if_running()
            uri_display.value = ""
            qr_holder.content = None
            qr_holder.visible = False
            self.page.update()
            self.notify("已停止 P2P 同步服務", False)

        def copy_uri(_e) -> None:
            if not self._pairing_uri:
                return

            async def _write_clip() -> None:
                if hasattr(ft, "Clipboard"):
                    await ft.Clipboard().set(self._pairing_uri)
                elif hasattr(self.page, "set_clipboard"):
                    self.page.set_clipboard(self._pairing_uri)

            self.page.run_task(_write_clip)
            self.notify("已複製配對 URI", False)

        async def run_client_sync(_e) -> None:
            target_uri = (peer_uri_input.value or "").strip()
            if not target_uri:
                self.notify("請先輸入對端裝置的配對 URI", True)
                return
            sync_log.value = "正在進行 X25519 金鑰交換與 CRDT 狀態合併..."
            self.page.update()
            try:
                stats = await asyncio.to_thread(self.vault_mgr.sync_as_client, target_uri)
                added, updated = _summarize_merge(stats)
                sync_log.value = f"同步完成：新增 {added} 筆、更新 {updated} 筆（含 30 天歷史紀錄）"
                self.on_synced()
                self.notify("跨裝置 CRDT 密碼庫同步完成", False)
            except Exception as exc:
                detail = str(exc) or type(exc).__name__
                sync_log.value = f"同步失敗: {detail}"
                self.notify(f"P2P 同步失敗: {detail}", True)
            self.page.update()

        host_card = ft.Card(
            content=ft.Container(
                padding=20,
                content=ft.Column(
                    [
                        ft.Text("模式 A：開放本機供其他裝置同步（Host）", size=16, weight=ft.FontWeight.BOLD),
                        ft.Text(
                            "僅透過區域網路點對點傳輸，全程以 X25519 暫時金鑰加密，不經過任何雲端伺服器。",
                            size=12,
                            color=ft.Colors.GREY_400,
                        ),
                        ft.Row(
                            [
                                ft.FilledButton("啟動同步接收端", icon=ft.Icons.WIFI_TETHERING, on_click=start_host),
                                ft.OutlinedButton("停止服務", icon=ft.Icons.STOP, on_click=stop_host),
                                ft.IconButton(icon=ft.Icons.COPY, tooltip="複製配對 URI", on_click=copy_uri),
                            ],
                            spacing=10,
                        ),
                        ft.Row([uri_display, qr_holder], spacing=16),
                    ],
                    spacing=12,
                ),
            )
        )

        client_card = ft.Card(
            content=ft.Container(
                padding=20,
                content=ft.Column(
                    [
                        ft.Text("模式 B：主動連線至區域網路節點同步（Client）", size=16, weight=ft.FontWeight.BOLD),
                        ft.Row(
                            [
                                peer_uri_input,
                                ft.FilledButton("開始同步", icon=ft.Icons.SYNC, height=46, on_click=run_client_sync),
                            ],
                            spacing=12,
                        ),
                        sync_log,
                    ],
                    spacing=12,
                ),
            )
        )

        return ft.Column([host_card, client_card], spacing=16, scroll=ft.ScrollMode.AUTO, expand=True)