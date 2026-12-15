import ctypes
import hmac
import json
import os
import socket
import threading
import time
from pathlib import Path

try:
    from ctypes import wintypes
except (ImportError, ValueError):  # 非 Windows（如 Android）的部分 Python 版本無法載入 wintypes
    wintypes = None
from typing import Any, Callable

from backend.vault_manager import SmartVaultManager, normalize_domain
from backend.vault_manager import SmartVaultManager, is_domain_match
# Windows 桌面應用程式感測器依賴 psutil、Win32 鍵盤勾子與 UI Automation，僅在 Windows 載入，
# 否則 Android 等平台會在匯入時就因缺少 psutil / wintypes 而閃退
if os.name == "nt":
    from backend.win_app_sensor import WindowsAppSensor
else:
    WindowsAppSensor = None

PIPE_NAME = r"\\.\pipe\ZKVaultDaemonIPC"


def build_credential_response(credentials: list[dict[str, str]]) -> dict[str, Any]:
    """多帳號回應格式：credentials 為完整清單；credential 保留第一筆以相容舊版擴充功能"""
    if not credentials:
        return {"status": "not_found"}
    return {"status": "ok", "credentials": credentials, "credential": credentials[0]}


class DaemonIPCClient:
    """供 native_host.py 連線至背景常駐守護進程之輕量客戶端"""
    def __init__(self, data_dir: Path):
        self.data_dir = data_dir
        self.token_path = self.data_dir / ".daemon_token"
        self.sock_path = self.data_dir / "zkvault_daemon.sock"

    def _read_token(self) -> str:
        if not self.token_path.exists():
            return ""
        return self.token_path.read_text(encoding="utf-8").strip()

    def request(self, payload: dict[str, Any], timeout: float = 1.5) -> dict[str, Any] | None:
        token = self._read_token()
        if not token:
            return None

        envelope = dict(payload)
        envelope["ipc_token"] = token
        raw_req = (json.dumps(envelope, ensure_ascii=False) + "\n").encode("utf-8")

        try:
            if os.name == "nt":
                with open(PIPE_NAME, "r+b", buffering=0) as pipe:
                    pipe.write(raw_req)
                    line = pipe.readline()
                    if not line:
                        return None
                    return json.loads(line.decode("utf-8"))
            else:
                if not self.sock_path.exists():
                    return None
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(timeout)
                    s.connect(str(self.sock_path))
                    s.sendall(raw_req)
                    chunks = []
                    while True:
                        data = s.recv(4096)
                        if not data:
                            break
                        chunks.append(data)
                        if b"\n" in data:
                            break
                    if not chunks:
                        return None
                    return json.loads(b"".join(chunks).decode("utf-8").strip())
        except Exception:
            return None


class DesktopVaultDaemon:
    """背景常駐安全守護進程：管理記憶體解鎖會話、本地權限隔離 IPC 與自動上鎖"""
    def __init__(
        self,
        vault_mgr: SmartVaultManager,
        auto_lock_minutes: int = 15,
        on_lock_state_changed: Callable[[bool], None] | None = None,
        on_vault_updated: Callable[[], None] | None = None,
    ):
        self.vault_mgr = vault_mgr
        self.auto_lock_minutes = auto_lock_minutes
        self.on_lock_state_changed = on_lock_state_changed
        self.on_vault_updated = on_vault_updated

        self._lock = threading.RLock()
        self._running = False
        self._last_activity = time.monotonic()
        self._ipc_token = os.urandom(32).hex()
        self.token_path = self.vault_mgr.data_dir / ".daemon_token"
        self.sock_path = self.vault_mgr.data_dir / "zkvault_daemon.sock"

        self._ipc_thread: threading.Thread | None = None
        self._watchdog_thread: threading.Thread | None = None
        self._session_thread: threading.Thread | None = None

        self.win_app_sensor = (
            WindowsAppSensor(
                vault_manager=self.vault_mgr,
                on_credential_saved=self._handle_external_credential_saved,
            )
            if WindowsAppSensor is not None
            else None
        )

    def touch_activity(self) -> None:
        self._last_activity = time.monotonic()

    def set_auto_lock_minutes(self, minutes: int) -> None:
        self.auto_lock_minutes = max(0, int(minutes))
        self.touch_activity()

    def lock_now(self, reason: str = "manual") -> None:
        with self._lock:
            was_unlocked = self.vault_mgr.is_unlocked
            self.vault_mgr.lock()
        if was_unlocked and self.on_lock_state_changed:
            try:
                self.on_lock_state_changed(False)
            except Exception:
                pass

    def notify_unlocked(self) -> None:
        self.touch_activity()
        if self.on_lock_state_changed:
            try:
                self.on_lock_state_changed(True)
            except Exception:
                pass

    def _handle_external_credential_saved(self, result: dict) -> None:
        self.touch_activity()
        if self.on_vault_updated:
            try:
                self.on_vault_updated()
            except Exception:
                pass

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._write_token_file()

        self._ipc_thread = threading.Thread(target=self._run_ipc_server, daemon=True)
        self._ipc_thread.start()

        self._watchdog_thread = threading.Thread(target=self._run_idle_watchdog, daemon=True)
        self._watchdog_thread.start()

        if os.name == "nt":
            self._session_thread = threading.Thread(target=self._run_windows_session_listener, daemon=True)
            self._session_thread.start()

        if self.win_app_sensor is not None:
            self.win_app_sensor.start()

    def stop(self) -> None:
        if self.win_app_sensor is not None:
            self.win_app_sensor.stop()
        
        self._running = False
        self.lock_now(reason="shutdown")
        try:
            if self.token_path.exists():
                self.token_path.unlink()
        except OSError:
            pass
        if os.name == "nt":
            try:
                with open(PIPE_NAME, "r+b", buffering=0) as p:
                    p.write(b'{"action":"SHUTDOWN"}\n')
            except Exception:
                pass
        else:
            try:
                if self.sock_path.exists():
                    self.sock_path.unlink()
            except OSError:
                pass

    def _write_token_file(self) -> None:
        self.vault_mgr.data_dir.mkdir(parents=True, exist_ok=True)
        self.token_path.write_text(self._ipc_token, encoding="utf-8")
        if os.name != "nt":
            os.chmod(self.token_path, 0o600)

    def _handle_ipc_payload(self, msg: dict[str, Any]) -> dict[str, Any]:
        action = msg.get("action")
        if action == "SHUTDOWN":
            return {"status": "ok"}

        token = str(msg.get("ipc_token", ""))
        if not hmac.compare_digest(token, self._ipc_token):
            return {"status": "error", "error": "unauthorized_ipc_client"}

        if action == "PING":
            return {"status": "ok", "unlocked": self.vault_mgr.is_unlocked}

        with self._lock:
            if not self.vault_mgr.is_unlocked:
                return {"status": "locked"}

            self.touch_activity()

            if action == "GET_CREDENTIAL":
                origin = str(msg.get("origin", ""))
                return build_credential_response(self.vault_mgr.find_web_credentials(origin))

            if action == "SAVE_CREDENTIAL":
                origin = str(msg.get("origin", ""))
                username = str(msg.get("username", "")).strip()
                password = str(msg.get("password", ""))
                res = self.vault_mgr.upsert_web_credential(origin, username, password)
                if res.get("status") in ("created", "updated") and self.on_vault_updated:
                    try:
                        self.on_vault_updated()
                    except Exception:
                        pass
                return {"status": "ok", "result": res}

        return {"status": "error", "error": "unknown_action"}

    def _run_idle_watchdog(self) -> None:
        while self._running:
            time.sleep(5)
            if self.auto_lock_minutes <= 0:
                continue
            if self.vault_mgr.is_unlocked:
                idle_sec = time.monotonic() - self._last_activity
                if idle_sec >= self.auto_lock_minutes * 60:
                    self.lock_now(reason="idle_timeout")

    def _run_windows_session_listener(self) -> None:
        """監聽 Windows 工作階段鎖定事件（Win + L），鎖定畫面時立即清零記憶體金鑰"""
        try:
            user32 = ctypes.WinDLL("user32", use_last_error=True)
            wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

            WM_WTSSESSION_CHANGE = 0x02B1
            WTS_SESSION_LOCK = 0x7
            NOTIFY_FOR_THIS_SESSION = 0
            HWND_MESSAGE = wintypes.HWND(-3)
            LRESULT = ctypes.c_ssize_t

            WNDPROC = ctypes.WINFUNCTYPE(
                LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
            )

            class WNDCLASSEXW(ctypes.Structure):
                _fields_ = [
                    ("cbSize", wintypes.UINT),
                    ("style", wintypes.UINT),
                    ("lpfnWndProc", WNDPROC),
                    ("cbClsExtra", ctypes.c_int),
                    ("cbWndExtra", ctypes.c_int),
                    ("hInstance", wintypes.HINSTANCE),
                    ("hIcon", wintypes.HICON),
                    ("hCursor", wintypes.HCURSOR),
                    ("hbrBackground", wintypes.HBRUSH),
                    ("lpszMenuName", wintypes.LPCWSTR),
                    ("lpszClassName", wintypes.LPCWSTR),
                    ("hIconSm", wintypes.HICON),
                ]

            kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
            kernel32.GetModuleHandleW.restype = wintypes.HMODULE

            user32.DefWindowProcW.argtypes = [
                wintypes.HWND,
                wintypes.UINT,
                wintypes.WPARAM,
                wintypes.LPARAM,
            ]
            user32.DefWindowProcW.restype = LRESULT

            user32.RegisterClassExW.argtypes = [ctypes.POINTER(WNDCLASSEXW)]
            user32.RegisterClassExW.restype = wintypes.ATOM

            user32.CreateWindowExW.argtypes = [
                wintypes.DWORD,
                wintypes.LPCWSTR,
                wintypes.LPCWSTR,
                wintypes.DWORD,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_int,
                ctypes.c_int,
                wintypes.HWND,
                wintypes.HMENU,
                wintypes.HINSTANCE,
                wintypes.LPVOID,
            ]
            user32.CreateWindowExW.restype = wintypes.HWND

            user32.GetMessageW.argtypes = [
                ctypes.POINTER(wintypes.MSG),
                wintypes.HWND,
                wintypes.UINT,
                wintypes.UINT,
            ]
            user32.GetMessageW.restype = wintypes.BOOL

            user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
            user32.TranslateMessage.restype = wintypes.BOOL

            user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
            user32.DispatchMessageW.restype = LRESULT

            user32.DestroyWindow.argtypes = [wintypes.HWND]
            user32.DestroyWindow.restype = wintypes.BOOL

            wtsapi32.WTSRegisterSessionNotification.argtypes = [wintypes.HWND, wintypes.DWORD]
            wtsapi32.WTSRegisterSessionNotification.restype = wintypes.BOOL

            wtsapi32.WTSUnRegisterSessionNotification.argtypes = [wintypes.HWND]
            wtsapi32.WTSUnRegisterSessionNotification.restype = wintypes.BOOL

            def wnd_proc(hwnd, msg, wparam, lparam):
                if msg == WM_WTSSESSION_CHANGE and wparam == WTS_SESSION_LOCK:
                    self.lock_now(reason="windows_session_lock")
                return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

            cb = WNDPROC(wnd_proc)
            hinst = kernel32.GetModuleHandleW(None)
            cls_name = f"ZKVaultSessionWatcher_{os.getpid()}"
            wc = WNDCLASSEXW()
            wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
            wc.lpfnWndProc = cb
            wc.hInstance = hinst
            wc.lpszClassName = cls_name
            user32.RegisterClassExW(ctypes.byref(wc))

            hwnd = user32.CreateWindowExW(
                0, cls_name, "ZKVaultSessionWatcher", 0, 0, 0, 0, 0, HWND_MESSAGE, None, hinst, None
            )
            wtsapi32.WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION)

            msg = wintypes.MSG()
            while self._running and user32.GetMessageW(ctypes.byref(msg), hwnd, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))

            wtsapi32.WTSUnRegisterSessionNotification(hwnd)
            user32.DestroyWindow(hwnd)
        except Exception:
            pass

    def _run_ipc_server(self) -> None:
        if os.name == "nt":
            self._run_windows_named_pipe_server()
        else:
            self._run_unix_socket_server()

    def _run_windows_named_pipe_server(self) -> None:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

        PIPE_ACCESS_DUPLEX = 0x00000003
        PIPE_TYPE_BYTE = 0x00000000
        PIPE_READMODE_BYTE = 0x00000000
        PIPE_WAIT = 0x00000000
        PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
        PIPE_UNLIMITED_INSTANCES = 255
        INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
        SDDL_REVISION_1 = 1

        class SECURITY_ATTRIBUTES(ctypes.Structure):
            _fields_ = [
                ("nLength", wintypes.DWORD),
                ("lpSecurityDescriptor", wintypes.LPVOID),
                ("bInheritHandle", wintypes.BOOL),
            ]

        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.LPVOID),
            ctypes.POINTER(wintypes.ULONG),
        ]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

        kernel32.CreateNamedPipeW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(SECURITY_ATTRIBUTES),
        ]
        kernel32.CreateNamedPipeW.restype = wintypes.HANDLE

        sd_ptr = wintypes.LPVOID()
        sa_ptr = None
        if advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            "D:(A;;GA;;;OW)", SDDL_REVISION_1, ctypes.byref(sd_ptr), None
        ):
            sa = SECURITY_ATTRIBUTES()
            sa.nLength = ctypes.sizeof(SECURITY_ATTRIBUTES)
            sa.lpSecurityDescriptor = sd_ptr
            sa.bInheritHandle = False
            sa_ptr = ctypes.byref(sa)

        def handle_pipe_client(h_pipe: int) -> None:
            try:
                buf = ctypes.create_string_buffer(65536)
                bytes_read = wintypes.DWORD(0)
                if kernel32.ReadFile(h_pipe, buf, 65536, ctypes.byref(bytes_read), None) and bytes_read.value > 0:
                    raw_text = buf.raw[: bytes_read.value].decode("utf-8").strip()
                    req = json.loads(raw_text)
                    resp = self._handle_ipc_payload(req)
                    out_bytes = (json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8")
                    written = wintypes.DWORD(0)
                    kernel32.WriteFile(h_pipe, out_bytes, len(out_bytes), ctypes.byref(written), None)
                    kernel32.FlushFileBuffers(h_pipe)
            except Exception:
                pass
            finally:
                kernel32.DisconnectNamedPipe(h_pipe)
                kernel32.CloseHandle(h_pipe)

        while self._running:
            h_pipe = kernel32.CreateNamedPipeW(
                PIPE_NAME,
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                sa_ptr,
            )
            if h_pipe == INVALID_HANDLE_VALUE:
                time.sleep(0.5)
                continue

            connected = kernel32.ConnectNamedPipe(h_pipe, None) or ctypes.get_last_error() == 535
            if connected and self._running:
                threading.Thread(target=handle_pipe_client, args=(h_pipe,), daemon=True).start()
            else:
                kernel32.CloseHandle(h_pipe)

    def _run_unix_socket_server(self) -> None:
        if self.sock_path.exists():
            self.sock_path.unlink()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
            srv.bind(str(self.sock_path))
            os.chmod(self.sock_path, 0o600)
            srv.listen(16)
            srv.settimeout(1.0)
            while self._running:
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break

                def handle_unix_client(c: socket.socket) -> None:
                    with c:
                        try:
                            data = c.recv(65536)
                            if not data:
                                return
                            req = json.loads(data.decode("utf-8").strip())
                            resp = self._handle_ipc_payload(req)
                            c.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
                        except Exception:
                            pass

                threading.Thread(target=handle_unix_client, args=(conn,), daemon=True).start()