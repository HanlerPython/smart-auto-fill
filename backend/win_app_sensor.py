import ctypes
from ctypes import wintypes
import os
import threading
import time
from typing import Callable
import psutil

from backend.vault_manager import SmartVaultManager

IGNORED_PROCESSES = {
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
    "firefox.exe",
    "opera.exe",
    "vivaldi.exe",
    "explorer.exe",
    "searchhost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "lockapp.exe",
    "taskmgr.exe",
    "applicationframehost.exe",
}

PWD_HINTS = ("password", "pass", "pwd", "passwd", "密碼", "密码", "口令")
REVEAL_BTN_HINTS = ("show", "hide", "reveal", "eye", "clear", "顯示", "隱藏", "檢視", "清除")

# UI Automation 常數
UIA_CONTROL_TYPE_PROP = 30003
UIA_CHECKBOX_CONTROL_TYPE = 50002
UIA_EDIT_CONTROL_TYPE = 50004
UIA_VALUE_PATTERN_ID = 10002
UIA_LEGACY_PATTERN_ID = 10018
TREE_SCOPE_DESCENDANTS = 4

# Win32 鍵盤、滑鼠、視窗與選單常數
WH_KEYBOARD_LL = 13
WH_MOUSE_LL = 14
WM_NULL = 0x0000
WM_KEYDOWN = 0x0100
WM_SYSKEYDOWN = 0x0104
WM_LBUTTONUP = 0x0202
VK_BACK = 0x08
VK_TAB = 0x09
VK_RETURN = 0x0D
VK_SHIFT = 0x10
VK_CONTROL = 0x11
VK_MENU = 0x12
VK_CAPITAL = 0x14
VK_ESCAPE = 0x1B
VK_END = 0x23
VK_HOME = 0x24
VK_LEFT = 0x25
VK_UP = 0x26
VK_RIGHT = 0x27
VK_DOWN = 0x28
VK_LSHIFT = 0xA0
VK_RSHIFT = 0xA1
VK_LCONTROL = 0xA2
VK_RCONTROL = 0xA3
VK_LMENU = 0xA4
VK_RMENU = 0xA5
LLKHF_INJECTED = 0x10
LLMHF_INJECTED = 0x01

INPUT_KEYBOARD = 1
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004

MF_STRING = 0x00000000
MF_GRAYED = 0x00000001
MF_SEPARATOR = 0x00000800
TPM_LEFTALIGN = 0x0000
TPM_TOPALIGN = 0x0000
TPM_NONOTIFY = 0x0080
TPM_RETURNCMD = 0x0100
WS_POPUP = 0x80000000
WS_EX_TOPMOST = 0x00000008
WS_EX_TOOLWINDOW = 0x00000080


class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("vkCode", wintypes.DWORD),
        ("scanCode", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class MSLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("pt", wintypes.POINT),
        ("mouseData", wintypes.DWORD),
        ("flags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class MOUSEINPUT(ctypes.Structure):
    _fields_ = [
        ("dx", wintypes.LONG),
        ("dy", wintypes.LONG),
        ("mouseData", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class KEYBDINPUT(ctypes.Structure):
    _fields_ = [
        ("wVk", wintypes.WORD),
        ("wScan", wintypes.WORD),
        ("dwFlags", wintypes.DWORD),
        ("time", wintypes.DWORD),
        ("dwExtraInfo", ctypes.c_size_t),
    ]


class HARDWAREINPUT(ctypes.Structure):
    _fields_ = [
        ("uMsg", wintypes.DWORD),
        ("wParamL", wintypes.WORD),
        ("wParamH", wintypes.WORD),
    ]


class _INPUT_UNION(ctypes.Union):
    _fields_ = [
        ("mi", MOUSEINPUT),
        ("ki", KEYBDINPUT),
        ("hi", HARDWAREINPUT),
    ]


class INPUT(ctypes.Structure):
    _anonymous_ = ("u",)
    _fields_ = [
        ("type", wintypes.DWORD),
        ("u", _INPUT_UNION),
    ]


def _setup_win32_apis():
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    user32.GetForegroundWindow.argtypes = []
    user32.GetForegroundWindow.restype = wintypes.HWND

    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.SetForegroundWindow.restype = wintypes.BOOL

    user32.IsWindow.argtypes = [wintypes.HWND]
    user32.IsWindow.restype = wintypes.BOOL

    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD

    user32.AttachThreadInput.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.BOOL]
    user32.AttachThreadInput.restype = wintypes.BOOL

    user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
    user32.GetCursorPos.restype = wintypes.BOOL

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

    user32.DestroyWindow.argtypes = [wintypes.HWND]
    user32.DestroyWindow.restype = wintypes.BOOL

    user32.CreatePopupMenu.argtypes = []
    user32.CreatePopupMenu.restype = wintypes.HMENU

    user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
    user32.AppendMenuW.restype = wintypes.BOOL

    user32.TrackPopupMenuEx.argtypes = [
        wintypes.HMENU,
        wintypes.UINT,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HWND,
        wintypes.LPVOID,
    ]
    user32.TrackPopupMenuEx.restype = wintypes.BOOL

    user32.DestroyMenu.argtypes = [wintypes.HMENU]
    user32.DestroyMenu.restype = wintypes.BOOL

    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.PostMessageW.restype = wintypes.BOOL

    user32.GetAsyncKeyState.argtypes = [ctypes.c_int]
    user32.GetAsyncKeyState.restype = ctypes.c_short

    user32.GetKeyState.argtypes = [ctypes.c_int]
    user32.GetKeyState.restype = ctypes.c_short

    user32.ToUnicodeEx.argtypes = [
        wintypes.UINT,
        wintypes.UINT,
        ctypes.POINTER(ctypes.c_ubyte),
        wintypes.LPWSTR,
        ctypes.c_int,
        wintypes.UINT,
        wintypes.HKL,
    ]
    user32.ToUnicodeEx.restype = ctypes.c_int

    user32.GetKeyboardLayout.argtypes = [wintypes.DWORD]
    user32.GetKeyboardLayout.restype = wintypes.HKL

    user32.SendInput.argtypes = [wintypes.UINT, ctypes.POINTER(INPUT), ctypes.c_int]
    user32.SendInput.restype = wintypes.UINT

    user32.SetWindowsHookExW.argtypes = [
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.HINSTANCE,
        wintypes.DWORD,
    ]
    user32.SetWindowsHookExW.restype = wintypes.HHOOK

    user32.CallNextHookEx.argtypes = [
        wintypes.HHOOK,
        ctypes.c_int,
        wintypes.WPARAM,
        wintypes.LPARAM,
    ]
    user32.CallNextHookEx.restype = ctypes.c_ssize_t

    user32.UnhookWindowsHookEx.argtypes = [wintypes.HHOOK]
    user32.UnhookWindowsHookEx.restype = wintypes.BOOL

    user32.PeekMessageW.argtypes = [
        ctypes.POINTER(wintypes.MSG),
        wintypes.HWND,
        wintypes.UINT,
        wintypes.UINT,
        wintypes.UINT,
    ]
    user32.PeekMessageW.restype = wintypes.BOOL

    user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.TranslateMessage.restype = wintypes.BOOL

    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.restype = ctypes.c_ssize_t

    user32.OpenClipboard.argtypes = [wintypes.HWND]
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.GetClipboardData.argtypes = [wintypes.UINT]
    user32.GetClipboardData.restype = wintypes.HANDLE
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = wintypes.BOOL

    kernel32.GetCurrentThreadId.argtypes = []
    kernel32.GetCurrentThreadId.restype = wintypes.DWORD

    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wintypes.HMODULE

    kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalLock.restype = wintypes.LPVOID
    kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
    kernel32.GlobalUnlock.restype = wintypes.BOOL

    return user32, kernel32


def _read_clipboard_text(user32, kernel32) -> str:
    if not user32.OpenClipboard(None):
        return ""
    try:
        h_data = user32.GetClipboardData(13)  # CF_UNICODETEXT
        if not h_data:
            return ""
        ptr = kernel32.GlobalLock(h_data)
        if not ptr:
            return ""
        try:
            return ctypes.wstring_at(ptr)
        finally:
            kernel32.GlobalUnlock(h_data)
    finally:
        user32.CloseClipboard()


def _send_unicode_string(user32, text: str) -> None:
    if not text:
        return
    events: list[INPUT] = []
    for ch in text:
        code = ord(ch)
        down = INPUT(type=INPUT_KEYBOARD, ki=KEYBDINPUT(wVk=0, wScan=code, dwFlags=KEYEVENTF_UNICODE))
        up = INPUT(type=INPUT_KEYBOARD, ki=KEYBDINPUT(wVk=0, wScan=code, dwFlags=KEYEVENTF_UNICODE | KEYEVENTF_KEYUP))
        events.extend((down, up))
    arr = (INPUT * len(events))(*events)
    user32.SendInput(len(events), arr, ctypes.sizeof(INPUT))


def _send_vk(user32, vk: int) -> None:
    events = (INPUT * 2)(
        INPUT(type=INPUT_KEYBOARD, ki=KEYBDINPUT(wVk=vk, wScan=0, dwFlags=0)),
        INPUT(type=INPUT_KEYBOARD, ki=KEYBDINPUT(wVk=vk, wScan=0, dwFlags=KEYEVENTF_KEYUP)),
    )
    user32.SendInput(2, events, ctypes.sizeof(INPUT))


class WindowsAppSensor:
    """Windows 原生桌面應用程式 UIA 欄位識別、焦點隔離密碼紀錄與憑證選擇填入引擎"""

    def __init__(
        self,
        vault_manager: SmartVaultManager,
        on_credential_saved: Callable[[dict], None] | None = None,
    ):
        self.mgr = vault_manager
        self.on_credential_saved = on_credential_saved
        self._own_pid = os.getpid()

        self._stop_event = threading.Event()
        self._uia_wake_event = threading.Event()
        self._uia_thread: threading.Thread | None = None
        self._hook_thread: threading.Thread | None = None

        self._lock = threading.Lock()
        self._active_session: dict | None = None
        self._focused_is_pwd = False
        self._pwd_select_all = False
        self._picker_open = False

        self._manual_hotkey_requested = threading.Event()
        self._enter_submit_requested = threading.Event()
        self._last_click_info: tuple[float, int, int] | None = None
        self._kb_hook_ref = None
        self._mouse_hook_ref = None

    def start(self) -> None:
        if os.name != "nt":
            return
        if self._uia_thread and self._uia_thread.is_alive():
            return
        self._stop_event.clear()
        self._uia_thread = threading.Thread(target=self._uia_worker_loop, name="WinAppUIAWorker", daemon=True)
        self._hook_thread = threading.Thread(target=self._hook_worker_loop, name="WinAppKeyHookWorker", daemon=True)
        self._uia_thread.start()
        self._hook_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._uia_wake_event.set()
        self._clear_session()

    def _clear_session(self) -> None:
        with self._lock:
            if self._active_session is not None:
                buf: list[str] = self._active_session.get("pwd_chars", [])
                for i in range(len(buf)):
                    buf[i] = "\x00"
                buf.clear()
                self._active_session = None
            self._focused_is_pwd = False
            self._pwd_select_all = False
            self._last_click_info = None
        self._enter_submit_requested.clear()

    def _wipe_pwd_chars_locked(self) -> None:
        if self._active_session is not None:
            buf: list[str] = self._active_session.get("pwd_chars", [])
            for i in range(len(buf)):
                buf[i] = "\x00"
            buf.clear()
        self._pwd_select_all = False

    def _find_app_credentials(self, app_origin: str) -> list[dict[str, str]]:
        if not self.mgr.is_unlocked:
            return []
        return self.mgr.find_web_credentials(app_origin)

    def _get_foreground_app(self, user32) -> tuple[int, int, str] | None:
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return None
        pid_val = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid_val))
        pid = int(pid_val.value)
        if pid <= 4 or pid == self._own_pid:
            return None
        try:
            proc_name = psutil.Process(pid).name().lower()
        except Exception:
            return None
        if not proc_name or proc_name in IGNORED_PROCESSES:
            return None
        return int(hwnd), pid, f"app://{proc_name}"

    @staticmethod
    def _is_password_element(el) -> bool:
        try:
            if int(el.CurrentControlType) != UIA_EDIT_CONTROL_TYPE:
                return False
            if bool(el.CurrentIsPassword):
                return True
            hint_text = f"{el.CurrentName or ''} {el.CurrentAutomationId or ''}".lower()
            return any(k in hint_text for k in PWD_HINTS)
        except Exception:
            return False

    @staticmethod
    def _is_non_submit_control(el) -> bool:
        """判斷控制項是否為一般輸入框、核取方塊或顯示/清除密碼輔助鈕（非登入送出按鈕）"""
        if el is None:
            return False
        try:
            ctype = int(el.CurrentControlType)
            if ctype in (UIA_EDIT_CONTROL_TYPE, UIA_CHECKBOX_CONTROL_TYPE):
                return True
            label = f"{el.CurrentName or ''} {el.CurrentAutomationId or ''}".lower()
            if any(h in label for h in REVEAL_BTN_HINTS):
                return True
        except Exception:
            pass
        return False

    @staticmethod
    def _point_in_element(el, x: int, y: int) -> bool:
        if el is None:
            return False
        try:
            rect = el.CurrentBoundingRectangle
            return rect.left <= x <= rect.right and rect.top <= y <= rect.bottom
        except Exception:
            return False

    @staticmethod
    def _get_anchor_coords(el, user32) -> tuple[int, int]:
        if el is not None:
            try:
                rect = el.CurrentBoundingRectangle
                if rect.right > rect.left and rect.bottom > rect.top:
                    return int(rect.left), int(rect.bottom)
            except Exception:
                pass
        pt = wintypes.POINT()
        user32.GetCursorPos(ctypes.byref(pt))
        return int(pt.x), int(pt.y)

    @staticmethod
    def _read_element_text(el, uia_mod) -> str:
        if el is None:
            return ""
        try:
            pat = el.GetCurrentPattern(UIA_VALUE_PATTERN_ID)
            if pat:
                val_pat = pat.QueryInterface(uia_mod.IUIAutomationValuePattern)
                if val_pat.CurrentValue:
                    return str(val_pat.CurrentValue).strip()
        except Exception:
            pass
        try:
            leg = el.GetCurrentPattern(UIA_LEGACY_PATTERN_ID)
            if leg:
                leg_pat = leg.QueryInterface(uia_mod.IUIAutomationLegacyIAccessiblePattern)
                if leg_pat.CurrentValue:
                    return str(leg_pat.CurrentValue).strip()
        except Exception:
            pass
        return ""

    @staticmethod
    def _write_element_text(el, text: str, uia_mod, user32) -> bool:
        if el is None:
            return False
        try:
            pat = el.GetCurrentPattern(UIA_VALUE_PATTERN_ID)
            if pat:
                val_pat = pat.QueryInterface(uia_mod.IUIAutomationValuePattern)
                if not bool(val_pat.CurrentIsReadOnly):
                    val_pat.SetValue(text)
                    return True
        except Exception:
            pass
        try:
            el.SetFocus()
            time.sleep(0.03)
            _send_unicode_string(user32, text)
            return True
        except Exception:
            return False

    def _locate_form_inputs(self, uia, hwnd: int, focused_el=None):
        """在前景視窗內尋找成對的 (username_el, password_el)"""
        try:
            root_el = uia.ElementFromHandle(hwnd)
            if not root_el:
                return None, focused_el
            cond_edit = uia.CreatePropertyCondition(UIA_CONTROL_TYPE_PROP, UIA_EDIT_CONTROL_TYPE)
            edits = root_el.FindAll(TREE_SCOPE_DESCENDANTS, cond_edit)
            if not edits or edits.Length == 0:
                return None, focused_el

            visible_edits = []
            focused_idx = -1
            pwd_idx = -1
            for i in range(edits.Length):
                item = edits.GetElement(i)
                try:
                    if not bool(item.CurrentIsEnabled) or bool(item.CurrentIsOffscreen):
                        continue
                except Exception:
                    continue
                visible_edits.append(item)
                cur_idx = len(visible_edits) - 1
                if self._is_password_element(item) and pwd_idx == -1:
                    pwd_idx = cur_idx
                if focused_el is not None:
                    try:
                        if uia.CompareElements(item, focused_el):
                            focused_idx = cur_idx
                    except Exception:
                        pass

            target_pwd_idx = focused_idx if focused_idx != -1 else pwd_idx
            if target_pwd_idx == -1:
                return None, focused_el

            pwd_el = visible_edits[target_pwd_idx]
            user_el = None
            for idx in range(target_pwd_idx - 1, -1, -1):
                candidate = visible_edits[idx]
                if not self._is_password_element(candidate):
                    user_el = candidate
                    break
            return user_el, pwd_el
        except Exception:
            return None, focused_el

    def _refresh_session_username(self, uia, uia_mod, hwnd: int) -> None:
        user_el, _ = self._locate_form_inputs(uia, hwnd, focused_el=None)
        latest_user = self._read_element_text(user_el, uia_mod)
        if latest_user:
            with self._lock:
                if self._active_session and self._active_session["hwnd"] == hwnd:
                    self._active_session["username"] = latest_user

    def _prompt_credential_choice(
        self,
        user32,
        kernel32,
        target_hwnd: int,
        app_origin: str,
        creds: list[dict[str, str]],
        anchor_el=None,
    ) -> dict[str, str] | None:
        """透過 AttachThreadInput 取得前景輸入權限並在密碼欄下方彈出原生帳號選擇選單"""
        if not creds:
            return None

        self._picker_open = True
        with self._lock:
            self._focused_is_pwd = False

        cur_tid = kernel32.GetCurrentThreadId()
        target_tid = user32.GetWindowThreadProcessId(target_hwnd, None) if target_hwnd else 0
        attached = False
        if target_tid and target_tid != cur_tid:
            attached = bool(user32.AttachThreadInput(cur_tid, target_tid, True))

        try:
            x, y = self._get_anchor_coords(anchor_el, user32)
            hinst = kernel32.GetModuleHandleW(None)
            helper_hwnd = user32.CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
                "STATIC",
                "ZKVaultPickerHost",
                WS_POPUP,
                x,
                y,
                1,
                1,
                None,
                None,
                hinst,
                None,
            )
            if not helper_hwnd:
                return None

            h_menu = user32.CreatePopupMenu()
            if not h_menu:
                user32.DestroyWindow(helper_hwnd)
                return None

            try:
                app_label = app_origin.removeprefix("app://")
                user32.AppendMenuW(h_menu, MF_STRING | MF_GRAYED, 0, f"Zero-Knowledge Vault · {app_label}")
                user32.AppendMenuW(h_menu, MF_SEPARATOR, 0, None)

                for idx, item in enumerate(creds, start=1):
                    uname = item.get("username", "").strip() or "(無帳號)"
                    pwd_len = len(item.get("password", ""))
                    mask = "•" * min(max(pwd_len, 6), 12)
                    user32.AppendMenuW(h_menu, MF_STRING, idx, f"{idx}. {uname}   ({mask})")

                user32.AppendMenuW(h_menu, MF_SEPARATOR, 0, None)
                cancel_id = len(creds) + 1
                user32.AppendMenuW(h_menu, MF_STRING, cancel_id, "取消（手動輸入）")

                user32.SetForegroundWindow(helper_hwnd)
                selected_id = int(
                    user32.TrackPopupMenuEx(
                        h_menu,
                        TPM_LEFTALIGN | TPM_TOPALIGN | TPM_NONOTIFY | TPM_RETURNCMD,
                        x,
                        y,
                        helper_hwnd,
                        None,
                    )
                )
                user32.PostMessageW(helper_hwnd, WM_NULL, 0, 0)
            finally:
                user32.DestroyMenu(h_menu)
                user32.DestroyWindow(helper_hwnd)
                if target_hwnd and user32.IsWindow(target_hwnd):
                    user32.SetForegroundWindow(target_hwnd)
                time.sleep(0.03)

            if 1 <= selected_id <= len(creds):
                return creds[selected_id - 1]
            return None
        finally:
            if attached:
                user32.AttachThreadInput(cur_tid, target_tid, False)
            self._enter_submit_requested.clear()
            with self._lock:
                self._last_click_info = None
            self._picker_open = False

    def _commit_active_session(self) -> None:
        with self._lock:
            session = self._active_session
            if not session:
                return
            password = "".join(session["pwd_chars"])
            for i in range(len(session["pwd_chars"])):
                session["pwd_chars"][i] = "\x00"
            session["pwd_chars"].clear()
            app_origin = session["app_origin"]
            username = session.get("username", "").strip()
            self._active_session = None
            self._focused_is_pwd = False
            self._pwd_select_all = False
            self._last_click_info = None
        self._enter_submit_requested.clear()

        if not password or not self.mgr.is_unlocked:
            return

        try:
            res = self.mgr.upsert_web_credential(app_origin, username, password)
            if res.get("status") in ("created", "updated") and self.on_credential_saved:
                self.on_credential_saved(res)
        except Exception:
            pass
        finally:
            del password

    def _uia_worker_loop(self) -> None:
        ctypes.windll.ole32.CoInitialize(None)
        user32, kernel32 = _setup_win32_apis()
        try:
            import comtypes.client
            uia_mod = comtypes.client.GetModule("UIAutomationCore.dll")
            uia = comtypes.client.CreateObject(
                "{ff48dba4-60ef-4201-aa87-54103eef594e}",
                interface=uia_mod.IUIAutomation,
            )
        except Exception:
            ctypes.windll.ole32.CoUninitialize()
            return

        prev_was_pwd = False
        prev_hwnd = 0
        dismissed_for_focus = False

        try:
            while not self._stop_event.is_set():
                self._uia_wake_event.wait(timeout=0.06)
                self._uia_wake_event.clear()

                if not self.mgr.is_unlocked:
                    self._clear_session()
                    prev_was_pwd = False
                    prev_hwnd = 0
                    dismissed_for_focus = False
                    continue

                fg = self._get_foreground_app(user32)

                # 1. 手動快捷鍵 (Ctrl + Alt + L)：強制彈出帳號選擇選單
                if self._manual_hotkey_requested.is_set():
                    self._manual_hotkey_requested.clear()
                    if fg:
                        hwnd, _, app_origin = fg
                        creds = self._find_app_credentials(app_origin)
                        if creds:
                            try:
                                focused_el = uia.GetFocusedElement()
                            except Exception:
                                focused_el = None

                            chosen = self._prompt_credential_choice(
                                user32, kernel32, hwnd, app_origin, creds, anchor_el=focused_el
                            )
                            if chosen:
                                if focused_el is not None and self._is_password_element(focused_el):
                                    user_el, pwd_el = self._locate_form_inputs(uia, hwnd, focused_el)
                                    if user_el is not None and chosen["username"]:
                                        self._write_element_text(user_el, chosen["username"], uia_mod, user32)
                                        time.sleep(0.02)
                                    self._write_element_text(pwd_el, chosen["password"], uia_mod, user32)
                                else:
                                    if chosen["username"]:
                                        _send_unicode_string(user32, chosen["username"])
                                        time.sleep(0.03)
                                        _send_vk(user32, VK_TAB)
                                        time.sleep(0.03)
                                    _send_unicode_string(user32, chosen["password"])
                                self._clear_session()
                                dismissed_for_focus = True
                            else:
                                dismissed_for_focus = True
                                if focused_el is not None:
                                    try:
                                        focused_el.SetFocus()
                                    except Exception:
                                        pass
                    continue

                # 2. Enter 鍵送出（僅在仍處於原登入視窗時提交）
                if self._enter_submit_requested.is_set():
                    self._enter_submit_requested.clear()
                    with self._lock:
                        sess = self._active_session
                    if sess and fg and fg[0] == sess["hwnd"] and len(sess["pwd_chars"]) > 0:
                        self._refresh_session_username(uia, uia_mod, sess["hwnd"])
                        self._commit_active_session()
                        prev_was_pwd = False
                        dismissed_for_focus = False
                    continue

                if not fg:
                    with self._lock:
                        prev_session = self._active_session
                    if prev_session and not user32.IsWindow(prev_session["hwnd"]) and len(prev_session["pwd_chars"]) > 0:
                        self._commit_active_session()
                    else:
                        self._clear_session()
                    prev_was_pwd = False
                    prev_hwnd = 0
                    dismissed_for_focus = False
                    continue

                hwnd, pid, app_origin = fg
                try:
                    focused_el = uia.GetFocusedElement()
                except Exception:
                    focused_el = None

                is_pwd_focused = focused_el is not None and self._is_password_element(focused_el)

                with self._lock:
                    self._focused_is_pwd = is_pwd_focused
                    sess = self._active_session
                    click_info = self._last_click_info

                clicked_inside_pwd = False
                if click_info is not None:
                    click_ts, click_x, click_y = click_info
                    if time.time() - click_ts <= 0.50:
                        with self._lock:
                            self._last_click_info = None

                        if is_pwd_focused and self._point_in_element(focused_el, click_x, click_y):
                            clicked_inside_pwd = True
                        elif sess is not None and sess["hwnd"] == hwnd and len(sess["pwd_chars"]) > 0:
                            clicked_non_submit = False
                            if not is_pwd_focused and self._is_non_submit_control(focused_el):
                                clicked_non_submit = True
                            else:
                                try:
                                    pt_el = uia.ElementFromPoint(wintypes.POINT(click_x, click_y))
                                    if self._is_non_submit_control(pt_el):
                                        clicked_non_submit = True
                                except Exception:
                                    pass

                            if not clicked_non_submit:
                                self._refresh_session_username(uia, uia_mod, hwnd)
                                self._commit_active_session()
                                prev_was_pwd = False
                                dismissed_for_focus = False
                                continue
                    else:
                        with self._lock:
                            self._last_click_info = None

                if is_pwd_focused:
                    user_el, pwd_el = self._locate_form_inputs(uia, hwnd, focused_el)
                    current_user = self._read_element_text(user_el, uia_mod)

                    with self._lock:
                        if self._active_session and self._active_session["hwnd"] == hwnd:
                            if current_user:
                                self._active_session["username"] = current_user
                        else:
                            if self._active_session:
                                self._clear_session()
                            self._focused_is_pwd = True
                            self._active_session = {
                                "hwnd": hwnd,
                                "pid": pid,
                                "app_origin": app_origin,
                                "username": current_user,
                                "pwd_chars": [],
                            }
                        typed_len = len(self._active_session["pwd_chars"]) if self._active_session else 0

                    just_entered_pwd = (not prev_was_pwd) or (hwnd != prev_hwnd)
                    if just_entered_pwd or clicked_inside_pwd:
                        dismissed_for_focus = False

                    if typed_len == 0 and not dismissed_for_focus and (just_entered_pwd or clicked_inside_pwd):
                        creds = self._find_app_credentials(app_origin)
                        if creds:
                            chosen = self._prompt_credential_choice(
                                user32, kernel32, hwnd, app_origin, creds, anchor_el=pwd_el
                            )
                            dismissed_for_focus = True
                            if chosen:
                                if user_el is not None and chosen["username"] and current_user != chosen["username"]:
                                    self._write_element_text(user_el, chosen["username"], uia_mod, user32)
                                    time.sleep(0.02)
                                self._write_element_text(pwd_el, chosen["password"], uia_mod, user32)
                                self._clear_session()
                            else:
                                with self._lock:
                                    self._focused_is_pwd = True
                                try:
                                    pwd_el.SetFocus()
                                except Exception:
                                    pass
                else:
                    dismissed_for_focus = False
                    with self._lock:
                        sess = self._active_session
                    if sess is not None:
                        if sess["hwnd"] == hwnd:
                            # 焦點移至帳號欄時，僅同步帳號名稱，絕不把帳號按鍵寫入密碼緩衝區
                            if focused_el is not None:
                                try:
                                    if int(focused_el.CurrentControlType) == UIA_EDIT_CONTROL_TYPE:
                                        edited_user = self._read_element_text(focused_el, uia_mod)
                                        if edited_user:
                                            with self._lock:
                                                if self._active_session and self._active_session["hwnd"] == hwnd:
                                                    self._active_session["username"] = edited_user
                                except Exception:
                                    pass
                        else:
                            if (not user32.IsWindow(sess["hwnd"]) or pid == sess["pid"]) and len(sess["pwd_chars"]) > 0:
                                self._commit_active_session()
                            else:
                                self._clear_session()

                prev_was_pwd = is_pwd_focused
                prev_hwnd = hwnd
        finally:
            self._clear_session()
            ctypes.windll.ole32.CoUninitialize()

    def _hook_worker_loop(self) -> None:
        user32, kernel32 = _setup_win32_apis()
        HOOKPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)
        key_state = (ctypes.c_ubyte * 256)()
        wchar_buf = ctypes.create_unicode_buffer(8)

        def _ll_keyboard_proc(n_code: int, w_param: int, l_param: int) -> int:
            if n_code >= 0 and w_param in (WM_KEYDOWN, WM_SYSKEYDOWN) and not self._picker_open:
                kb = ctypes.cast(l_param, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
                if not (kb.flags & LLKHF_INJECTED):
                    vk = int(kb.vkCode)
                    ctrl_down = bool(user32.GetAsyncKeyState(VK_CONTROL) & 0x8000)
                    alt_down = bool(user32.GetAsyncKeyState(VK_MENU) & 0x8000)

                    # Ctrl + Alt + L 手動喚出目前應用程式帳號選擇選單
                    if ctrl_down and alt_down and vk == 0x4C:
                        self._manual_hotkey_requested.set()
                        self._uia_wake_event.set()
                    elif vk == VK_TAB:
                        with self._lock:
                            self._focused_is_pwd = False
                            self._pwd_select_all = False
                        self._uia_wake_event.set()
                    else:
                        with self._lock:
                            sess_hwnd = self._active_session["hwnd"] if self._active_session is not None else None
                            in_pwd = self._focused_is_pwd

                        if vk == VK_RETURN and sess_hwnd is not None:
                            if int(user32.GetForegroundWindow()) == sess_hwnd:
                                self._enter_submit_requested.set()
                                self._uia_wake_event.set()
                        elif in_pwd:
                            if vk == VK_ESCAPE:
                                self._clear_session()
                            elif ctrl_down and vk == 0x41:  # Ctrl + A 全選密碼框內容
                                with self._lock:
                                    self._pwd_select_all = True
                            elif vk in (VK_LEFT, VK_RIGHT, VK_UP, VK_DOWN, VK_HOME, VK_END):
                                with self._lock:
                                    self._pwd_select_all = False
                            elif vk == VK_BACK:
                                with self._lock:
                                    if self._pwd_select_all:
                                        self._wipe_pwd_chars_locked()
                                    elif self._active_session and self._active_session["pwd_chars"]:
                                        self._active_session["pwd_chars"][-1] = "\x00"
                                        self._active_session["pwd_chars"].pop()
                            elif ctrl_down and vk == 0x56:  # Ctrl + V 貼上密碼
                                pasted = _read_clipboard_text(user32, kernel32)
                                if pasted:
                                    with self._lock:
                                        if self._pwd_select_all:
                                            self._wipe_pwd_chars_locked()
                                        if self._active_session is not None:
                                            self._active_session["pwd_chars"].extend(list(pasted))
                            elif not ctrl_down and not alt_down:
                                ctypes.memset(key_state, 0, 256)
                                if user32.GetAsyncKeyState(VK_SHIFT) & 0x8000:
                                    key_state[VK_SHIFT] = 0x80
                                if user32.GetAsyncKeyState(VK_LSHIFT) & 0x8000:
                                    key_state[VK_LSHIFT] = 0x80
                                if user32.GetAsyncKeyState(VK_RSHIFT) & 0x8000:
                                    key_state[VK_RSHIFT] = 0x80
                                if user32.GetKeyState(VK_CAPITAL) & 0x0001:
                                    key_state[VK_CAPITAL] = 0x01

                                hkl = user32.GetKeyboardLayout(0)
                                rc = user32.ToUnicodeEx(vk, kb.scanCode, key_state, wchar_buf, 8, 0, hkl)
                                if rc > 0:
                                    ch = wchar_buf.value[:rc]
                                    if ch and ch.isprintable():
                                        with self._lock:
                                            if self._pwd_select_all:
                                                self._wipe_pwd_chars_locked()
                                            if self._active_session is not None:
                                                self._active_session["pwd_chars"].extend(list(ch))

            return user32.CallNextHookEx(None, n_code, w_param, l_param)

        def _ll_mouse_proc(n_code: int, w_param: int, l_param: int) -> int:
            if n_code >= 0 and w_param == WM_LBUTTONUP and not self._picker_open:
                ms = ctypes.cast(l_param, ctypes.POINTER(MSLLHOOKSTRUCT)).contents
                if not (ms.flags & LLMHF_INJECTED):
                    with self._lock:
                        self._pwd_select_all = False
                        self._last_click_info = (time.time(), int(ms.pt.x), int(ms.pt.y))
                    self._uia_wake_event.set()
            return user32.CallNextHookEx(None, n_code, w_param, l_param)

        self._kb_hook_ref = HOOKPROC(_ll_keyboard_proc)
        self._mouse_hook_ref = HOOKPROC(_ll_mouse_proc)
        kb_hook_id = user32.SetWindowsHookExW(WH_KEYBOARD_LL, self._kb_hook_ref, None, 0)
        mouse_hook_id = user32.SetWindowsHookExW(WH_MOUSE_LL, self._mouse_hook_ref, None, 0)
        if not kb_hook_id:
            if mouse_hook_id:
                user32.UnhookWindowsHookEx(mouse_hook_id)
            return

        msg = wintypes.MSG()
        try:
            while not self._stop_event.is_set():
                while user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
                    user32.TranslateMessage(ctypes.byref(msg))
                    user32.DispatchMessageW(ctypes.byref(msg))
                time.sleep(0.015)
        finally:
            user32.UnhookWindowsHookEx(kb_hook_id)
            if mouse_hook_id:
                user32.UnhookWindowsHookEx(mouse_hook_id)
            self._kb_hook_ref = None
            self._mouse_hook_ref = None