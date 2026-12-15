import ctypes
from ctypes import wintypes
import os
import threading
import time
from typing import Callable
import psutil

from backend.vault_manager import SmartVaultManager, is_domain_match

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

# UI Automation 常數
UIA_CONTROL_TYPE_PROP = 30003
UIA_EDIT_CONTROL_TYPE = 50004
UIA_VALUE_PATTERN_ID = 10002
UIA_LEGACY_PATTERN_ID = 10018
TREE_SCOPE_DESCENDANTS = 4

# Win32 鍵盤與視窗常數
WH_KEYBOARD_LL = 13
WM_KEYDOWN = 0x0100
WM_SYSKEYDOWN = 0x0104
VK_BACK = 0x08
VK_TAB = 0x09
VK_RETURN = 0x0D
VK_SHIFT = 0x10
VK_CONTROL = 0x11
VK_MENU = 0x12
VK_CAPITAL = 0x14
VK_ESCAPE = 0x1B
VK_LSHIFT = 0xA0
VK_RSHIFT = 0xA1
VK_LCONTROL = 0xA2
VK_RCONTROL = 0xA3
VK_LMENU = 0xA4
VK_RMENU = 0xA5
LLKHF_INJECTED = 0x10

INPUT_KEYBOARD = 1
KEYEVENTF_KEYUP = 0x0002
KEYEVENTF_UNICODE = 0x0004


class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [
        ("vkCode", wintypes.DWORD),
        ("scanCode", wintypes.DWORD),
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

    user32.IsWindow.argtypes = [wintypes.HWND]
    user32.IsWindow.restype = wintypes.BOOL

    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD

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
    """Windows 原生桌面應用程式 UIA 欄位識別、安全按鍵緩衝紀錄與自動填入引擎"""

    def __init__(
        self,
        vault_manager: SmartVaultManager,
        on_credential_saved: Callable[[dict], None] | None = None,
    ):
        self.mgr = vault_manager
        self.on_credential_saved = on_credential_saved
        self._own_pid = os.getpid()

        self._stop_event = threading.Event()
        self._uia_thread: threading.Thread | None = None
        self._hook_thread: threading.Thread | None = None

        self._lock = threading.Lock()
        self._active_session: dict | None = None
        self._autofilled_cache: dict[tuple[int, str], float] = {}
        self._manual_hotkey_requested = threading.Event()
        self._hook_proc_ref = None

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
        self._clear_session()

    def _clear_session(self) -> None:
        with self._lock:
            if self._active_session is not None:
                buf: list[str] = self._active_session.get("pwd_chars", [])
                for i in range(len(buf)):
                    buf[i] = "\x00"
                buf.clear()
                self._active_session = None

    def _find_app_credential(self, app_origin: str) -> dict[str, str] | None:
        if not self.mgr.is_unlocked:
            return None
        items = self.mgr.find_credentials_for_domain("")
        for item in items:
            if is_domain_match(item.get("domain", ""), app_origin):
                return {"username": item["username"], "password": item["password"]}
        return None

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

    def _locate_form_inputs(self, uia, hwnd: int, focused_el):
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
            for i in range(edits.Length):
                item = edits.GetElement(i)
                try:
                    if not bool(item.CurrentIsEnabled) or bool(item.CurrentIsOffscreen):
                        continue
                except Exception:
                    continue
                visible_edits.append(item)
                try:
                    if uia.CompareElements(item, focused_el):
                        focused_idx = len(visible_edits) - 1
                except Exception:
                    pass

            if focused_idx == -1:
                return None, focused_el

            user_el = None
            for idx in range(focused_idx - 1, -1, -1):
                candidate = visible_edits[idx]
                if not self._is_password_element(candidate):
                    user_el = candidate
                    break
            return user_el, focused_el
        except Exception:
            return None, focused_el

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
        user32, _ = _setup_win32_apis()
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

        try:
            while not self._stop_event.is_set():
                time.sleep(0.18)
                if not self.mgr.is_unlocked:
                    self._clear_session()
                    continue

                fg = self._get_foreground_app(user32)

                # 處理手動觸發快捷鍵 (Ctrl + Alt + L)
                if self._manual_hotkey_requested.is_set():
                    self._manual_hotkey_requested.clear()
                    if fg:
                        _, _, app_origin = fg
                        cred = self._find_app_credential(app_origin)
                        if cred:
                            if cred["username"]:
                                _send_unicode_string(user32, cred["username"])
                                time.sleep(0.03)
                                _send_vk(user32, VK_TAB)
                                time.sleep(0.03)
                            _send_unicode_string(user32, cred["password"])
                    continue

                if not fg:
                    with self._lock:
                        prev_session = self._active_session
                    if prev_session and not user32.IsWindow(prev_session["hwnd"]):
                        # 原登入視窗已關閉，視為提交完成
                        self._commit_active_session()
                    else:
                        self._clear_session()
                    continue

                hwnd, pid, app_origin = fg
                try:
                    focused_el = uia.GetFocusedElement()
                except Exception:
                    focused_el = None

                is_pwd_focused = focused_el is not None and self._is_password_element(focused_el)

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
                            self._active_session = {
                                "hwnd": hwnd,
                                "pid": pid,
                                "app_origin": app_origin,
                                "username": current_user,
                                "pwd_chars": [],
                            }

                    # 檢查是否執行自動填入（同一視窗每 8 秒僅自動觸發一次，避免干擾手動修改密碼）
                    cache_key = (hwnd, app_origin)
                    now = time.time()
                    if now - self._autofilled_cache.get(cache_key, 0.0) > 8.0:
                        cred = self._find_app_credential(app_origin)
                        if cred:
                            self._autofilled_cache[cache_key] = now
                            if user_el is not None and cred["username"] and not current_user:
                                self._write_element_text(user_el, cred["username"], uia_mod, user32)
                                time.sleep(0.02)
                            self._write_element_text(pwd_el, cred["password"], uia_mod, user32)
                            # 自動填入後清空錄製緩衝，避免重複儲存
                            self._clear_session()
                else:
                    with self._lock:
                        sess = self._active_session
                    if sess is not None:
                        if sess["hwnd"] == hwnd and len(sess["pwd_chars"]) > 0:
                            # 焦點移出密碼框但仍留在同一應用程式視窗（例如點擊登入按鈕）
                            self._commit_active_session()
                        elif sess["hwnd"] != hwnd:
                            if not user32.IsWindow(sess["hwnd"]) and len(sess["pwd_chars"]) > 0:
                                self._commit_active_session()
                            else:
                                self._clear_session()
        finally:
            self._clear_session()
            ctypes.windll.ole32.CoUninitialize()

    def _hook_worker_loop(self) -> None:
        user32, kernel32 = _setup_win32_apis()
        HOOKPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)
        key_state = (ctypes.c_ubyte * 256)()
        wchar_buf = ctypes.create_unicode_buffer(8)

        def _ll_keyboard_proc(n_code: int, w_param: int, l_param: int) -> int:
            if n_code >= 0 and w_param in (WM_KEYDOWN, WM_SYSKEYDOWN):
                kb = ctypes.cast(l_param, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
                if not (kb.flags & LLKHF_INJECTED):
                    vk = int(kb.vkCode)
                    ctrl_down = bool(user32.GetAsyncKeyState(VK_CONTROL) & 0x8000)
                    alt_down = bool(user32.GetAsyncKeyState(VK_MENU) & 0x8000)

                    # Ctrl + Alt + L 手動觸發目前應用程式自動填入
                    if ctrl_down and alt_down and vk == 0x4C:
                        self._manual_hotkey_requested.set()
                    else:
                        with self._lock:
                            in_pwd = self._active_session is not None
                        if in_pwd:
                            if vk == VK_RETURN:
                                threading.Thread(target=self._commit_active_session, daemon=True).start()
                            elif vk == VK_ESCAPE:
                                self._clear_session()
                            elif vk == VK_BACK:
                                with self._lock:
                                    if self._active_session and self._active_session["pwd_chars"]:
                                        self._active_session["pwd_chars"][-1] = "\x00"
                                        self._active_session["pwd_chars"].pop()
                            elif ctrl_down and vk == 0x56:  # Ctrl + V 貼上密碼
                                pasted = _read_clipboard_text(user32, kernel32)
                                if pasted:
                                    with self._lock:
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
                                            if self._active_session is not None:
                                                self._active_session["pwd_chars"].extend(list(ch))

            return user32.CallNextHookEx(None, n_code, w_param, l_param)

        self._hook_proc_ref = HOOKPROC(_ll_keyboard_proc)
        hook_id = user32.SetWindowsHookExW(WH_KEYBOARD_LL, self._hook_proc_ref, None, 0)
        if not hook_id:
            return

        msg = wintypes.MSG()
        try:
            while not self._stop_event.is_set():
                while user32.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
                    user32.TranslateMessage(ctypes.byref(msg))
                    user32.DispatchMessageW(ctypes.byref(msg))
                time.sleep(0.015)
        finally:
            user32.UnhookWindowsHookEx(hook_id)
            self._hook_proc_ref = None