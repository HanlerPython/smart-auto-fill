import hmac
import json
import os
import struct
import sys
import tkinter as tk
from pathlib import Path
from tkinter import simpledialog
import psutil

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from backend.vault_manager import SmartVaultManager, normalize_domain
from gui.desktop_daemon import DaemonIPCClient
from backend.vault_manager import SmartVaultManager, is_domain_match

DATA_DIR = BASE_DIR / "data"
LOG_PATH = DATA_DIR / "native_host.log"


def log_msg(msg: str) -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(msg + "\n")


def verify_parent_browser() -> bool:
    """驗證呼叫來源行程鏈是否為合法瀏覽器，阻斷偽造腳本直接存取"""
    allowed = {"chrome.exe", "msedge.exe", "brave.exe"}
    try:
        proc = psutil.Process(os.getpid())
        for _ in range(4):
            proc = proc.parent()
            if proc is None:
                break
            if proc.name().lower() in allowed:
                return True
    except Exception as e:
        log_msg(f"PID 驗證異常: {e}")
    return False


def prompt_master_password(origin: str) -> str | None:
    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)
    pwd = simpledialog.askstring(
        "Zero-Knowledge Vault 解鎖授權",
        f"偵測到登入表單 ({origin})\n請輸入主密碼以解密憑證：",
        show="*",
        parent=root,
    )
    root.destroy()
    return pwd


def read_message() -> dict | None:
    raw_len = sys.stdin.buffer.read(4)
    if not raw_len or len(raw_len) < 4:
        return None
    msg_len = struct.unpack("<I", raw_len)[0]
    raw_body = sys.stdin.buffer.read(msg_len)
    return json.loads(raw_body.decode("utf-8"))


def send_message(payload: dict) -> None:
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    sys.stdout.buffer.write(struct.pack("<I", len(encoded)))
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()


def find_matching_credential(mgr: SmartVaultManager, origin: str) -> dict | None:
    active_items = mgr.find_credentials_for_domain("")
    if not active_items:
        return None

    for item in active_items:
        if is_domain_match(item.get("domain", ""), origin):
            return {"username": item["username"], "password": item["password"]}
    return None


def main() -> None:
    if not verify_parent_browser():
        log_msg("拒絕未授權之非瀏覽器行程連線")
        sys.exit(1)

    session_token = os.urandom(32).hex()
    mgr = SmartVaultManager(DATA_DIR)
    daemon_client = DaemonIPCClient(DATA_DIR)
    log_msg(f"Native Host 已啟動 | Session Token: {session_token[:12]}...")

    while True:
        msg = read_message()
        if msg is None:
            break

        action = msg.get("action")
        if action == "HANDSHAKE":
            send_message({"status": "ok", "session_token": session_token})
            continue

        incoming_token = msg.get("session_token")
        if incoming_token is not None and not hmac.compare_digest(str(incoming_token), session_token):
            log_msg("拒絕無效 Session Token 請求")
            send_message({"status": "error", "error": "Session Token 驗證失敗"})
            continue

        if action == "SAVE_CREDENTIAL":
            origin = str(msg.get("origin", ""))
            username = str(msg.get("username", ""))
            password = str(msg.get("password", ""))

            # 嚴格前提：僅在背景常駐守護進程運行且已解鎖時執行自動新增／更新（含 30 天舊密碼保留）
            daemon_res = daemon_client.request(
                {
                    "action": "SAVE_CREDENTIAL",
                    "origin": origin,
                    "username": username,
                    "password": password,
                }
            )
            del password
            if daemon_res is None:
                send_message({"status": "skipped", "reason": "daemon_not_running"})
            elif daemon_res.get("status") == "locked":
                send_message({"status": "skipped", "reason": "vault_locked"})
            else:
                send_message(daemon_res)
            continue

        if action == "GET_CREDENTIAL":
            origin = msg.get("origin", "")

            # 1. 優先向背景常駐守護進程索取已解鎖會話中的憑證（免重複 Windows Hello 驗證）
            daemon_res = daemon_client.request({"action": "GET_CREDENTIAL", "origin": origin})
            if daemon_res is not None:
                if daemon_res.get("status") in ("ok", "not_found"):
                    send_message(daemon_res)
                    continue
                if daemon_res.get("status") == "locked":
                    send_message({"status": "locked", "error": "背景密碼庫已鎖定，請先於主程式解鎖"})
                    continue

            # 2. 若背景守護進程未啟動，退回單次硬體驗證查詢模式
            if not mgr.vault_path.exists():
                send_message({"status": "error", "error": "找不到本地加密密碼庫"})
                continue

            try:
                unlocked = False
                if mgr.hw_auth.is_enrolled():
                    try:
                        mgr.unlock_with_windows_hello()
                        unlocked = True
                        log_msg(f"Windows Hello 單次解鎖成功 ({origin})")
                    except PermissionError:
                        send_message({"status": "cancelled"})
                        continue
                    except Exception as hw_err:
                        log_msg(f"Windows Hello 異常，切換為主密碼備援: {hw_err}")

                if not unlocked:
                    master_pwd = prompt_master_password(origin)
                    if not master_pwd:
                        send_message({"status": "cancelled"})
                        continue
                    try:
                        mgr.unlock_with_password(master_pwd)
                    finally:
                        del master_pwd

                cred = find_matching_credential(mgr, origin)
                if cred:
                    send_message({"status": "ok", "credential": cred})
                else:
                    send_message({"status": "not_found"})

            except Exception as exc:
                log_msg(f"解鎖或查詢失敗: {exc}")
                send_message({"status": "error", "error": "驗證失敗或密文完整性受損"})
            finally:
                mgr.lock()


if __name__ == "__main__":
    main()