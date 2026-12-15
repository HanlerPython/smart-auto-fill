import json
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
HOST_NAME = "com.saf.vault_host"


def main() -> None:
    if os.name != "nt":
        print("此腳本目前針對 Windows 登錄檔設計；Linux/macOS 請將 manifest 複製至對應瀏覽器 NativeMessagingHosts 目錄。")
        return

    ext_id = sys.argv[1].strip() if len(sys.argv) > 1 else input("請貼上 Chrome 擴充功能 ID (32 位小寫英文字母): ").strip()
    if len(ext_id) != 32 or not ext_id.isalpha():
        print("錯誤：無效的 Chrome 擴充功能 ID，請至 chrome://extensions/ 複製正確 ID。")
        sys.exit(1)

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    python_exe = Path(sys.executable).resolve()
    native_script = (BASE_DIR / "backend" / "native_host.py").resolve()
    stderr_log = (DATA_DIR / "host_stderr.log").resolve()
    bat_path = (DATA_DIR / "native_host.bat").resolve()
    manifest_path = (DATA_DIR / f"{HOST_NAME}.json").resolve()

    bat_content = f'@echo off\r\n"{python_exe}" "{native_script}" 2>> "{stderr_log}"\r\n'
    bat_path.write_text(bat_content, encoding="utf-8")

    manifest_data = {
        "name": HOST_NAME,
        "description": "Zero-Knowledge Edge-AI Vault Native Messaging Host",
        "path": str(bat_path),
        "type": "stdio",
        "allowed_origins": [f"chrome-extension://{ext_id}/"],
    }
    manifest_path.write_text(json.dumps(manifest_data, indent=2, ensure_ascii=False), encoding="utf-8")

    import winreg
    reg_subkey = rf"Software\Google\Chrome\NativeMessagingHosts\{HOST_NAME}"
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, reg_subkey) as key:
        winreg.SetValueEx(key, "", 0, winreg.REG_SZ, str(manifest_path))

    print(f"已完成 Native Messaging 註冊：\n- 批次檔: {bat_path}\n- 設定檔: {manifest_path}\n- 登錄檔: HKCU\\{reg_subkey}")


if __name__ == "__main__":
    main()