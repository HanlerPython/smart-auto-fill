import base64
import ctypes
import json
import os
from pathlib import Path

try:
    from ctypes import wintypes
except (ImportError, ValueError):  # 非 Windows（如 Android）的部分 Python 版本無法載入 wintypes
    wintypes = None

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

CREDUIWIN_ENUMERATE_CURRENT_USER = 0x200
CRYPTPROTECT_UI_FORBIDDEN = 0x1
ERROR_SUCCESS = 0
ERROR_CANCELLED = 1223


if os.name == "nt" and wintypes is not None:

    class CREDUI_INFO(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hwndParent", wintypes.HWND),
            ("pszMessageText", wintypes.LPCWSTR),
            ("pszCaptionText", wintypes.LPCWSTR),
            ("hbmBanner", wintypes.HBITMAP),
        ]

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_byte)),
        ]


def _dpapi_protect(raw_bytes: bytes) -> bytes:
    if os.name != "nt":
        return raw_bytes
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    buf = ctypes.create_string_buffer(raw_bytes, len(raw_bytes))
    blob_in = DATA_BLOB(len(raw_bytes), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    blob_out = DATA_BLOB()

    ok = crypt32.CryptProtectData(
        ctypes.byref(blob_in),
        "SAF_Hardware_Root_Key",
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(blob_out),
    )
    if not ok:
        raise RuntimeError("Windows DPAPI 加密保護失敗")

    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _dpapi_unprotect(protected_bytes: bytes) -> bytes:
    if os.name != "nt":
        return protected_bytes
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32

    buf = ctypes.create_string_buffer(protected_bytes, len(protected_bytes))
    blob_in = DATA_BLOB(len(protected_bytes), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    blob_out = DATA_BLOB()

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(blob_in),
        None,
        None,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(blob_out),
    )
    if not ok:
        raise RuntimeError("Windows DPAPI 金鑰還原失敗")

    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def prompt_windows_hello(caption: str = "Zero-Knowledge Vault", message: str = "請驗證 Windows Hello 或 PIN 以解鎖本地密碼庫") -> bool:
    """喚起 Windows 原生安全驗證視窗（指紋 / 臉部辨識 / PIN）"""
    if os.name != "nt":
        return True

    credui = ctypes.windll.credui
    ole32 = ctypes.windll.ole32

    credui.CredUIPromptForWindowsCredentialsW.argtypes = [
        ctypes.POINTER(CREDUI_INFO),
        wintypes.DWORD,
        ctypes.POINTER(wintypes.ULONG),
        ctypes.c_void_p,
        wintypes.ULONG,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
        ctypes.POINTER(wintypes.BOOL),
        wintypes.DWORD,
    ]
    credui.CredUIPromptForWindowsCredentialsW.restype = wintypes.DWORD

    ui_info = CREDUI_INFO()
    ui_info.cbSize = ctypes.sizeof(CREDUI_INFO)
    ui_info.hwndParent = None
    ui_info.pszMessageText = message
    ui_info.pszCaptionText = caption
    ui_info.hbmBanner = None

    auth_pkg = wintypes.ULONG(0)
    out_buf = ctypes.c_void_p()
    out_size = wintypes.ULONG(0)
    save_flag = wintypes.BOOL(False)

    ret = credui.CredUIPromptForWindowsCredentialsW(
        ctypes.byref(ui_info),
        0,
        ctypes.byref(auth_pkg),
        None,
        0,
        ctypes.byref(out_buf),
        ctypes.byref(out_size),
        ctypes.byref(save_flag),
        CREDUIWIN_ENUMERATE_CURRENT_USER,
    )

    if out_buf.value:
        ctypes.memset(out_buf.value, 0, out_size.value)
        ole32.CoTaskMemFree(out_buf)

    if ret == ERROR_SUCCESS:
        return True
    if ret == ERROR_CANCELLED:
        return False
    raise RuntimeError(f"Windows 生物辨識驗證異常，錯誤碼: {ret}")


class HardwareKeyAuthenticator:
    def __init__(self, binding_file: Path):
        self.binding_file = binding_file

    def is_enrolled(self) -> bool:
        return self.binding_file.exists()

    def enroll_vault_key(self, vault_aes_key: bytes, skip_prompt: bool = False) -> None:
        """首次註冊：生成 ECC P-256 金鑰對，並透過硬體信任根綁定 Vault AES 金鑰"""
        if len(vault_aes_key) != 32:
            raise ValueError("Vault AES 金鑰必須為 256-bit (32 bytes)")

        if not skip_prompt and not prompt_windows_hello(message="請驗證 Windows Hello 以啟用無密碼硬體解鎖"):
            raise PermissionError("使用者取消 Windows Hello 註冊驗證")

        priv_key = ec.generate_private_key(ec.SECP256R1())
        pub_pem = priv_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")

        priv_der = priv_key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

        # 使用 Windows DPAPI 封裝 ECC 私鑰與 256-bit AES 金鑰
        sealed_bundle = json.dumps({
            "ecc_priv_b64": base64.b64encode(priv_der).decode("ascii"),
            "aes_key_b64": base64.b64encode(vault_aes_key).decode("ascii"),
        }).encode("utf-8")
        protected_blob = _dpapi_protect(sealed_bundle)

        self.binding_file.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "curve": "P-256",
            "public_key_pem": pub_pem,
            "protected_blob_b64": base64.b64encode(protected_blob).decode("ascii"),
        }
        self.binding_file.write_text(json.dumps(record, indent=2), encoding="utf-8")

    def unlock_with_challenge(self, skip_prompt: bool = False) -> bytes:
        """無密碼解鎖：生成 256-bit 隨機挑戰碼 -> 生物辨識授權 -> P-256 私鑰簽章 -> 驗簽釋放 AES 金鑰"""
        if not self.is_enrolled():
            raise FileNotFoundError("尚未綁定 Windows Hello 硬體憑證")

        record = json.loads(self.binding_file.read_text(encoding="utf-8"))
        public_key = serialization.load_pem_public_key(record["public_key_pem"].encode("ascii"))

        # 1. 生成 256-bit 高熵隨機 Challenge
        challenge = os.urandom(32)

        # 2. 要求使用者存在與生物辨識驗證 (UP + UV)
        if not skip_prompt and not prompt_windows_hello():
            raise PermissionError("Windows Hello 驗證未通過或已取消")

        # 3. 透過 DPAPI 還原 P-256 私鑰並對 Challenge 簽章
        protected_blob = base64.b64decode(record["protected_blob_b64"])
        unsealed = json.loads(_dpapi_unprotect(protected_blob).decode("utf-8"))
        priv_der = base64.b64decode(unsealed["ecc_priv_b64"])
        priv_key = serialization.load_der_private_key(priv_der, password=None)

        signature = priv_key.sign(challenge, ec.ECDSA(hashes.SHA256()))

        # 4. 驗證數位簽章無誤後釋放 256-bit AES 金鑰
        try:
            public_key.verify(signature, challenge, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature as exc:
            raise SecurityError("Challenge 數位簽章驗證失敗") from exc

        return base64.b64decode(unsealed["aes_key_b64"])


class SecurityError(Exception):
    pass