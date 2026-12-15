import ctypes
import json
import os
import time
from pathlib import Path
from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC_HEADER = b"ZKV\x01"  # 4 bytes Magic + Version (AAD)
SALT_SIZE = 32
IV_SIZE = 12
KEY_SIZE = 32

if os.name == "nt":
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.VirtualLock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _kernel32.VirtualLock.restype = ctypes.c_bool
    _kernel32.VirtualUnlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _kernel32.VirtualUnlock.restype = ctypes.c_bool
    _libc = None
else:
    _kernel32 = None
    _libc = None
    for lib_name in (None, "libc.so.6", "libc.so"):
        try:
            candidate = ctypes.CDLL(lib_name, use_errno=True)
            if hasattr(candidate, "mlock") and hasattr(candidate, "munlock"):
                _libc = candidate
                _libc.mlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
                _libc.mlock.restype = ctypes.c_int
                _libc.munlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
                _libc.munlock.restype = ctypes.c_int
                break
        except (OSError, TypeError, AttributeError):
            # 找不到可用的 libc（mlock）時僅略過記憶體鎖定，不影響加解密
            continue


class SecureKeyBuffer:
    """跨平台鎖定實體記憶體分頁，並於離開作用域或鎖定時安全抹除金鑰"""
    def __init__(self, key_bytes: bytes):
        self.size = len(key_bytes)
        self.buf = ctypes.create_string_buffer(key_bytes, self.size)
        self.addr = ctypes.addressof(self.buf)
        if os.name == "nt" and _kernel32 is not None:
            _kernel32.VirtualLock(self.addr, self.size)
        elif _libc is not None:
            _libc.mlock(self.addr, self.size)

    def get_bytes(self) -> bytes:
        return self.buf.raw

    def wipe(self) -> None:
        if self.addr:
            ctypes.memset(self.addr, 0, self.size)
            if os.name == "nt" and _kernel32 is not None:
                _kernel32.VirtualUnlock(self.addr, self.size)
            elif _libc is not None:
                _libc.munlock(self.addr, self.size)
            self.addr = 0

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.wipe()


def derive_key(master_password: str, salt: bytes) -> SecureKeyBuffer:
    raw_key = hash_secret_raw(
        secret=master_password.encode("utf-8"),
        salt=salt,
        time_cost=4,
        memory_cost=131072,  # 128 MiB
        parallelism=4,
        hash_len=KEY_SIZE,
        type=Type.ID,
    )
    key_buf = SecureKeyBuffer(raw_key)
    del raw_key
    return key_buf


class ZeroKnowledgeVault:
    def __init__(self, vault_path: Path, device_id: str = "device_desktop_01"):
        self.vault_path = vault_path
        self.device_id = device_id

    def read_salt(self) -> bytes:
        blob = self.vault_path.read_bytes()
        if len(blob) < 4 + SALT_SIZE + IV_SIZE + 16 or blob[:4] != MAGIC_HEADER:
            raise ValueError("Vault 檔案格式損毀或版本不相容")
        return blob[4 : 4 + SALT_SIZE]

    def init_vault(self, master_password: str, initial_items: dict | None = None):
        payload = {
            "vault_id": f"v_{os.urandom(4).hex()}",
            "items": initial_items or {},
        }
        self.save_vault(master_password, payload)

    def save_vault(self, master_password: str, payload_obj: dict):
        salt = os.urandom(SALT_SIZE)
        with derive_key(master_password, salt) as key_buf:
            self.save_with_raw_key(key_buf.get_bytes(), payload_obj, salt=salt)

    def save_with_raw_key(self, raw_key: bytes, payload_obj: dict | str, salt: bytes | None = None) -> bytes:
        if len(raw_key) != KEY_SIZE:
            raise ValueError("加密金鑰必須為 256-bit (32 bytes)")

        if salt is None:
            salt = self.read_salt() if self.vault_path.exists() else os.urandom(SALT_SIZE)

        iv = os.urandom(IV_SIZE)
        if isinstance(payload_obj, str):
            plaintext = payload_obj.encode("utf-8")
        else:
            plaintext = json.dumps(payload_obj, ensure_ascii=False).encode("utf-8")

        aesgcm = AESGCM(raw_key)
        ciphertext_with_tag = aesgcm.encrypt(iv, plaintext, MAGIC_HEADER)

        binary_blob = MAGIC_HEADER + salt + iv + ciphertext_with_tag
        self.vault_path.parent.mkdir(parents=True, exist_ok=True)
        self.vault_path.write_bytes(binary_blob)
        return salt

    def load_vault(self, master_password: str) -> dict:
        data, key_buf = self.load_vault_with_key(master_password)
        key_buf.wipe()
        return data

    def load_vault_with_key(self, master_password: str) -> tuple[dict, SecureKeyBuffer]:
        salt = self.read_salt()
        key_buf = derive_key(master_password, salt)
        try:
            data = self.load_with_raw_key(key_buf.get_bytes())
            return data, key_buf
        except Exception:
            key_buf.wipe()
            raise

    def load_with_raw_key(self, raw_key: bytes) -> dict:
        blob = self.vault_path.read_bytes()
        if len(blob) < 4 + SALT_SIZE + IV_SIZE + 16:
            raise ValueError("Vault 檔案格式損毀或長度不足")

        header = blob[:4]
        if header != MAGIC_HEADER:
            raise ValueError("無效的 Vault Magic Header 或版本不相容")

        iv = blob[4 + SALT_SIZE : 4 + SALT_SIZE + IV_SIZE]
        ciphertext_with_tag = blob[4 + SALT_SIZE + IV_SIZE :]

        aesgcm = AESGCM(raw_key)
        plaintext = aesgcm.decrypt(iv, ciphertext_with_tag, header)
        return json.loads(plaintext.decode("utf-8"))

# END OF vault_core.py