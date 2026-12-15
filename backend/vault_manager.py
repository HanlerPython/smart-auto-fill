import json
import os
import socket
import time
import uuid
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from backend.crdt_engine import VaultCRDT
from backend.hw_auth import HardwareKeyAuthenticator
from backend.p2p_sync import P2PSyncNode
from backend.password_policy import validate_master_password
from backend.vault_core import SALT_SIZE, SecureKeyBuffer, ZeroKnowledgeVault, derive_key

HISTORY_RETENTION_DAYS = 30
HISTORY_RETENTION_SECONDS = HISTORY_RETENTION_DAYS * 86400


def normalize_domain(origin: str) -> str:
    raw = (origin or "").strip()
    if not raw:
        return ""
    lower = raw.lower()
    if lower.startswith("app://"):
        app_name = lower[6:].split("/")[0].split(":")[0].strip()
        return f"app://{app_name}" if app_name else ""
    if lower in ("null", "file", "file://"):
        return "file://local"
    if lower.startswith("file://"):
        filename = Path(urlparse(raw).path).name
        return filename.lower() if filename else "file://local"
    if "://" in lower:
        parsed = urlparse(lower)
        host = parsed.hostname or ""
        return host
    return lower.split("/")[0].split(":")[0]


def is_domain_match(stored_domain: str, request_origin: str) -> bool:
    """嚴格比對：支援 app:// 桌面程式精確比對、完整網域相等，以及具備點號邊界的子網域匹配"""
    s = normalize_domain(stored_domain)
    r = normalize_domain(request_origin)
    if not s or not r:
        return False
    if s.startswith("app://") or r.startswith("app://"):
        return s == r
    if s == r:
        return True
    if s.startswith("www.") and s[4:] == r:
        return True
    if "." in s and not s.endswith((".html", ".htm")) and r.endswith("." + s):
        return True
    return False


class SmartVaultManager:
    def __init__(self, data_dir: Path, device_id: str | None = None):
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self.vault_path = self.data_dir / "vault.zkv"
        self.hw_binding_path = self.data_dir / "hw_passkey.json"
        self.device_id = device_id or f"desktop_{socket.gethostname()}"

        self.vault = ZeroKnowledgeVault(self.vault_path, device_id=self.device_id)
        self.hw_auth = HardwareKeyAuthenticator(self.hw_binding_path)
        self.crdt: VaultCRDT | None = None
        self._key_buf: SecureKeyBuffer | None = None

    @property
    def is_unlocked(self) -> bool:
        return self.crdt is not None and self._key_buf is not None

    def initialize_new_vault(
        self,
        master_password: str,
        enroll_windows_hello: bool = True,
        skip_prompt: bool = False,
    ) -> None:
        errors = validate_master_password(master_password)
        if errors:
            raise ValueError("主密碼不符合規則：" + "；".join(errors))
        self.lock()
        self.crdt = VaultCRDT(device_id=self.device_id)
        salt = os.urandom(SALT_SIZE)
        self._key_buf = derive_key(master_password, salt)
        self._persist(salt=salt)

        if enroll_windows_hello:
            self.hw_auth.enroll_vault_key(self._key_buf.get_bytes(), skip_prompt=skip_prompt)

    def unlock_with_password(self, master_password: str) -> None:
        self.lock()
        data, key_buf = self.vault.load_vault_with_key(master_password)
        self._key_buf = key_buf
        self.crdt = VaultCRDT.from_json(json.dumps(data, ensure_ascii=False), device_id=self.device_id)
        if self._prune_expired_history():
            self._persist()

    def unlock_with_windows_hello(self, skip_prompt: bool = False) -> None:
        self.lock()
        raw_key = self.hw_auth.unlock_with_challenge(skip_prompt=skip_prompt)
        key_buf = SecureKeyBuffer(raw_key)
        del raw_key
        try:
            data = self.vault.load_with_raw_key(key_buf.get_bytes())
            self._key_buf = key_buf
            self.crdt = VaultCRDT.from_json(json.dumps(data, ensure_ascii=False), device_id=self.device_id)
            if self._prune_expired_history():
                self._persist()
        except Exception:
            key_buf.wipe()
            raise

    def _persist(self, salt: bytes | None = None) -> None:
        if not self.is_unlocked or self.crdt is None or self._key_buf is None:
            raise RuntimeError("密碼庫尚未解鎖")
        self.vault.save_with_raw_key(self._key_buf.get_bytes(), self.crdt.to_json(), salt=salt)

    def _get_items_map(self) -> dict[str, dict[str, Any]]:
        if self.crdt is None:
            return {}
        items = getattr(self.crdt, "items", None)
        return items if isinstance(items, dict) else {}

    def _prune_expired_history(self, retention_days: int = HISTORY_RETENTION_DAYS) -> bool:
        """清除超過保留天數（預設 30 天）的歷史舊密碼，回傳是否有資料變動"""
        cutoff = int(time.time()) - (retention_days * 86400)
        changed = False
        for item in self._get_items_map().values():
            history = item.get("history")
            if not isinstance(history, list) or not history:
                continue
            valid = [h for h in history if int(h.get("archived_at", 0)) >= cutoff]
            if len(valid) != len(history):
                item["history"] = valid
                changed = True
        return changed

    def _archive_previous_version(
        self,
        item_id: str,
        old_username: str,
        old_password: str,
        old_timestamp: int,
        retention_days: int = HISTORY_RETENTION_DAYS,
    ) -> None:
        items_map = self._get_items_map()
        if item_id not in items_map:
            return
        now = int(time.time())
        cutoff = now - (retention_days * 86400)
        history = items_map[item_id].get("history")
        if not isinstance(history, list):
            history = []

        history = [h for h in history if int(h.get("archived_at", 0)) >= cutoff]
        history.append(
            {
                "password": old_password,
                "username": old_username,
                "updated_at": int(old_timestamp or now),
                "archived_at": now,
                "device_id": self.device_id,
            }
        )
        items_map[item_id]["history"] = history

    def add_or_update_credential(
        self, domain: str, username: str, password: str, item_id: str | None = None
    ) -> dict[str, Any]:
        if not self.is_unlocked or self.crdt is None:
            raise RuntimeError("密碼庫尚未解鎖")

        items_map = self._get_items_map()
        existing_history: list[dict[str, Any]] = []
        if item_id and item_id in items_map and not items_map[item_id].get("tombstone"):
            prev = items_map[item_id]
            existing_history = list(prev.get("history") or [])
            if prev.get("password") and prev.get("password") != password:
                now = int(time.time())
                existing_history.append(
                    {
                        "password": prev["password"],
                        "username": prev.get("username", ""),
                        "updated_at": int(prev.get("timestamp") or prev.get("last_modified_timestamp") or now),
                        "archived_at": now,
                        "device_id": self.device_id,
                    }
                )

        cid = item_id or f"item_{uuid.uuid4().hex[:8]}"
        rec = self.crdt.upsert_item(cid, domain=domain, username=username, password=password)
        if cid in items_map:
            items_map[cid]["history"] = existing_history
        self._prune_expired_history()
        self._persist()
        return rec

    def upsert_web_credential(self, origin: str, username: str, password: str) -> dict[str, Any]:
        """瀏覽器表單送出時自動比對網域：不存在則新增，已存在且密碼變更則更新並保留舊密碼 30 天"""
        if not self.is_unlocked or self.crdt is None:
            raise RuntimeError("密碼庫尚未解鎖")
        if not password:
            return {"status": "ignored", "reason": "empty_password"}

        clean_domain = normalize_domain(origin)
        if not clean_domain:
            return {"status": "ignored", "reason": "invalid_origin"}

        items_map = self._get_items_map()
        domain_matches: list[tuple[str, dict[str, Any]]] = []
        for cid, item in items_map.items():
            if item.get("tombstone"):
                continue
            if is_domain_match(item.get("domain", ""), origin):
                domain_matches.append((cid, item))

        target_pair: tuple[str, dict[str, Any]] | None = None
        if len(domain_matches) == 1:
            single_cid, single_item = domain_matches[0]
            # 若同一網域已有單一帳號，且新輸入不同帳號名（非空），則視為新帳號新增；否則更新該筆
            if not username or not single_item.get("username") or single_item.get("username") == username:
                target_pair = (single_cid, single_item)
        elif len(domain_matches) > 1:
            if not username:
                # 未提供帳號名（例如兩段式登入的密碼頁）且同網域有多組帳號：無法判斷屬於哪一組，
                # 若密碼與某組相同視為未變動，否則略過，避免新增一筆空白帳號
                same = next(((cid, it) for cid, it in domain_matches if it.get("password") == password), None)
                if same:
                    return {"status": "unchanged", "item_id": same[0], "domain": same[1].get("domain", clean_domain)}
                return {"status": "ignored", "reason": "ambiguous_username", "domain": clean_domain}
            for cid, item in domain_matches:
                if item.get("username", "") == username:
                    target_pair = (cid, item)
                    break

        if target_pair is not None:
            target_cid, existing = target_pair
            old_pwd = existing.get("password", "")
            old_user = existing.get("username", "")
            final_user = username if username else old_user

            # 冪等檢查：帳號與密碼皆未變動時不重複寫入歷史紀錄
            if old_pwd == password and old_user == final_user:
                return {"status": "unchanged", "item_id": target_cid, "domain": existing.get("domain", clean_domain)}

            preserved_history = list(existing.get("history") or [])
            old_ts = int(existing.get("timestamp") or existing.get("last_modified_timestamp") or time.time())
            self.crdt.upsert_item(
                target_cid,
                domain=existing.get("domain", clean_domain),
                username=final_user,
                password=password,
            )
            if target_cid in items_map:
                items_map[target_cid]["history"] = preserved_history
            if old_pwd and old_pwd != password:
                self._archive_previous_version(target_cid, old_user, old_pwd, old_ts)

            self._prune_expired_history()
            self._persist()
            return {"status": "updated", "item_id": target_cid, "domain": existing.get("domain", clean_domain)}

        new_cid = f"item_{uuid.uuid4().hex[:8]}"
        self.crdt.upsert_item(new_cid, domain=clean_domain, username=username, password=password)
        if new_cid in items_map:
            items_map[new_cid]["history"] = []
        self._persist()
        return {"status": "created", "item_id": new_cid, "domain": clean_domain}

    def restore_history_version(self, item_id: str, history_index: int) -> dict[str, Any]:
        """將 30 天內的歷史舊密碼還原為目前啟用密碼，並把現行密碼封存進歷史紀錄"""
        if not self.is_unlocked or self.crdt is None:
            raise RuntimeError("密碼庫尚未解鎖")

        items_map = self._get_items_map()
        if item_id not in items_map or items_map[item_id].get("tombstone"):
            raise KeyError("找不到指定的憑證項目")

        item = items_map[item_id]
        history = list(item.get("history") or [])
        if history_index < 0 or history_index >= len(history):
            raise IndexError("歷史版本索引無效")

        chosen = history.pop(history_index)
        cur_pwd = item.get("password", "")
        cur_user = item.get("username", "")
        cur_ts = int(item.get("timestamp") or item.get("last_modified_timestamp") or time.time())
        restored_user = chosen.get("username") or cur_user
        restored_pwd = chosen["password"]

        self.crdt.upsert_item(
            item_id,
            domain=item.get("domain", ""),
            username=restored_user,
            password=restored_pwd,
        )
        items_map[item_id]["history"] = history
        if cur_pwd and cur_pwd != restored_pwd:
            self._archive_previous_version(item_id, cur_user, cur_pwd, cur_ts)

        self._prune_expired_history()
        self._persist()
        return {"status": "restored", "item_id": item_id}

    def delete_credential(self, item_id: str) -> None:
        if not self.is_unlocked or self.crdt is None:
            raise RuntimeError("密碼庫尚未解鎖")
        if hasattr(self.crdt, "delete_item"):
            self.crdt.delete_item(item_id)
        else:
            items_map = self._get_items_map()
            if item_id in items_map:
                items_map[item_id]["tombstone"] = True
                items_map[item_id]["history"] = []
        self._persist()

    def list_all_entries(self) -> list[dict[str, Any]]:
        """供 GUI 檢視使用（包含 30 天歷史紀錄與剩餘天數）"""
        if not self.is_unlocked or self.crdt is None:
            raise RuntimeError("密碼庫尚未解鎖")
        self._prune_expired_history()
        now = int(time.time())
        entries: list[dict[str, Any]] = []
        for cid, item in self._get_items_map().items():
            if item.get("tombstone"):
                continue
            raw_hist = item.get("history") or []
            formatted_hist = []
            for idx, h in enumerate(raw_hist):
                archived_at = int(h.get("archived_at", now))
                remain_sec = max(0, HISTORY_RETENTION_SECONDS - (now - archived_at))
                remain_days = max(1, (remain_sec + 86399) // 86400) if remain_sec > 0 else 0
                formatted_hist.append(
                    {
                        "index": idx,
                        "password": h.get("password", ""),
                        "username": h.get("username", ""),
                        "archived_at": archived_at,
                        "remaining_days": remain_days,
                    }
                )
            entries.append(
                {
                    "id": cid,
                    "domain": item.get("domain", ""),
                    "username": item.get("username", ""),
                    "password": item.get("password", ""),
                    "timestamp": item.get("timestamp") or item.get("last_modified_timestamp") or 0,
                    "history": formatted_hist,
                }
            )
        entries.sort(key=lambda x: x["timestamp"], reverse=True)
        return entries

    def find_web_credentials(self, origin: str, limit: int = 20) -> list[dict[str, str]]:
        """回傳符合網域的所有帳號（僅 username/password，剝除 history），最近更新者在前；同帳號名只保留最新一筆"""
        matches = [
            item
            for item in self.find_credentials_for_domain("")
            if is_domain_match(item.get("domain", ""), origin)
        ]
        matches.sort(key=lambda it: int(it.get("timestamp") or 0), reverse=True)

        seen: set[str] = set()
        results: list[dict[str, str]] = []
        for item in matches:
            username = item.get("username", "")
            if username in seen:
                continue
            seen.add(username)
            results.append({"username": username, "password": item.get("password", "")})
            if len(results) >= limit:
                break
        return results

    def find_credentials_for_domain(self, domain: str) -> list[dict[str, Any]]:
        if not self.is_unlocked or self.crdt is None:
            raise RuntimeError("密碼庫尚未解鎖")
        return self.crdt.get_active_credentials(domain=domain)

    def start_p2p_sync_host(
        self, on_synced: Callable[[dict[str, list[str]]], None] | None = None
    ) -> tuple[P2PSyncNode, str]:
        if not self.is_unlocked or self.crdt is None:
            raise RuntimeError("密碼庫尚未解鎖")
        host_crdt = self.crdt

        def _after_merge(stats: dict[str, list[str]]) -> None:
            # Host 端合併後必須寫回加密檔案，否則對端傳來的資料只存在記憶體，上鎖或重啟即遺失
            if self.crdt is not host_crdt or not self.is_unlocked:
                return  # 期間已上鎖或重新解鎖，略過寫入
            self._prune_expired_history()
            self._persist()
            if on_synced is not None:
                on_synced(stats)

        node = P2PSyncNode(host_crdt, on_merged=_after_merge)
        pairing_uri = node.start_server_and_mdns()
        return node, pairing_uri

    def sync_as_client(self, pairing_uri: str) -> dict[str, list[str]]:
        if not self.is_unlocked or self.crdt is None:
            raise RuntimeError("密碼庫尚未解鎖")
        node = P2PSyncNode(self.crdt)
        try:
            stats = node.sync_with_pairing_uri(pairing_uri)
            self._prune_expired_history()
            self._persist()
            return stats
        finally:
            node.stop()

    def run_gc(self, trusted_devices: list[str], retention_days: int = HISTORY_RETENTION_DAYS) -> dict[str, int]:
        if not self.is_unlocked or self.crdt is None:
            raise RuntimeError("密碼庫尚未解鎖")
        report = self.crdt.garbage_collect(trusted_devices=trusted_devices, retention_days=retention_days)
        self._prune_expired_history(retention_days=retention_days)
        self._persist()
        return report

    def reset_vault(self, keep_backup: bool = True) -> Path | None:
        """清除現有密碼庫與硬體信任根綁定以重新初始化；可選擇將舊密文移至備份目錄"""
        self.lock()
        targets = [p for p in (self.vault_path, self.hw_binding_path) if p.exists()]
        if not targets:
            return None

        if keep_backup:
            ts = time.strftime("%Y%m%d_%H%M%S")
            backup_dir = self.data_dir / f"backup_{ts}"
            backup_dir.mkdir(parents=True, exist_ok=True)
            for path in targets:
                path.replace(backup_dir / path.name)
            return backup_dir

        for path in targets:
            path.unlink(missing_ok=True)
        return None

    def lock(self) -> None:
        if self._key_buf is not None:
            self._key_buf.wipe()
            self._key_buf = None
        self.crdt = None