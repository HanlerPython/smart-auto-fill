import copy
import hashlib
import json
import time
from typing import Any


def compute_node_hash(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()[:16]


class VaultCRDT:
    def __init__(self, device_id: str, vault_id: str = "default_vault"):
        self.device_id = device_id
        self.vault_id = vault_id
        self.items: dict[str, dict[str, Any]] = {}
        # 追蹤各信任設備已知的最新向量時鐘，供墓碑回收判定
        self.known_peer_clocks: dict[str, dict[str, int]] = {device_id: {}}

    def _increment_clock(self, current_vc: dict[str, int]) -> dict[str, int]:
        vc = dict(current_vc)
        vc[self.device_id] = vc.get(self.device_id, 0) + 1
        self._update_local_summary_clock(vc)
        return vc

    def _update_local_summary_clock(self, item_vc: dict[str, int]) -> None:
        local_summary = self.known_peer_clocks.setdefault(self.device_id, {})
        for dev, cnt in item_vc.items():
            if cnt > local_summary.get(dev, 0):
                local_summary[dev] = cnt

    def upsert_item(
        self,
        item_id: str,
        domain: str,
        username: str,
        password: str,
        timestamp_ms: int | None = None,
    ) -> dict[str, Any]:
        existing = self.items.get(item_id)
        prev_vc = existing["vector_clock"] if existing else {}
        prev_hash = existing["dag_head"] if existing else None

        new_vc = self._increment_clock(prev_vc)
        ts = timestamp_ms if timestamp_ms is not None else int(time.time() * 1000)

        node_core = {
            "item_id": item_id,
            "domain": domain,
            "username": username,
            "password": password,
            "vector_clock": new_vc,
            "timestamp": ts,
            "writer_id": self.device_id,
            "tombstone": False,
        }
        node_hash = compute_node_hash(node_core)
        dag_history = list(existing["dag_history"]) if existing else []
        dag_history.append({
            "hash": node_hash,
            "parents": [prev_hash] if prev_hash else [],
            "writer": self.device_id,
            "timestamp": ts,
            "username": username,
            "password": password,
        })

        record = {
            **node_core,
            "dag_head": node_hash,
            "dag_history": dag_history,
        }
        self.items[item_id] = record
        return record

    def get_item_history(self, item_id: str) -> list[dict[str, Any]]:
        """回傳指定憑證的所有歷史與衝突覆蓋版本，供用戶檢視或還原"""
        item = self.items.get(item_id)
        if not item:
            return []
        return sorted(item["dag_history"], key=lambda n: n.get("timestamp", 0), reverse=True)

    def garbage_collect(self, trusted_devices: list[str], retention_days: int = 30) -> dict[str, int]:
        """僅清除超過 retention_days 天數之已確認墓碑與過期歷史快照"""
        now_ms = int(time.time() * 1000)
        cutoff_ms = now_ms - (retention_days * 86400 * 1000)
        pruned_tombstones = 0
        compacted_nodes = 0

        for item_id in list(self.items.keys()):
            item = self.items[item_id]
            if item["tombstone"] and item["timestamp"] < cutoff_ms:
                all_acknowledged = all(
                    all(
                        self.known_peer_clocks.get(dev, {}).get(writer, 0) >= count
                        for writer, count in item["vector_clock"].items()
                    )
                    for dev in trusted_devices
                )
                if all_acknowledged:
                    del self.items[item_id]
                    pruned_tombstones += 1
                    continue

            # 保留最新一筆，以及未超過 retention_days 的歷史衝突版本
            if len(item["dag_history"]) > 1:
                latest_node = item["dag_history"][-1]
                retained = [
                    node for node in item["dag_history"][:-1]
                    if node.get("timestamp", 0) >= cutoff_ms
                ]
                compacted_nodes += (len(item["dag_history"]) - 1) - len(retained)
                item["dag_history"] = retained + [latest_node]

        return {"pruned_tombstones": pruned_tombstones, "compacted_dag_nodes": compacted_nodes}

    def delete_item(self, item_id: str, timestamp_ms: int | None = None) -> dict[str, Any] | None:
        existing = self.items.get(item_id)
        if not existing:
            return None

        new_vc = self._increment_clock(existing["vector_clock"])
        ts = timestamp_ms if timestamp_ms is not None else int(time.time() * 1000)

        node_core = {
            "item_id": item_id,
            "domain": existing["domain"],
            "username": "",
            "password": "",
            "vector_clock": new_vc,
            "timestamp": ts,
            "writer_id": self.device_id,
            "tombstone": True,
        }
        node_hash = compute_node_hash(node_core)
        dag_history = list(existing["dag_history"])
        dag_history.append({"hash": node_hash, "parents": [existing["dag_head"]], "writer": self.device_id})

        record = {
            **node_core,
            "dag_head": node_hash,
            "dag_history": dag_history,
        }
        self.items[item_id] = record
        return record

    @staticmethod
    def compare_vector_clocks(vc_local: dict[str, int], vc_remote: dict[str, int]) -> str:
        all_keys = set(vc_local.keys()) | set(vc_remote.keys())
        local_le_remote = all(vc_local.get(k, 0) <= vc_remote.get(k, 0) for k in all_keys)
        remote_le_local = all(vc_remote.get(k, 0) <= vc_local.get(k, 0) for k in all_keys)

        if local_le_remote and remote_le_local:
            return "EQUAL"
        if local_le_remote:
            return "BEFORE"      # remote 因果領先 local
        if remote_le_local:
            return "AFTER"       # local 因果領先 remote
        return "CONCURRENT"      # 離線並發修改

    @staticmethod
    def merge_vector_clocks(vc1: dict[str, int], vc2: dict[str, int]) -> dict[str, int]:
        all_keys = set(vc1.keys()) | set(vc2.keys())
        return {k: max(vc1.get(k, 0), vc2.get(k, 0)) for k in all_keys}

    def merge_remote_state(self, remote_state: dict[str, Any]) -> dict[str, list[str]]:
        stats = {"inserted": [], "causal_updated": [], "conflict_resolved": [], "ignored": []}

        remote_dev = remote_state.get("device_id")
        remote_summary = remote_state.get("summary_clock", {})
        if remote_dev:
            self.known_peer_clocks[remote_dev] = dict(remote_summary)

        remote_items: dict[str, dict[str, Any]] = remote_state.get("items", {})
        for item_id, r_item in remote_items.items():
            self._update_local_summary_clock(r_item["vector_clock"])

            if item_id not in self.items:
                self.items[item_id] = copy.deepcopy(r_item)
                stats["inserted"].append(item_id)
                continue

            l_item = self.items[item_id]
            relation = self.compare_vector_clocks(l_item["vector_clock"], r_item["vector_clock"])

            if relation == "EQUAL" or relation == "AFTER":
                stats["ignored"].append(item_id)
                continue

            if relation == "BEFORE":
                self.items[item_id] = copy.deepcopy(r_item)
                stats["causal_updated"].append(item_id)
                continue

            # CONCURRENT 並發衝突仲裁：LWW 時間戳優先，相同則以 writer_id 字典序決定
            merged_vc = self.merge_vector_clocks(l_item["vector_clock"], r_item["vector_clock"])
            remote_wins = (r_item["timestamp"], r_item["writer_id"]) > (
                l_item["timestamp"],
                l_item["writer_id"],
            )
            winner = copy.deepcopy(r_item if remote_wins else l_item)

            # 合併 DAG 雙親節點，保留並發收斂軌跡
            seen_hashes = {n["hash"] for n in l_item["dag_history"]}
            merged_history = list(l_item["dag_history"])
            for node in r_item["dag_history"]:
                if node["hash"] not in seen_hashes:
                    merged_history.append(node)
                    seen_hashes.add(node["hash"])

            merge_node_hash = compute_node_hash({"merged_vc": merged_vc, "winner": winner["dag_head"]})
            merged_history.append(
                {
                    "hash": merge_node_hash,
                    "parents": [l_item["dag_head"], r_item["dag_head"]],
                    "writer": self.device_id,
                }
            )

            winner["vector_clock"] = merged_vc
            winner["dag_head"] = merge_node_hash
            winner["dag_history"] = merged_history
            self.items[item_id] = winner
            stats["conflict_resolved"].append(item_id)

        return stats

    def garbage_collect(self, trusted_devices: list[str]) -> dict[str, int]:
        """當所有信任設備皆已確認接收墓碑版本後，物理抹除墓碑並壓縮 DAG 歷史快照"""
        pruned_tombstones = 0
        compacted_nodes = 0

        for item_id in list(self.items.keys()):
            item = self.items[item_id]
            if item["tombstone"]:
                all_acknowledged = all(
                    all(
                        self.known_peer_clocks.get(dev, {}).get(writer, 0) >= count
                        for writer, count in item["vector_clock"].items()
                    )
                    for dev in trusted_devices
                )
                if all_acknowledged:
                    del self.items[item_id]
                    pruned_tombstones += 1
                    continue

            # 快照壓縮：僅保留最新收斂頭節點
            hist_len = len(item["dag_history"])
            if hist_len > 1:
                compacted_nodes += hist_len - 1
                item["dag_history"] = [item["dag_history"][-1]]

        return {"pruned_tombstones": pruned_tombstones, "compacted_dag_nodes": compacted_nodes}

    def get_active_credentials(self, domain: str | None = None) -> list[dict[str, Any]]:
        results = []
        for item in self.items.values():
            if item["tombstone"]:
                continue
            if domain is None or domain in item["domain"]:
                results.append(item)
        return results

    def export_sync_payload(self) -> dict[str, Any]:
        return {
            "vault_id": self.vault_id,
            "device_id": self.device_id,
            "summary_clock": self.known_peer_clocks.get(self.device_id, {}),
            "items": self.items,
        }

    def to_json(self) -> str:
        return json.dumps(
            {
                "vault_id": self.vault_id,
                "device_id": self.device_id,
                "known_peer_clocks": self.known_peer_clocks,
                "items": self.items,
            },
            ensure_ascii=False,
        )

    @classmethod
    def from_json(cls, raw_json: str, device_id: str) -> "VaultCRDT":
        data = json.loads(raw_json)
        instance = cls(device_id=device_id, vault_id=data.get("vault_id", "default_vault"))
        instance.items = data.get("items", {})
        instance.known_peer_clocks = data.get("known_peer_clocks", {device_id: {}})
        return instance