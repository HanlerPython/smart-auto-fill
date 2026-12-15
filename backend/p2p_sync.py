import base64
import hashlib
import json
import os
import socket
import struct
import threading
import time
from typing import Any, Callable

import qrcode
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from zeroconf import ServiceBrowser, ServiceInfo, ServiceListener, Zeroconf

from backend.crdt_engine import VaultCRDT

SERVICE_TYPE = "_saf-p2p._tcp.local."


def get_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def derive_session_key(private_key: X25519PrivateKey, peer_public_bytes: bytes) -> bytes:
    peer_pub = X25519PublicKey.from_public_bytes(peer_public_bytes)
    shared_secret = private_key.exchange(peer_pub)
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"saf-p2p-e2ee-v1",
    ).derive(shared_secret)


def send_plain_frame(sock: socket.socket, obj: dict[str, Any]) -> None:
    raw = json.dumps(obj).encode("utf-8")
    sock.sendall(struct.pack("!I", len(raw)) + raw)


def recv_plain_frame(sock: socket.socket) -> dict[str, Any]:
    header = _recv_exact(sock, 4)
    length = struct.unpack("!I", header)[0]
    if length > 10 * 1024 * 1024:
        raise ValueError("封包長度超過安全上限")
    raw = _recv_exact(sock, length)
    return json.loads(raw.decode("utf-8"))


def send_encrypted_frame(sock: socket.socket, key: bytes, obj: dict[str, Any]) -> None:
    plaintext = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    packet = nonce + ciphertext
    sock.sendall(struct.pack("!I", len(packet)) + packet)


def recv_encrypted_frame(sock: socket.socket, key: bytes) -> dict[str, Any]:
    header = _recv_exact(sock, 4)
    length = struct.unpack("!I", header)[0]
    if length < 28 or length > 10 * 1024 * 1024:
        raise ValueError("加密封包長度異常")
    packet = _recv_exact(sock, length)
    nonce, ciphertext = packet[:12], packet[12:]
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    return json.loads(plaintext.decode("utf-8"))


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("連線提前中斷")
        buf.extend(chunk)
    return bytes(buf)


def _device_hash(device_id: str) -> str:
    return hashlib.sha256(device_id.encode("utf-8")).hexdigest()[:16]


class _MdnsCollector(ServiceListener):
    def __init__(self, self_device_id: str):
        self.self_device_id = self_device_id
        self.self_hash = _device_hash(self_device_id)
        self.peers: dict[str, dict[str, Any]] = {}
        self.lock = threading.Lock()

    def add_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        info = zc.get_service_info(type_, name)
        if not info:
            return
        # 服務名稱為隨機實例名稱，改以 device_hash 屬性辨識是否為本機
        dev_hash = info.properties.get(b"device_hash", b"").decode("utf-8")
        if dev_hash == self.self_hash:
            return
        ips = info.parsed_addresses()
        if not ips:
            return
        instance = name.replace(f".{type_}", "")
        with self.lock:
            self.peers[instance] = {
                "device_id": instance,
                "ip": ips[0],
                "port": info.port,
                "device_hash": dev_hash,
            }

    def update_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        self.add_service(zc, type_, name)

    def remove_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        dev_id = name.replace(f".{type_}", "")
        with self.lock:
            self.peers.pop(dev_id, None)


class P2PSyncNode:
    def __init__(
        self,
        crdt: VaultCRDT,
        bind_ip: str | None = None,
        port: int = 0,
        on_merged: Callable[[dict[str, list[str]]], None] | None = None,
    ):
        self.crdt = crdt
        # Host 端完成一次同步合併後的回呼（用於寫回加密檔案並更新畫面）
        self.on_merged = on_merged
        self.device_id = crdt.device_id
        self.ip = bind_ip or get_lan_ip()
        self.port = port

        self._ephemeral_priv: X25519PrivateKey | None = None
        self._server_sock: socket.socket | None = None
        self._running = False
        self._zeroconf: Zeroconf | None = None
        self._service_info: ServiceInfo | None = None
        self._listener: _MdnsCollector | None = None
        self._browser: ServiceBrowser | None = None

    def start_server_and_mdns(self) -> str:
        """啟動 TCP 監聽、註冊 mDNS 廣播並生成帶外配對 QR Code 字串"""
        self._ephemeral_priv = X25519PrivateKey.generate()
        pub_bytes = self._ephemeral_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind((self.ip, self.port))
        self.port = self._server_sock.getsockname()[1]
        self._server_sock.listen(5)
        self._running = True

        threading.Thread(target=self._accept_loop, daemon=True).start()

        # 註冊 mDNS 服務（僅廣播設備雜湊，防止區域網路資訊洩漏）
        dev_hash = _device_hash(self.device_id)
        # 實例名稱使用雜湊前綴加隨機尾碼：不在區網廣播主機名稱，且每次啟動唯一，
        # 避免殘留註冊或多台 Android（主機名皆為 localhost）造成 NonUniqueNameException
        instance_name = f"zkv-{dev_hash[:8]}-{os.urandom(3).hex()}"
        # mDNS 僅為輔助探索；配對一律透過 URI 內的 IP/port 直連，因此註冊失敗（例如 Android
        # 未取得 multicast 權限、網路不支援群播）時略過廣播，不影響同步
        try:
            self._zeroconf = Zeroconf()
            self._service_info = ServiceInfo(
                SERVICE_TYPE,
                f"{instance_name}.{SERVICE_TYPE}",
                addresses=[socket.inet_aton(self.ip)],
                port=self.port,
                properties={"device_hash": dev_hash},
            )
            self._zeroconf.register_service(self._service_info)
        except Exception:
            self._service_info = None
            if self._zeroconf is not None:
                try:
                    self._zeroconf.close()
                except Exception:
                    pass
                self._zeroconf = None

        pairing_payload = {
            "device_id": self.device_id,
            "ip": self.ip,
            "port": self.port,
            "pub_key": base64.b64encode(pub_bytes).decode("ascii"),
        }
        pairing_uri = "saf-pair://" + base64.urlsafe_b64encode(
            json.dumps(pairing_payload).encode("utf-8")
        ).decode("ascii")
        return pairing_uri

    @staticmethod
    def print_pairing_qr(pairing_uri: str) -> None:
        qr = qrcode.QRCode(border=1)
        qr.add_data(pairing_uri)
        qr.make(fit=True)
        qr.print_ascii(invert=True)

    def discover_peers(self, timeout: float = 2.0) -> list[dict[str, Any]]:
        if not self._zeroconf:
            self._zeroconf = Zeroconf()
        if not self._listener:
            self._listener = _MdnsCollector(self.device_id)
            self._browser = ServiceBrowser(self._zeroconf, SERVICE_TYPE, self._listener)
        time.sleep(timeout)
        with self._listener.lock:
            return list(self._listener.peers.values())

    def _accept_loop(self) -> None:
        assert self._server_sock is not None
        while self._running:
            try:
                conn, _ = self._server_sock.accept()
                threading.Thread(target=self._handle_incoming_sync, args=(conn,), daemon=True).start()
            except OSError:
                break

    def _handle_incoming_sync(self, conn: socket.socket) -> None:
        assert self._ephemeral_priv is not None
        try:
            conn.settimeout(5.0)
            # 1. 接收發起端臨時公鑰並完成 ECDHE 金鑰衍生
            hello = recv_plain_frame(conn)
            peer_pub_bytes = base64.b64decode(hello["ephemeral_pub"])
            session_key = derive_session_key(self._ephemeral_priv, peer_pub_bytes)

            # 2. 接收對端 CRDT 狀態並合併
            remote_state = recv_encrypted_frame(conn, session_key)
            merge_stats = self.crdt.merge_remote_state(remote_state)

            # 3. 回傳合併後的本地 CRDT 狀態
            send_encrypted_frame(conn, session_key, self.crdt.export_sync_payload())

            # 4. 接收對端合併完成後的向量時鐘確認回執 (Causal Stability ACK)
            ack = recv_encrypted_frame(conn, session_key)
            if ack.get("type") == "SYNC_ACK" and "device_id" in ack:
                self.crdt.known_peer_clocks[ack["device_id"]] = dict(ack.get("summary_clock", {}))

            if self.on_merged is not None:
                self.on_merged(merge_stats)
        finally:
            conn.close()

    def sync_with_pairing_uri(
        self,
        pairing_uri: str,
        override_ip: str | None = None,
        override_port: int | None = None,
    ) -> dict[str, list[str]]:
        """解析帶外配對 QR 憑證，結合 mDNS 解析位址建立 E2EE 通道並執行雙向 CRDT 同步"""
        if not pairing_uri.startswith("saf-pair://"):
            raise ValueError("無效的配對憑證格式")

        raw_json = base64.urlsafe_b64decode(pairing_uri[len("saf-pair://") :]).decode("utf-8")
        peer_info = json.loads(raw_json)

        target_ip = override_ip or peer_info["ip"]
        target_port = override_port or int(peer_info["port"])
        peer_pub_bytes = base64.b64decode(peer_info["pub_key"])

        client_priv = X25519PrivateKey.generate()
        client_pub_bytes = client_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        session_key = derive_session_key(client_priv, peer_pub_bytes)

        with socket.create_connection((target_ip, target_port), timeout=5.0) as sock:
            send_plain_frame(
                sock,
                {
                    "device_id": self.device_id,
                    "ephemeral_pub": base64.b64encode(client_pub_bytes).decode("ascii"),
                },
            )
            send_encrypted_frame(sock, session_key, self.crdt.export_sync_payload())
            remote_merged_state = recv_encrypted_frame(sock, session_key)
            merge_stats = self.crdt.merge_remote_state(remote_merged_state)

            # 回傳更新後的本地向量時鐘摘要，通知對端可安全進行墓碑垃圾回收
            send_encrypted_frame(
                sock,
                session_key,
                {
                    "type": "SYNC_ACK",
                    "device_id": self.device_id,
                    "summary_clock": self.crdt.known_peer_clocks.get(self.device_id, {}),
                },
            )

        return merge_stats

    def stop(self) -> None:
        self._running = False
        if self._server_sock:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None
        if self._zeroconf:
            # 各步驟獨立處理，避免取消註冊失敗時 Zeroconf 未關閉而殘留廣播
            if self._service_info:
                try:
                    self._zeroconf.unregister_service(self._service_info)
                except Exception:
                    pass
                self._service_info = None
            try:
                self._zeroconf.close()
            except Exception:
                pass
            self._zeroconf = None