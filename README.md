# Zero-Knowledge Edge-AI Vault

具備邊緣 AI 欄位辨識（INT8 ONNX / Wasm）、Closed Shadow DOM 穿透、本地零知識加密（Argon2id + AES-256-GCM）、Windows Hello 硬體綁定與區域網路 P2P CRDT 同步的跨平台密碼管理器。

## 1. 環境建置

需求：Python 3.11 或 3.12、Google Chrome 瀏覽器。

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python utils/setup_native_host.py <貼上擴充功能ID>