import os
import sys
from pathlib import Path
import flet as ft

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from gui.app import VaultApp


def resolve_data_dir() -> Path:
    is_mobile = (
        "ANDROID_ARGUMENT" in os.environ
        or "ANDROID_ROOT" in os.environ
        or sys.platform in ("android", "ios")
    )
    if is_mobile:
        flet_storage = os.getenv("FLET_APP_STORAGE_DATA")
        if flet_storage:
            data_dir = Path(flet_storage) / "zkvault_data"
            data_dir.mkdir(parents=True, exist_ok=True)
            return data_dir

    data_dir = BASE_DIR / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir


def main(page: ft.Page) -> None:
    app = VaultApp(page=page, data_dir=resolve_data_dir())
    app.mount()


if __name__ == "__main__":
    if hasattr(ft, "run"):
        ft.run(main)
    else:
        ft.app(target=main)