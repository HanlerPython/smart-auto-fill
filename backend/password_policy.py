"""主密碼強度規則：僅用於「建立」新密碼庫，解鎖既有密碼庫時不套用，以免舊密碼無法解鎖。"""

import string
from typing import Callable, NamedTuple

MIN_LEN = 12
MAX_LEN = 128
ALLOWED_SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>/?~"
# 刻意使用明確的 ASCII 清單，避免 str.isupper()/isalnum() 把全形字或中文當成合法字元
ALLOWED_CHARS = frozenset(string.ascii_letters + string.digits + ALLOWED_SYMBOLS)


class PasswordRule(NamedTuple):
    label: str
    check: Callable[[str], bool]


RULES: tuple[PasswordRule, ...] = (
    PasswordRule(f"長度 {MIN_LEN}–{MAX_LEN} 個字元", lambda p: MIN_LEN <= len(p) <= MAX_LEN),
    PasswordRule("包含大寫英文字母", lambda p: any(c in string.ascii_uppercase for c in p)),
    PasswordRule("包含小寫英文字母", lambda p: any(c in string.ascii_lowercase for c in p)),
    PasswordRule("包含數字", lambda p: any(c in string.digits for c in p)),
    PasswordRule(f"包含符號 {ALLOWED_SYMBOLS}", lambda p: any(c in ALLOWED_SYMBOLS for c in p)),
    PasswordRule("不含空格、中文或其他不允許的字元", lambda p: all(c in ALLOWED_CHARS for c in p)),
)


def check_rules(pwd: str) -> list[tuple[str, bool]]:
    """回傳每條規則的 (說明, 是否通過)，供 UI 即時顯示"""
    return [(rule.label, rule.check(pwd)) for rule in RULES]


def validate_master_password(pwd: str) -> list[str]:
    """回傳未通過的規則說明；空清單代表通過"""
    errors = [label for label, ok in check_rules(pwd) if not ok]
    illegal = sorted({c for c in pwd if c not in ALLOWED_CHARS})
    if illegal:
        shown = "".join("空格" if c == " " else c for c in illegal)
        errors.append(f"不允許的字元：{shown}")
    return errors
