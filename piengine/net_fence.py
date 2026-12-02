"""Kernel-level egress-fence для App-трека (Linux nftables, по uid).

Жёсткая граница «нет прямого egress мимо прокси»: процессы выделенного uid
(напр. pieagent) могут слать пакеты ТОЛЬКО на loopback (где слушают наш
allowlisting-прокси и коллектор). Весь остальной egress (включая DNS и прямой
интернет) — drop. Если агент проигнорирует HTTPS_PROXY и попробует ходить сам —
упрётся в fence (fail-closed). Allowlist по имени хоста делает прокси (отдельно),
который крутится под ДРУГИМ uid и потому НЕ зафенсен.

Требует root (sudo -n) для useradd/nft. Идемпотентно. Политика output по
умолчанию accept — другие пользователи не затронуты; правила касаются только
указанного uid.
"""
from __future__ import annotations

import pwd
import subprocess

AGENT_USER = "pieagent"
TABLE = "pie_egress"


def _run(cmd, *, input_text=None):
    return subprocess.run(cmd, input=input_text, capture_output=True, text=True)


def available() -> dict:
    """Проверить предпосылки: Linux + sudo -n nft доступен."""
    r = _run(["sudo", "-n", "nft", "--version"])
    return {"ok": r.returncode == 0, "detail": (r.stdout or r.stderr).strip()[:200]}


def ensure_agent_user(name: str = AGENT_USER) -> int:
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        pass
    r = _run(["sudo", "-n", "useradd", "--system", "--no-create-home",
              "--shell", "/usr/sbin/nologin", name])
    if r.returncode != 0 and "already exists" not in (r.stderr or ""):
        raise RuntimeError(f"useradd {name} failed: {r.stderr.strip()}")
    return pwd.getpwnam(name).pw_uid


def _ruleset(uid: int) -> str:
    # Для uid: разрешить loopback (v4/v6), остальное — drop. Прочие uid — policy accept.
    return f"""table inet {TABLE} {{
  chain output {{
    type filter hook output priority 0; policy accept;
    meta skuid {uid} ip daddr 127.0.0.0/8 accept
    meta skuid {uid} ip6 daddr ::1 accept
    meta skuid {uid} counter drop
  }}
}}
"""


def install(uid: int) -> None:
    """Установить fence для uid (идемпотентно: сносим старую таблицу и ставим заново)."""
    remove()
    r = _run(["sudo", "-n", "nft", "-f", "-"], input_text=_ruleset(uid))
    if r.returncode != 0:
        raise RuntimeError(f"nft install failed: {r.stderr.strip()}")


def remove() -> None:
    # delete table может не существовать — это ок.
    _run(["sudo", "-n", "nft", "delete", "table", "inet", TABLE])


def active() -> bool:
    r = _run(["sudo", "-n", "nft", "list", "table", "inet", TABLE])
    return r.returncode == 0
