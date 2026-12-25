#!/usr/bin/env python3
"""Find the OWNER'S cast receiver (Hisense TV) on this LAN.

Hard rule: devices belonging to the captain are DENIED even if they answer —
UDN prefix 646f5fa7 and the plain name "chromecast" never match.
Env:
  KUBO_CAST_NAMES  comma list of lowercase substrings the receiver name must
                   contain (default: hisense,vidda,android tv,google tv,fire tv,tv)
  KUBO_CAST_UDN    exact ssdp_udn to pin the preferred receiver
  KUBO_LAN_PREFIX  e.g. "192.168.68" for the fallback scan
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CACHE_DIR = Path(os.environ.get("KUBO_CACHE", str(Path.home() / "kubo-phone" / "cache")))
CACHE = CACHE_DIR / "cast-ip.json"

DENY_UDN_PREFIX = ("646f5fa7",)
DENY_NAMES = ("chromecast",)  # exact names never allowed
WANT_UDN = os.environ.get("KUBO_CAST_UDN", "").lower().strip()
WANT_NAMES = tuple(
    x.strip() for x in os.environ.get(
        "KUBO_CAST_NAMES", "hisense,vidda,android tv,google tv,fire tv,lg webos,samsung,tv"
    ).lower().split(",") if x.strip()
)
LAN_PREFIX = os.environ.get("KUBO_LAN_PREFIX", "192.168.68").rstrip(".")


def alive(ip: str, timeout: float = 0.7) -> bool:
    try:
        with socket.create_connection((ip, 8008), timeout=timeout):
            return True
    except OSError:
        return False


def eureka(ip: str) -> dict | None:
    try:
        with urllib.request.urlopen(f"http://{ip}:8008/setup/eureka_info", timeout=1.2) as r:
            return json.loads(r.read(8192))
    except Exception:  # noqa: BLE001
        return None


def is_target(ip: str) -> bool:
    if not alive(ip, 0.35):
        return False
    info = eureka(ip)
    if not info:
        return False
    udn = str(info.get("ssdp_udn") or "").lower()
    name = str(info.get("name") or "").lower()
    # captain's hardware: never, under any settings
    if name in DENY_NAMES or any(udn.startswith(p) for p in DENY_UDN_PREFIX):
        return False
    if WANT_UDN and udn == WANT_UDN:
        return True
    if WANT_UDN:  # pinned but not this device
        return False
    return any(h in name for h in WANT_NAMES)


def from_cache() -> str | None:
    try:
        ip = json.loads(CACHE.read_text()).get("ip")
    except Exception:  # noqa: BLE001
        return None
    return ip if ip and is_target(ip) else None


def from_mdns() -> str | None:
    try:
        out = subprocess.run(
            ["avahi-browse", "-rtp", "_googlecast._tcp"],
            capture_output=True, text=True, timeout=12,
        ).stdout
    except Exception:  # noqa: BLE001
        return None
    seen = []
    for line in out.splitlines():
        if not line.startswith("="):
            continue
        fields = line.split(";")
        if len(fields) < 8:
            continue
        name, ip = fields[3].lower(), fields[7]
        if name in DENY_NAMES or ip in seen:
            continue
        seen.append(ip)
        if any(h in name for h in WANT_NAMES) and is_target(ip):
            return ip
    # names didn't match but a box answered: second pass with eureka info
    for ip in seen:
        if is_target(ip):
            return ip
    return None


def from_scan() -> str | None:
    if not LAN_PREFIX:
        return None
    candidates = [f"{LAN_PREFIX}.{n}" for n in range(2, 255)]
    with ThreadPoolExecutor(max_workers=32) as pool:
        for ip in pool.map(is_target, candidates):
            if ip:
                return ip
    return None


def find() -> dict:
    for via, fn in (("cache", from_cache), ("mdns", from_mdns), ("scan", from_scan)):
        try:
            ip = fn()
        except Exception:  # noqa: BLE001
            ip = None
        if ip:
            CACHE.parent.mkdir(parents=True, exist_ok=True)
            CACHE.write_text(json.dumps({"ip": ip, "via": via}))
            return {"ok": True, "ip": ip, "via": via}
    return {"ok": False, "ip": None, "via": "none"}


if __name__ == "__main__":
    result = find()
    print(json.dumps(result) if "--json" in sys.argv else result["ip"] or "no encontrado")
    raise SystemExit(0 if result["ok"] else 1)
