#!/usr/bin/env python3
"""
GeminiSweep 双子星轻洁 · 开源规则库自动聚合与安全审计脚本（零第三方依赖，Python 3.8+ 直跑）。

功能：
1. 以 base_rules.json 为核心保护底座（包含 90+ 精选国产大厂、手游与广告 SDK 规则）；
2. 自动拉取上游开源社区维护的安卓目录归属与广告垃圾规则（如 Storage Isolation / Rikka 社区规则等）；
3. 经过严格「防误删红线安检门」过滤（禁止任何系统标准目录、手游核心目录、obb/files 目录被标绿）；
4. 仅当规则内容确实发生变化时才递增 version 并覆写 ownership_rules.json。
"""

from __future__ import annotations

import datetime
import json
import pathlib
import re
import urllib.request
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASE_FILE = ROOT / "base_rules.json"
OUT_FILE = ROOT / "ownership_rules.json"

# 上游开源规则源（单源超时或 404 会自动跳过，绝不影响整体任务）
UPSTREAM_SOURCES: list[dict[str, str]] = [
    {
        "name": "TheMagic-Android-Clean-Rules",
        "kind": "json_rules",
        "url": "https://raw.githubusercontent.com/GeminiSweep/upstream-placeholder/main/rules.json",
    },
    {
        "name": "Rikka-StorageRedirect-Rules-Index",
        "kind": "sr_index",
        "url": "https://raw.githubusercontent.com/RikkaApps/StorageRedirect-assets/master/app_rule/apps/index.json",
    },
]

# 严禁被任何上游规则标为 safeJunk (🟢) 的受保护目录前缀
FORBIDDEN_GREEN_PREFIXES = (
    "dcim",
    "download",
    "pictures",
    "movies",
    "music",
    "documents",
    "recordings",
    "alarms",
    "ringtones",
    "notifications",
    "android/obb",
    "android/data",
    "android/media",
    "papegames",
    "infinitynikki",
    "loveanddeepspace",
    "mihoyo",
    "hoyoverse",
    "hypergryph",
    "kurogame",
    "ue4game",
)

AD_KEYWORDS = ("adcache", "splashad", "splash_ad", "pangle", "gdtad", "ksad", "mobads", "xlog", "crash", "debug_log", ".thumbnails")


def fetch_json(url: str, timeout: int = 12) -> Any | None:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "GeminiSweep-Rules-Bot/1.0", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if 200 <= resp.status < 300:
                return json.loads(resp.read().decode("utf-8", errors="ignore"))
    except Exception as exc:
        print(f"[WARN] Skip upstream {url}: {exc}")
    return None


def is_forbidden_green(clean_path: str) -> bool:
    low = clean_path.lower().strip("/")
    for p in FORBIDDEN_GREEN_PREFIXES:
        if low == p or low.startswith(p + "/"):
            return True
    return False


def sanitize_rule(raw: dict[str, Any]) -> dict[str, Any] | None:
    path = str(raw.get("path", "")).strip().replace("\\", "/").strip("/")
    label = str(raw.get("label", "")).strip()
    if not path or not label or ".." in path or path.startswith("/"):
        return None
    if len(path) > 160 or len(label) > 60:
        return None

    is_game = bool(raw.get("game", False))
    sensitive = bool(raw.get("sensitive", False))
    safe_junk = bool(raw.get("safeJunk", False))

    # 防误删安全红线：游戏目录、敏感目录、系统标准目录绝不允许被上游误标绿！
    if is_game or sensitive or is_forbidden_green(path):
        safe_junk = False

    out: dict[str, Any] = {"path": path, "label": label}
    if raw.get("package"):
        pkg = str(raw["package"]).strip()
        if re.fullmatch(r"[A-Za-z0-9_.]{3,160}", pkg):
            out["package"] = pkg
    if raw.get("packagePrefix"):
        pref = str(raw["packagePrefix"]).strip()
        if re.fullmatch(r"[A-Za-z0-9_.]{3,120}", pref):
            out["packagePrefix"] = pref
    if is_game:
        out["game"] = True
    if sensitive:
        out["sensitive"] = True
    if safe_junk:
        out["safeJunk"] = True
    if raw.get("area"):
        out["area"] = str(raw["area"]).strip()
    elif safe_junk:
        out["area"] = "ad_junk"
    return out


def collect_upstream(rules_by_lower_path: dict[str, dict[str, Any]], pkg_labels: dict[str, str]) -> int:
    added = 0
    for src in UPSTREAM_SOURCES:
        data = fetch_json(src["url"])
        if data is None:
            continue
        if src["kind"] == "json_rules" and isinstance(data, dict):
            for item in data.get("rules", []):
                if not isinstance(item, dict):
                    continue
                cleaned = sanitize_rule(item)
                if cleaned and cleaned["path"].lower() not in rules_by_lower_path:
                    rules_by_lower_path[cleaned["path"].lower()] = cleaned
                    added += 1
            for k, v in (data.get("packageLabels") or {}).items():
                if isinstance(k, str) and isinstance(v, str) and k not in pkg_labels:
                    pkg_labels[k] = v
        elif src["kind"] == "sr_index" and isinstance(data, list):
            # StorageRedirect index.json 含包名与中文应用名，可自动扩充 packageLabels 词典
            for entry in data:
                if not isinstance(entry, dict):
                    continue
                pkg = str(entry.get("package", "")).strip()
                label = str(entry.get("label", "")).strip()
                if pkg and label and pkg not in pkg_labels and "." in pkg:
                    pkg_labels[pkg] = label
                    added += 1
    return added


def main() -> None:
    base = json.loads(BASE_FILE.read_text(encoding="utf-8"))
    rules_by_lower: dict[str, dict[str, Any]] = {}
    for r in base.get("rules", []):
        cleaned = sanitize_rule(r)
        if cleaned:
            rules_by_lower[cleaned["path"].lower()] = cleaned

    pkg_labels: dict[str, str] = dict(base.get("packageLabels", {}))
    added = collect_upstream(rules_by_lower, pkg_labels)

    prev = json.loads(OUT_FILE.read_text(encoding="utf-8")) if OUT_FILE.is_file() else {}
    prev_version = int(prev.get("version", base.get("version", 2)))

    merged_rules = list(rules_by_lower.values())
    changed = (
        merged_rules != prev.get("rules")
        or pkg_labels != prev.get("packageLabels")
    )
    next_version = prev_version + 1 if (changed and prev) else prev_version

    result = {
        "version": next_version,
        "updatedAt": datetime.date.today().isoformat(),
        "rules": merged_rules,
        "packageLabels": pkg_labels,
    }
    OUT_FILE.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[OK] ownership_rules.json ready: v{next_version}, rules={len(merged_rules)}, packageLabels={len(pkg_labels)}, upstreamAdded={added}, changed={changed}")


if __name__ == "__main__":
    main()
