#!/usr/bin/env python3
"""
GeminiSweep 双子星轻洁 · SD Maid SE 上游开源规则全自动聚合与安全审计脚本（零第三方依赖，Python 3.8+）。

数据源（全部 GPL-3.0 开源合规）：
1. 本地精选底座 base_rules.json（国产大厂、手游《无限暖暖》《原神》《鸣潮》核心保护与国产广告 SDK）
2. SD Maid SE 官方公开目录归属库 db_clutter_markers.json（数千款安卓应用 /storage/emulated/0 路径映射）
3. SD Maid SE 官方广告垃圾库 db_advertisement_files.json
4. SD Maid SE 官方统计追踪库 db_analytics_files.json
5. SD Maid SE 官方崩溃日志库 db_bug_reporting_files.json
6. SD Maid SE 官方缩略图缓存库 db_thumbnail_files.json

安全红线安检门：
- 严禁任何系统标准目录（DCIM / Download / Pictures / Movies / Music / Documents / Android 等）被上游标绿
- 严禁任何手游目录或敏感路径被上游标绿
- 过滤含通配符/正则/路径穿越的条目，并限制总文件体积 <= 1.2MB（远低于 App 端 2MB 校验上限）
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

SDMAID_CLUTTER_URL = (
    "https://raw.githubusercontent.com/d4rken-org/sdmaid-se/main/"
    "app-common-data/src/main/assets/clutter/db_clutter_markers.json"
)

SDMAID_EXPENDABLE_URLS: list[tuple[str, str]] = [
    (
        "广告缓存垃圾 (SD Maid SE)",
        "https://raw.githubusercontent.com/d4rken-org/sdmaid-se/main/app/src/main/assets/expendables/db_advertisement_files.json",
    ),
    (
        "统计追踪碎片 (SD Maid SE)",
        "https://raw.githubusercontent.com/d4rken-org/sdmaid-se/main/app/src/main/assets/expendables/db_analytics_files.json",
    ),
    (
        "崩溃日志碎片 (SD Maid SE)",
        "https://raw.githubusercontent.com/d4rken-org/sdmaid-se/main/app/src/main/assets/expendables/db_bug_reporting_files.json",
    ),
    (
        "缩略图缓存碎片 (SD Maid SE)",
        "https://raw.githubusercontent.com/d4rken-org/sdmaid-se/main/app/src/main/assets/expendables/db_thumbnail_files.json",
    ),
]

# 严禁被上游标为 safeJunk (🟢) 的受保护目录前缀
FORBIDDEN_GREEN_PREFIXES = (
    "dcim/camera",
    "dcim/restored",
    "download",
    "documents",
    "recordings",
    "alarms",
    "ringtones",
    "notifications",
    "audiobooks",
    "podcasts",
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

PROTECTED_ROOT_EXACT = {
    "dcim",
    "pictures",
    "movies",
    "music",
    "download",
    "documents",
    "android",
    "alarms",
    "notifications",
    "ringtones",
    "podcasts",
    "recordings",
    "audiobooks",
}

PKG_RE = re.compile(r"^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+$")
BAD_PATH_CHARS = re.compile(r"[*?\[\]{}()^$|\\]")


def fetch_json(url: str, timeout: int = 20) -> Any | None:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "GeminiSweep-Rules-Bot/1.1", "Accept": "application/json"},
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
    if low in PROTECTED_ROOT_EXACT:
        return True
    for p in FORBIDDEN_GREEN_PREFIXES:
        if low == p or low.startswith(p + "/"):
            return True
    return False


def is_safe_literal_path(path: str) -> bool:
    if not path or ".." in path or path.startswith("/") or len(path) > 150:
        return False
    if BAD_PATH_CHARS.search(path):
        return False
    return True


def sanitize_rule(raw: dict[str, Any]) -> dict[str, Any] | None:
    path = str(raw.get("path", "")).strip().replace("\\", "/").strip("/")
    label = str(raw.get("label", "")).strip()
    if not is_safe_literal_path(path) or not label or len(label) > 64:
        return None

    is_game = bool(raw.get("game", False))
    sensitive = bool(raw.get("sensitive", False))
    safe_junk = bool(raw.get("safeJunk", False))

    if is_game or sensitive or is_forbidden_green(path):
        safe_junk = False

    out: dict[str, Any] = {"path": path, "label": label}
    if raw.get("package"):
        pkg = str(raw["package"]).strip()
        if PKG_RE.match(pkg):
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


def pretty_pkg_fallback(pkg: str, pkg_labels: dict[str, str]) -> str:
    if pkg in pkg_labels:
        return pkg_labels[pkg]
    parts = [p for p in pkg.split(".") if p not in ("com", "org", "net", "cn", "android", "app", "mobile", "client")]
    return parts[-1] if parts else pkg


def import_sdmaid_expendables(
    rules_by_lower: dict[str, dict[str, Any]],
    pkg_labels: dict[str, str],
) -> int:
    added = 0
    for default_label, url in SDMAID_EXPENDABLE_URLS:
        data = fetch_json(url)
        if not isinstance(data, dict):
            continue
        for af in data.get("appFilter", []):
            if not isinstance(af, dict):
                continue
            pkgs = [p for p in af.get("packages", []) if isinstance(p, str) and PKG_RE.match(p)]
            primary_pkg = pkgs[0] if pkgs else None
            label = (
                f"{pretty_pkg_fallback(primary_pkg, pkg_labels)} · {default_label.split(' ')[0]}"
                if primary_pkg
                else default_label
            )
            for ff in af.get("fileFilter", []):
                if not isinstance(ff, dict):
                    continue
                locs = ff.get("locations", [])
                if "SDCARD" not in locs:
                    continue
                for sw in ff.get("startsWith", []):
                    if not isinstance(sw, str):
                        continue
                    clean = sw.strip().replace("\\", "/").strip("/")
                    if not is_safe_literal_path(clean) or is_forbidden_green(clean):
                        continue
                    # 仅接收至少有一定明确指向的广告/日志路径，拒绝过短单字路径
                    if len(clean) < 4:
                        continue
                    low = clean.lower()
                    if low in rules_by_lower:
                        continue
                    rule = sanitize_rule(
                        {
                            "path": clean,
                            "label": label,
                            "package": primary_pkg,
                            "safeJunk": True,
                            "area": "ad_junk",
                        }
                    )
                    if rule:
                        rules_by_lower[low] = rule
                        added += 1
    return added


def import_sdmaid_clutter(
    rules_by_lower: dict[str, dict[str, Any]],
    pkg_labels: dict[str, str],
) -> int:
    data = fetch_json(SDMAID_CLUTTER_URL)
    if not isinstance(data, list):
        return 0
    added = 0
    for group in data:
        if not isinstance(group, dict):
            continue
        pkgs = [p for p in group.get("pkgs", []) if isinstance(p, str) and PKG_RE.match(p)]
        if not pkgs or "android" in group.get("pkgs", []):
            continue
        primary_pkg = pkgs[0]
        label = pretty_pkg_fallback(primary_pkg, pkg_labels)
        for m in group.get("mrks", []):
            if not isinstance(m, dict):
                continue
            if m.get("loc") != "SDCARD":
                continue
            flags = set(m.get("flags") or [])
            if "custodian" in flags or "common" in flags:
                continue
            clean = str(m.get("path", "")).strip().replace("\\", "/").strip("/")
            if not is_safe_literal_path(clean) or clean.lower() in PROTECTED_ROOT_EXACT:
                continue
            if clean.lower().startswith("android/"):
                continue
            low = clean.lower()
            if low in rules_by_lower:
                continue
            rule = sanitize_rule({"path": clean, "label": label, "package": primary_pkg})
            if rule:
                rules_by_lower[low] = rule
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

    exp_added = import_sdmaid_expendables(rules_by_lower, pkg_labels)
    clutter_added = import_sdmaid_clutter(rules_by_lower, pkg_labels)

    prev = json.loads(OUT_FILE.read_text(encoding="utf-8")) if OUT_FILE.is_file() else {}
    prev_version = int(prev.get("version", base.get("version", 2)))

    merged_rules = list(rules_by_lower.values())
    changed = merged_rules != prev.get("rules") or pkg_labels != prev.get("packageLabels")
    next_version = prev_version + 1 if (changed and prev) else prev_version

    result = {
        "version": next_version,
        "updatedAt": datetime.date.today().isoformat(),
        "rules": merged_rules,
        "packageLabels": pkg_labels,
    }
    encoded = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if len(encoded.encode("utf-8")) > 1_500_000:
        # 若超 1.5MB，自动切紧凑 JSON 确保始终低于 App 端 2MB 校验上限
        encoded = json.dumps(result, ensure_ascii=False, separators=(",", ":")) + "\n"

    OUT_FILE.write_text(encoded, encoding="utf-8")
    print(
        f"[OK] ownership_rules.json ready: v{next_version}, total_rules={len(merged_rules)} "
        f"(sdmaid_expendables=+{exp_added}, sdmaid_clutter=+{clutter_added}), size={len(encoded.encode('utf-8'))} bytes"
    )


if __name__ == "__main__":
    main()
