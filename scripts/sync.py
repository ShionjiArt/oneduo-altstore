#!/usr/bin/env python3
"""Convert the OneDuo upstream source into an AltStore 2.x compatible source.

Why a conversion is needed (checked against altstoreio/AltStore):
  * StoreApp requires `developerName`; upstream omits it for most apps.
  * `size` must be an integer; upstream stores it as a string.
  * Upstream lists every version as a separate app entry; AltStore wants one
    app per bundle ID with a `versions` array.
  * At install time AltStore verifies the IPA's bundle ID, CFBundleShortVersionString,
    CFBundleVersion (if `buildVersion` is set), MinimumOSVersion, sha256 (if set), and
    that every entitlement / NS*UsageDescription in the app and its extensions is
    declared in `appPermissions`. So these values are read from the real IPA.

Only the Python standard library is used. IPA metadata is cached in
cache/ipa-meta.json and an IPA is only re-downloaded when its size/ETag changes.
"""

import hashlib
import json
import os
import plistlib
import re
import struct
import sys
import tempfile
import urllib.request
import zipfile
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

UPSTREAM_URL = "https://dl.oneduo.app/source.json"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTPUT_PATH = os.path.join(ROOT, "source.json")
CACHE_PATH = os.path.join(ROOT, "cache", "ipa-meta.json")
SOURCE_URL = os.environ.get("SOURCE_URL", "")
USER_AGENT = "oneduo-altstore-sync/1.0"
DEFAULT_DEVELOPER = "OneDuo"
CACHE_SCHEMA = 1

# AltStore ignores these when comparing entitlements (VerifyAppOperation.ignoredEntitlements).
IGNORED_ENTITLEMENTS = {"application-identifier", "com.apple.developer.team-identifier"}

# Mach-O / code signature constants.
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
LC_CODE_SIGNATURE = 0x1D
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def http_request(url, method="GET"):
    req = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT})
    return urllib.request.urlopen(req, timeout=60)


# --------------------------------------------------------------------------- Mach-O


def _superblob_entitlements(blob):
    if len(blob) < 12:
        return {}
    magic, _length, count = struct.unpack(">III", blob[:12])
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        return {}
    for i in range(count):
        _slot, offset = struct.unpack(">II", blob[12 + i * 8 : 20 + i * 8])
        magic, length = struct.unpack(">II", blob[offset : offset + 8])
        if magic == CSMAGIC_EMBEDDED_ENTITLEMENTS:
            return plistlib.loads(blob[offset + 8 : offset + length])
    return {}


def _thin_entitlements(data):
    if len(data) < 32:
        return {}
    magic = struct.unpack("<I", data[:4])[0]
    if magic == MH_MAGIC_64:
        offset = 32
    elif magic == MH_MAGIC:
        offset = 28
    else:
        return {}
    ncmds = struct.unpack("<I", data[16:20])[0]
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", data[offset : offset + 8])
        if cmd == LC_CODE_SIGNATURE:
            dataoff, datasize = struct.unpack("<II", data[offset + 8 : offset + 16])
            return _superblob_entitlements(data[dataoff : dataoff + datasize])
        offset += cmdsize
    return {}


def macho_entitlements(data):
    """Return the embedded entitlements of a (possibly fat) Mach-O; {} if unsigned."""
    if len(data) < 8:
        return {}
    magic = struct.unpack(">I", data[:4])[0]
    if magic not in (FAT_MAGIC, FAT_MAGIC_64):
        return _thin_entitlements(data)
    entitlements = {}
    nfat = struct.unpack(">I", data[4:8])[0]
    for i in range(nfat):
        if magic == FAT_MAGIC:
            _cpu, _sub, off, size, _align = struct.unpack(">iiIII", data[8 + i * 20 : 28 + i * 20])
        else:
            _cpu, _sub, off, size, _align, _res = struct.unpack(">iiQQII", data[8 + i * 32 : 40 + i * 32])
        entitlements.update(_thin_entitlements(data[off : off + size]))
    return entitlements


# --------------------------------------------------------------------------- IPA


def inspect_ipa(path):
    """Read bundle info, entitlements and privacy usage keys from an IPA on disk."""
    with zipfile.ZipFile(path) as zf:
        names = zf.namelist()
        app_plists = [n for n in names if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n)]
        if len(app_plists) != 1:
            raise ValueError(f"expected one app bundle in IPA, found {len(app_plists)}")
        app_dir = app_plists[0][: -len("Info.plist")]
        ext_plists = [
            n
            for n in names
            if n.startswith(app_dir)
            and re.fullmatch(r"(PlugIns|Extensions)/[^/]+\.appex/Info\.plist", n[len(app_dir) :])
        ]

        main_info = plistlib.loads(zf.read(app_plists[0]))
        entitlements = set()
        privacy = {}
        for plist_name in [app_plists[0]] + sorted(ext_plists):
            info = plistlib.loads(zf.read(plist_name))
            bundle_dir = plist_name[: -len("Info.plist")]
            exe = info.get("CFBundleExecutable")
            if exe and bundle_dir + exe in names:
                ents = macho_entitlements(zf.read(bundle_dir + exe))
                entitlements.update(k for k in ents if k not in IGNORED_ENTITLEMENTS)
            for key, value in info.items():
                if "UsageDescription" in key and key not in privacy:
                    privacy[key] = value if isinstance(value, str) else ""

    return {
        "bundleIdentifier": main_info.get("CFBundleIdentifier"),
        "version": str(main_info.get("CFBundleShortVersionString", "")),
        "buildVersion": str(main_info.get("CFBundleVersion", "")),
        "minOSVersion": main_info.get("MinimumOSVersion"),
        "entitlements": sorted(entitlements),
        "privacy": dict(sorted(privacy.items())),
    }


def ipa_metadata(url, cache):
    """Return metadata for the IPA at url, downloading it only if the cache is stale."""
    with http_request(url, method="HEAD") as resp:
        size = int(resp.headers["Content-Length"])
        etag = resp.headers.get("ETag", "")
        last_modified = resp.headers.get("Last-Modified", "")

    cached = cache.get(url)
    if cached and cached.get("size") == size and cached.get("etag") == etag and cached.get("lastModified") == last_modified:
        return cached

    log(f"Downloading {url} ({size} bytes)")
    sha = hashlib.sha256()
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "app.ipa")
        with http_request(url) as resp, open(path, "wb") as fh:
            while chunk := resp.read(1 << 20):
                sha.update(chunk)
                fh.write(chunk)
        actual_size = os.path.getsize(path)
        meta = inspect_ipa(path)

    meta.update({"size": actual_size, "sha256": sha.hexdigest(), "etag": etag, "lastModified": last_modified})
    if actual_size != size:
        log(f"  warning: HEAD said {size} bytes but downloaded {actual_size}")
    return meta


# --------------------------------------------------------------------------- conversion


def parse_date(text):
    text = str(text).strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        dt = datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    else:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).replace(microsecond=0)


def format_date(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


STABLE_EPOCH = datetime(2000, 1, 1, tzinfo=timezone.utc)


def fallback_date(meta):
    """A deterministic date for a version whose upstream date can't be parsed."""
    try:
        return parsedate_to_datetime(meta["lastModified"]).astimezone(timezone.utc).replace(microsecond=0)
    except Exception:
        return STABLE_EPOCH


def version_key(text):
    """'3.0.10' -> (3, 0, 10); non-numeric parts are ignored."""
    return tuple(int(part) for part in re.findall(r"\d+", str(text or "")))


def clean_hex(value):
    value = str(value or "").lstrip("#")
    return value if re.fullmatch(r"[0-9A-Fa-f]{6}", value) else None


def build_source(upstream, cache):
    new_cache = {}
    groups = {}  # bundle ID -> list of (date, upstream entry, ipa meta)

    for entry in upstream.get("apps", []):
        url = entry.get("downloadURL")
        name = entry.get("name")
        try:
            meta = ipa_metadata(url, cache)
        except Exception as exc:  # keep going; one broken link must not kill the source
            if url in cache:
                log(f"warning: {name} {entry.get('version')}: {exc}; reusing cached metadata")
                meta = cache[url]
            else:
                log(f"skip {name} {entry.get('version')}: {exc}")
                continue
        new_cache[url] = meta

        declared_id = entry.get("bundleIdentifier")
        bundle_id = meta["bundleIdentifier"] or declared_id
        if declared_id and bundle_id != declared_id:
            log(f"note: {name} declares {declared_id} but IPA is {bundle_id}; using IPA value")
        if entry.get("version") and meta["version"] != str(entry["version"]):
            log(f"note: {name} declares version {entry['version']} but IPA is {meta['version']}; using IPA value")

        try:
            date = parse_date(entry.get("versionDate"))
        except Exception:
            # Fall back to a stable value (never "now"), or source.json would change and be
            # committed on every run.
            date = fallback_date(meta)
            log(f"note: {name} {meta['version']} has unparseable date {entry.get('versionDate')!r}; using {format_date(date)}")
        groups.setdefault(bundle_id, []).append((date, entry, meta))

    apps = []
    for bundle_id, items in groups.items():
        # AltStore treats versions[0] as the latest, so order by the IPA's real version/build
        # (dates only break ties; a fallback date must never reorder versions).
        items.sort(key=lambda item: (version_key(item[2]["version"]), version_key(item[2]["buildVersion"]), item[0]), reverse=True)
        _, newest, _ = items[0]

        versions = []
        entitlements, privacy = set(), {}
        for date, entry, meta in items:
            version = {
                "version": meta["version"],
                "buildVersion": meta["buildVersion"],
                "date": format_date(date),
                "localizedDescription": entry.get("versionDescription") or "",
                "downloadURL": entry["downloadURL"],
                "size": meta["size"],
                "sha256": meta["sha256"],
            }
            if meta.get("minOSVersion"):
                version["minOSVersion"] = meta["minOSVersion"]
            versions.append(version)
            entitlements.update(meta["entitlements"])
            for key, value in meta["privacy"].items():
                privacy.setdefault(key, value)

        app = {
            "name": newest.get("name") or bundle_id,
            "bundleIdentifier": bundle_id,
            "developerName": newest.get("developerName") or DEFAULT_DEVELOPER,
            "subtitle": newest.get("subtitle") or "",
            "localizedDescription": newest.get("localizedDescription") or newest.get("subtitle") or "",
            "iconURL": newest.get("iconURL"),
        }
        tint = clean_hex(newest.get("tintColor"))
        if tint:
            app["tintColor"] = tint
        app["screenshots"] = []
        app["versions"] = versions
        app["appPermissions"] = {"entitlements": sorted(entitlements), "privacy": dict(sorted(privacy.items()))}
        apps.append(app)

    if not apps:
        raise RuntimeError("no installable apps found upstream; refusing to write an empty source")

    upstream_message = upstream.get("message") or ""
    description = (
        upstream_message
        + "\n\n本源由 GitHub Actions 定时从 OneDuo 官方源（" + UPSTREAM_URL + "）自动同步并转换为 AltStore 格式，"
        "IPA 直接从官方地址下载，本仓库不托管安装包。"
    ).strip()

    source = {"name": "OneDuo（AltStore 同步）", "subtitle": "抖多 · 果多 · 音多 · Force Duo", "description": description}
    if upstream.get("sourceicon"):
        source["iconURL"] = upstream["sourceicon"]
    if upstream.get("website"):
        source["website"] = upstream["website"]
    if apps[0].get("tintColor"):
        source["tintColor"] = apps[0]["tintColor"]
    if SOURCE_URL:
        source["sourceURL"] = SOURCE_URL
    source["apps"] = apps
    source["news"] = []
    return source, new_cache


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return default


def write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


def main():
    with http_request(UPSTREAM_URL) as resp:
        upstream = json.loads(resp.read().decode("utf-8"))

    cache_file = load_json(CACHE_PATH, {})
    cache = cache_file.get("ipas", {}) if cache_file.get("schema") == CACHE_SCHEMA else {}

    source, new_cache = build_source(upstream, cache)
    write_json(OUTPUT_PATH, source)
    write_json(CACHE_PATH, {"schema": CACHE_SCHEMA, "ipas": new_cache})

    for app in source["apps"]:
        perms = app["appPermissions"]
        log(
            f"{app['name']} ({app['bundleIdentifier']}): "
            + ", ".join(f"{v['version']}({v['buildVersion']})" for v in app["versions"])
            + f" | entitlements={perms['entitlements']} privacy={list(perms['privacy'])}"
        )


if __name__ == "__main__":
    main()
