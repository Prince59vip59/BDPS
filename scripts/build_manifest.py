#!/usr/bin/env python3
"""Build versioned APK integrity manifests from an Android APK."""

import hashlib
import json
import os
import sys
import tempfile
import zipfile
from pathlib import Path


DEFAULT_TELEGRAM_CHANNEL = "https://t.me/BADTEAMBACK"
TARGET_ENTRIES = (
    "AndroidManifest.xml",
    "resources.arsc",
    "classes.dex",
    "res/layout/main.xml",
    "assets/bg_video.mp4",
    "assets/BADBACKBADBACK",
    "assets/BADHD",
    "assets/BADTM",
    "res/drawable/bad_team_back.png",
    "assets/badteam.png",
    "lib/arm64-v8a/libBadTeam.so",
    "lib/armeabi-v7a/libBadTeam.so",
    "lib/x86/libBadTeam.so",
    "lib/x86_64/libBadTeam.so",
)


def required_version(name: str) -> int:
    value = os.environ.get(name, "").strip()
    try:
        version = int(value)
    except ValueError as exc:
        raise ValueError(f"{name} must be a positive integer") from exc
    if version < 1:
        raise ValueError(f"{name} must be a positive integer")
    return version


def entry_sha256(apk: zipfile.ZipFile, entry_name: str) -> str:
    digest = hashlib.sha256()
    with apk.open(entry_name) as entry:
        for chunk in iter(lambda: entry.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().upper()


def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    with tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", dir=path.parent, delete=False
    ) as output:
        temporary_path = Path(output.name)
        output.write(encoded)
    temporary_path.replace(path)


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {Path(sys.argv[0]).name} APK_PATH", file=sys.stderr)
        return 2

    apk_path = Path(sys.argv[1])
    version_code = required_version("VERSION_CODE")
    min_supported_value = os.environ.get("MIN_SUPPORTED_VERSION", "").strip()
    try:
        min_supported_version = (
            int(min_supported_value) if min_supported_value else version_code
        )
    except ValueError as exc:
        raise ValueError("MIN_SUPPORTED_VERSION must be a positive integer") from exc
    if min_supported_version < 1 or min_supported_version > version_code:
        raise ValueError(
            "MIN_SUPPORTED_VERSION must be positive and no greater than VERSION_CODE"
        )

    telegram_channel = (
        os.environ.get("TELEGRAM_CHANNEL", "").strip()
        or DEFAULT_TELEGRAM_CHANNEL
    )
    ban_message = os.environ.get("BAN_MESSAGE", "")

    with zipfile.ZipFile(apk_path, "r") as apk:
        available_entries = set(apk.namelist())
        files = {
            entry: entry_sha256(apk, entry)
            for entry in TARGET_ENTRIES
            if entry in available_entries
        }
    if not files:
        raise ValueError("APK contains none of the configured target entries")

    manifest = {
        "versionCode": version_code,
        "minSupportedVersion": min_supported_version,
        "telegramChannel": telegram_channel,
        "banMessage": ban_message,
        "files": files,
    }

    manifests_dir = Path("manifests")
    write_json(manifests_dir / f"v{version_code}.json", manifest)
    write_json(manifests_dir / "latest.json", manifest)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        print(f"Error: {error}", file=sys.stderr)
        raise SystemExit(1)
