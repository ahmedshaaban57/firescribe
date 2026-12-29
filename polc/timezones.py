"""City names for `timezone Africa/Cairo`: the computer's own list first, then polc's copy (Windows has no list)."""
from __future__ import annotations

import zipfile
import zoneinfo
from pathlib import Path

LIST = Path(__file__).with_name("timezones.zip")      # made by tools/update_timezones.py


def get(name: str) -> zoneinfo.ZoneInfo | None:
    try:
        return zoneinfo.ZoneInfo(name)
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, OSError):
        return own(name)


def own(name: str) -> zoneinfo.ZoneInfo | None:
    try:
        with zipfile.ZipFile(LIST) as z, z.open(name) as f:      # a name inside the zip, never a path on the disk
            return zoneinfo.ZoneInfo.from_file(f, key=name)
    except (KeyError, OSError):
        return None


def own_names() -> set[str]:
    try:
        with zipfile.ZipFile(LIST) as z:
            return set(z.namelist())
    except OSError:
        return set()


def names() -> set[str]:
    return zoneinfo.available_timezones() | own_names()
