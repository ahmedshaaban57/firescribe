"""Rebuild polc/timezones.zip, the list of cities polc uses on a computer that has none (normal on Windows).

    pip download tzdata --no-deps -d /tmp/tz
    python3 tools/update_timezones.py /tmp/tz/tzdata-*.whl

The IANA time zone data is in the public domain. The files are copied unchanged, and the version is in the zip's comment.
"""
import io
import sys
import zipfile
import zoneinfo
from pathlib import Path

PRE = "tzdata/zoneinfo/"


def main(wheel):
    n = 0
    with zipfile.ZipFile(wheel) as src, zipfile.ZipFile(Path(__file__).parent.parent / "polc/timezones.zip", "w") as out:
        version = src.read(PRE + "tzdata.zi").split(b"\n", 1)[0].decode().removeprefix("# version ")
        for name in sorted(src.namelist()):
            data = src.read(name)
            if name.startswith(PRE) and data[:4] == b"TZif":
                zoneinfo.ZoneInfo.from_file(io.BytesIO(data))      # stops here when a file is damaged
                item = zipfile.ZipInfo(name.removeprefix(PRE))     # a fixed date: the same list gives the same file
                item.compress_type = zipfile.ZIP_DEFLATED
                out.writestr(item, data, compresslevel=9)
                n += 1
        out.comment = version.encode()
    print(f"{n} time zones, version {version}")


if __name__ == "__main__":
    main(sys.argv[1])
