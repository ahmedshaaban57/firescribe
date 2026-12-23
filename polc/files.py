"""Files a policy names: `include shared.pol` and `net blocked = file:blocked.txt`.

Names are relative to the policy's own folder. The web page passes `fenced=True`: there a name may not leave that
folder, because the text being compiled comes from a browser.
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional

from .diagnostics import DiagnosticSink, Loc

MAX_BYTES = 4 * 1024 * 1024


class Files:
    def __init__(self, folder, fenced: bool = False):
        self.folder, self.fenced = Path(folder).resolve(), fenced
        self.seen: dict[str, str] = {}  # name -> text, so that the policy's fingerprint covers these files too

    def read(self, name: str, loc: Loc, sink: DiagnosticSink) -> Optional[str]:
        if name in self.seen:
            return self.seen[name]
        path = (self.folder / name).resolve()
        if self.fenced and not path.is_relative_to(self.folder):
            sink.error("E021", f"'{name}' is outside the policy's folder", loc,
                       help=f"the web page only opens files in {self.folder}; use the command line for others")
            return None
        try:
            if path.stat().st_size > MAX_BYTES:
                sink.error("E021", f"'{name}' is larger than {MAX_BYTES // 2**20} MB", loc, help="split the list")
                return None
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            why = getattr(e, "strerror", None) or "it is not a UTF-8 text file"
            sink.error("E021", f"cannot open '{name}': {why}", loc, help=f"looked for {path}")
            return None
        self.seen[name] = text
        return text
