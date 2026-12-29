"""The Arabic guides carry marks for right-to-left text, because GitHub needs them. This adds or removes the marks.

    python3 tools/word/rtl.py unwrap FILE.md > plain.md      plain Markdown, easy to edit
    python3 tools/word/rtl.py wrap plain.md > FILE.md
"""
import html
import re
import sys


def wrap(t):
    out = []
    for q in re.split(r"(^```.*?^```[ ]*$)", t, flags=re.S | re.M):
        if q.startswith("```"):
            out.append(q)
        elif q.strip():
            q = re.sub(r"`([^`\n]+)`", lambda m: '<code dir="ltr">' + html.escape(m[1], quote=False) + "</code>", q.strip())
            out.append('<div dir="rtl">\n\n' + q + "\n\n</div>")
    return "\n\n".join(out) + "\n"


def unwrap(t):
    t = re.sub(r'^(<div dir="rtl">|</div>)\n*', "", t, flags=re.M)
    return re.sub(r'<code dir="ltr">(.*?)</code>', lambda m: "`" + html.unescape(m[1]) + "`", t)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    print({"wrap": wrap, "unwrap": unwrap}[sys.argv[1]](open(sys.argv[2], encoding="utf-8").read()), end="")
