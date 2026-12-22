"""Malformed and hostile policies. For every input, `polc compile -o OUT` must either succeed with an output
that nft accepts, or fail with: no output file at all, a clear `error[Ennn]` diagnostic, a non-zero exit code,
and no Python traceback. Inputs: random mutations of the shipped examples plus a fixed hostile corpus."""
import os
import random
import subprocess
import sys
from pathlib import Path

from conftest import ROOT, env_int, netns_ok, write_result

HOSTILE_TOKENS = ["999999999999", "-1", "0", "65536", "10.0.0.0/33", "10.0.0.0/-1", "256.1.1.1", "::/129", "fd00::/64",
                  "1.2.3.4/0", "0.0.0.0/0", "any", "", "#", "\x00", "\ufeff", "é", "\u202e", "R1", "rule", "policy",
                  "port", "net", "from", "to", "allow", "deny", "tcp", "udp", "icmp", "sctp", "type", "log",
                  "expires", "2026-02-30", "9999-99-99", "1-0", "5-5", "1-65535", "x" * 5000, "a,b", ",", "=",
                  "->", "dnat", "masquerade", "`$(id)`", "; drop", '"', "'", "\\", "{", "}", "\t", "\r"]
HOSTILE_FILES = {
    "empty": "", "only_comment": "# nothing\n", "bom": "\ufeffpolicy p\ndirection forward\ndefault deny\n",
    "nul": "policy p\x00\ndirection forward\ndefault deny\n", "crlf": "policy p\r\ndirection forward\r\ndefault deny\r\n",
    "binary": bytes(range(256)).decode("latin-1"),
    "huge_line": "policy p\ndirection forward\ndefault deny\nnet n = " + ", ".join(f"10.{i // 256}.{i % 256}.0/24" for i in range(20000)) + "\n",
    "many_rules": "policy p\ndirection forward\ndefault deny\n" + "".join(
        f"rule R{i} allow tcp from 10.0.{i // 256}.{i % 256} to any port {1 + i % 65535}\n" for i in range(5000)),
    "dup_ids": "policy p\ndirection forward\ndefault deny\nrule R1 allow tcp from any to any port 1\nrule R1 deny tcp from any to any port 2\n",
    "nft_injection": "policy p\ndirection forward\ndefault deny\nnet n = 10.0.0.0/8; flush ruleset\nrule R1 allow tcp from n to any port 22\n",
    "name_injection": "policy p; flush ruleset\ndirection forward\ndefault deny\n",
    "comment_injection": 'policy p\ndirection forward\ndefault deny\nrule R1" ; flush ruleset ; "x allow tcp from any to any port 22\n',
    "deep_unicode_name": "policy p\u0661\ndirection forward\ndefault deny\n",
    "self_ref_names": "policy p\ndirection forward\ndefault deny\nnet a = b\nnet b = a\nrule R1 allow tcp from a to any port 1\n",
}


def mutate(text: str, r: random.Random) -> str:
    lines = text.splitlines(keepends=True)
    for _ in range(r.randint(1, 4)):
        op = r.randrange(7)
        if not lines:
            lines = [""]
        i = r.randrange(len(lines))
        toks = lines[i].split(" ")
        if op == 0:
            del lines[i]
        elif op == 1:
            lines.insert(i, lines[i])
        elif op == 2 and toks:
            toks[r.randrange(len(toks))] = r.choice(HOSTILE_TOKENS)
            lines[i] = " ".join(toks)
        elif op == 3 and toks:
            del toks[r.randrange(len(toks))]
            lines[i] = " ".join(toks)
        elif op == 4:
            j = r.randrange(len(lines)); lines[i], lines[j] = lines[j], lines[i]
        elif op == 5:
            s = "".join(lines); cut = r.randrange(len(s) + 1); return s[:cut]
        else:
            b = bytearray(lines[i].encode("utf-8", "surrogatepass")); 
            if b:
                b[r.randrange(len(b))] = r.randrange(256)
            lines[i] = b.decode("utf-8", "replace")
    return "".join(lines)


def _cases(n):
    seeds = sorted((ROOT / "examples").glob("*.pol")) + sorted((ROOT / "tests/fixtures").glob("*.pol"))
    corpus = [p.read_text() for p in seeds]
    r = random.Random(20261221)
    yield from HOSTILE_FILES.items()
    for k in range(n):
        yield f"mut{k}", mutate(r.choice(corpus), r)


def test_fuzz_no_partial_output_clear_errors(tmp_path):
    n = env_int("POLC_HARD_FUZZ_N", 1500)
    stats = {"cases": 0, "compiled_ok": 0, "rejected_ok": 0, "nft_checked": 0, "failures": []}
    check_nft = netns_ok()
    for name, text in _cases(n):
        stats["cases"] += 1
        src = tmp_path / "in.pol"
        src.write_bytes(text.encode("utf-8", "surrogatepass"))
        out = tmp_path / "out.nft"
        out.unlink(missing_ok=True)
        p = subprocess.run([sys.executable, "-m", "polc", "compile", str(src), "-o", str(out), "--today", "2026-12-21"],
                           capture_output=True, cwd=ROOT, timeout=300)
        err = p.stderr.decode("utf-8", "replace")
        problem = None
        if "Traceback" in err:
            problem = "python traceback"
        elif p.returncode == 0:
            if not out.exists():
                problem = "exit 0 but no output file"
            elif check_nft:
                c = subprocess.run(["unshare", "-n", "nft", "-c", "-f", str(out)], capture_output=True, text=True)
                stats["nft_checked"] += 1
                if c.returncode:
                    problem = "nft rejects the output: " + c.stderr[:300]
        else:
            if out.exists():
                problem = f"exit {p.returncode} but an output file was written"
            elif "error[" not in err:
                problem = f"exit {p.returncode} without an error[Ennn] diagnostic: {err[:300]!r}"
        if problem:
            stats["failures"].append({"case": name, "exit": p.returncode, "problem": problem,
                                      "input": text[:2000], "stderr": err[-1500:]})
        elif p.returncode == 0:
            stats["compiled_ok"] += 1
        else:
            stats["rejected_ok"] += 1
    write_result("fuzz", stats)
    assert not stats["failures"], [(f["case"], f["problem"]) for f in stats["failures"][:10]]
