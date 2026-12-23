"""Import a Capirca / Aerleon policy (`.pol` + definitions directory) into a polc policy.

People switch tools when migration is painful, so polc reads the policies they already have.
Parsing uses the upstream library itself (Aerleon if installed, else Capirca; both Apache-2.0,
optional dependencies, never vendored), so includes, nested names and service files resolve
exactly as `aclgen` would resolve them.

Rules for the translation, in the spirit of the rest of polc: anything that would change which
connections are allowed is either translated exactly or refused with the term and field named.
Nothing is skipped silently (Aerleon itself drops `established` terms with only a log line).
"""
from __future__ import annotations

import datetime
import ipaddress
import os
import re

from .ir import ICMP_TYPES

# Capirca icmp-type names -> polc names. Others are refused.
ICMP_MAP = {"echo-request": "echo-request", "echo-reply": "echo-reply", "unreachable": "destination-unreachable",
            "time-exceeded": "time-exceeded", "parameter-problem": "parameter-problem"}
# Term attributes that never change which connections match.
HARMLESS = {"name", "comment", "translated", "flattened", "flattened_addr", "flattened_saddr", "flattened_daddr",
            "filter_term", "owner", "counter", "inactive", "platform", "platform_exclude"}
HANDLED = {"action", "source_address", "source_address_exclude", "destination_address",
           "destination_address_exclude", "destination_port", "protocol", "icmp_type", "expiration", "option",
           "logging", "log_name", "log_limit"}


class ImportError_(Exception):
    pass


def _lib():
    try:
        from aerleon.lib import naming, policy
        import importlib.metadata as md
        return naming, policy, f"aerleon {md.version('aerleon')}"
    except ImportError:
        pass
    try:
        from capirca.lib import naming, policy
        import importlib.metadata as md
        return naming, policy, f"capirca {md.version('capirca')}"
    except ImportError:
        raise ImportError_("polc import needs Aerleon or Capirca installed (pip install aerleon)")


def _name(token: str) -> str:
    n = re.sub(r"[^a-z0-9_]", "_", token.lower()).strip("_") or "net"
    return ("n_" + n if not n[0].isalpha() else n)[:40]


def _rule_id(term: str, used: set) -> str:
    rid = re.sub(r"[^A-Za-z0-9_.-]", "-", term)
    if not rid[0].isalpha():
        rid = "T" + rid
    rid = rid[:32]
    base, k = rid, 2
    while rid in used:
        suffix = f".{k}"
        rid = base[:32 - len(suffix)] + suffix
        k += 1
    used.add(rid)
    return rid


def _subtract(nets, excl):
    out = []
    for n in nets:
        parts = [n]
        for x in excl:
            nxt = []
            for p in parts:
                if p.version != x.version or not p.overlaps(x):
                    nxt.append(p)
                elif x.supernet_of(p) or x == p:
                    continue
                else:
                    nxt += list(p.address_exclude(x))
            parts = nxt
        out += parts
    return sorted(ipaddress.collapse_addresses([p for p in out if p.version == 4]), key=str) + \
        sorted(ipaddress.collapse_addresses([p for p in out if p.version == 6]), key=str)


def _ip(n) -> ipaddress._BaseNetwork:
    return ipaddress.ip_network(str(n), strict=False)


def _fmt(n) -> str:
    return str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n)


def convert(pol_path: str, defs_dir: str, name: str | None = None) -> tuple[str, list[str]]:
    """Return (polc policy text, notes). Raises ImportError_ listing every refused term/field."""
    naming, policy, lib = _lib()
    defs = naming.Naming(defs_dir)
    text = open(pol_path, encoding="utf-8-sig").read()
    pol = policy.ParsePolicy(text, definitions=defs, optimize=False,
                             base_dir=os.path.dirname(os.path.dirname(os.path.abspath(pol_path))),
                             filename=pol_path)
    filters = [(h, ts) for h, ts in pol.filters if "nftables" in h.platforms]
    if len(filters) != 1:
        raise ImportError_(f"{pol_path}: expected exactly one `target:: nftables` filter, found {len(filters)}")
    header, terms = filters[0]
    opts = header.FilterOptions("nftables")
    if len(opts) < 2 or opts[1].lower() != "forward":
        raise ImportError_(f"{pol_path}: polc compiles the forward hook; header has `nftables {' '.join(opts)}`")
    af = opts[0].lower()
    if af not in ("inet", "mixed"):
        raise ImportError_(f"{pol_path}: address family `{af}` not supported (use inet or mixed)")
    fams = (4,) if af == "inet" else (4, 6)
    default = "allow" if "ACCEPT" in [o.upper() for o in opts[2:]] else "deny"

    errors, notes, nets, rules, used = [], [], {}, [], set()

    def side(term, attr, label):
        addrs = getattr(term, attr)
        excl = getattr(term, attr + "_exclude")
        if not addrs:
            if excl:
                errors.append(f"term {term.name}: {attr}_exclude without {attr}")
            return "any", None
        tokens = sorted({getattr(a, "token", None) or str(a) for a in addrs})
        allnets = _subtract([_ip(a) for a in addrs], [_ip(x) for x in excl])
        dropped = [n for n in allnets if n.version not in fams]
        if dropped:
            notes.append(f"term {term.name}: {label} IPv6 prefixes dropped (header family inet): "
                         + ", ".join(map(str, dropped[:3])) + (" ..." if len(dropped) > 3 else ""))
        keep = [n for n in allnets if n.version in fams]
        if not keep:
            return None, None
        nm = _name(tokens[0]) if len(tokens) == 1 and not excl else _name(f"{term.name}_{label}")
        if nm in nets and nets[nm] != keep:
            nm = _name(f"{term.name}_{label}")
        nets[nm] = keep
        return nm, keep

    for term in terms:
        attrs = {k for k, v in vars(term).items() if v not in (None, [], "", set(), False, 0)}
        unknown = sorted(attrs - HARMLESS - HANDLED)
        if unknown:
            errors.append(f"term {term.name}: field(s) {', '.join(unknown)} change what matches and polc cannot express them")
            continue
        if term.inactive:
            notes.append(f"term {term.name}: inactive upstream; not imported")
            continue
        if (term.platform and "nftables" not in term.platform) or "nftables" in (term.platform_exclude or []):
            notes.append(f"term {term.name}: excluded from nftables upstream; not imported")
            continue
        if any(o in ("established", "tcp-established") for o in term.option):
            notes.append(f"term {term.name}: `{' '.join(term.option)}` term; Aerleon/Capirca skip it for nftables, "
                         f"and polc accepts established/related traffic with `stateful yes`; not imported")
            continue
        if term.option:
            errors.append(f"term {term.name}: option(s) {', '.join(term.option)} not supported")
            continue
        if term.logging or term.log_name or term.log_limit:
            notes.append(f"term {term.name}: logging dropped (polc counts every rule but does not log yet)")
        act = term.action[0] if term.action else None
        if act not in ("accept", "deny", "reject"):
            errors.append(f"term {term.name}: action {term.action} not supported")
            continue
        action = "allow" if act == "accept" else "deny"
        if act == "reject":
            notes.append(f"term {term.name}: reject imported as deny (polc drops silently; no RST/ICMP sent)")
        src, s_nets = side(term, "source_address", "src")
        dst, d_nets = side(term, "destination_address", "dst")
        if src is None or dst is None:
            notes.append(f"term {term.name}: no addresses left for this header's family; not imported")
            continue
        if s_nets and d_nets and not ({n.version for n in s_nets} & {n.version for n in d_nets}):
            notes.append(f"term {term.name}: source and destination share no IP family; it can never match; not imported")
            continue
        protos = [("icmp" if p in ("icmp", "icmpv6") else p) for p in term.protocol]
        protos = list(dict.fromkeys(protos))
        if not protos:
            if action == default == "deny":
                protos = ["tcp", "udp", "icmp"]
                notes.append(f"term {term.name}: no protocol; imported as tcp, udp and icmp rules "
                             f"(other protocols are denied by the default, so the result is the same)")
            else:
                errors.append(f"term {term.name}: matches every protocol with action {act}; polc rules cover "
                              f"tcp, udp and icmp only, so the import would change behaviour")
                continue
        bad = [p for p in protos if p not in ("tcp", "udp", "icmp")]
        if bad:
            errors.append(f"term {term.name}: protocol(s) {', '.join(bad)} not supported")
            continue
        if term.icmp_type and protos != ["icmp"]:
            errors.append(f"term {term.name}: icmp-type with non-ICMP protocols")
            continue
        types = []
        for t in term.icmp_type:
            if t not in ICMP_MAP:
                errors.append(f"term {term.name}: icmp-type {t} not supported (supported: {', '.join(ICMP_MAP)})")
            types.append(ICMP_MAP.get(t, t))
        exp = f" expires {term.expiration.isoformat()}" if isinstance(term.expiration, datetime.date) else ""
        cmt = " ".join(" ".join(term.comment).split())[:100]
        for p in protos:
            rid = _rule_id(term.name if len(protos) == 1 else f"{term.name}.{p}", used)
            if p == "icmp":
                what = "type " + (", ".join(types) if types else "any")
            else:
                ports = ", ".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in term.destination_port) or "any"
                what = f"port {ports}"
            rules.append((f"rule {rid} {action:<5} {p} from {src} to {dst} {what}{exp}", term.name, cmt))
    if errors:
        raise ImportError_("refused (nothing written):\n  " + "\n  ".join(errors))

    pname = name or _name(os.path.splitext(os.path.basename(pol_path))[0])
    L = [f"# Imported by `polc import` from {os.path.basename(pol_path)} ({lib}).",
         "# Each rule names its source term. Review the notes printed by the import.", "",
         f"policy    {pname}", "direction forward", f"default   {default}", "stateful  yes",
         f"family    {'dual' if fams == (4, 6) else 'ipv4'}", ""]
    w = max([len(n) for n in nets] + [4])
    for nm, ns in nets.items():
        L.append(f"net {nm:<{w}} = " + ", ".join(_fmt(n) for n in ns))
    L.append("")
    for line, tname, cmt in rules:
        L.append(f"{line}   # term {tname}" + (f": {cmt}" if cmt else ""))
    return "\n".join(L) + "\n", notes
