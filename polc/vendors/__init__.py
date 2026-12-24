"""Rules of other firewalls as policies: Fortinet FortiGate, Palo Alto Networks, Huawei USG and Cisco ASA.

Written from the vendors' public documentation, and never tried on one of their devices. See common.py for the promise
that a rule which was not fully understood is marked, never widened or dropped in silence.
"""
from __future__ import annotations

import re

from ..importer import ImportError_
from . import asa, fortigate, huawei, paloalto
from .common import CONVERTED, LEFT_OUT, UNSURE, Imported, write

VENDORS = {"fortigate": fortigate, "paloalto": paloalto, "huawei": huawei, "asa": asa}
LOOKS = (  # the first pattern that fits
    ("fortigate", r"^\s*(config (firewall|system|vdom|global)\b|set (srcintf|srcaddr|dstaddr) )"),
    ("paloalto", r"^\s*set (\S+ \S+ )*?(shared )?((pre-|post-)?rulebase|address|address-group|service|service-group|zone|device-group|vsys)\b"),
    ("paloalto", r"<(config|response|rulebase|pre-rulebase|post-rulebase|devices|shared|vsys)\b"),
    ("paloalto", r"^\s*(rulebase|pre-rulebase|security)\s*\{"),
    ("huawei", r"^\s*(security-policy\s*$|ip (address|service)-set |firewall zone |rule name )"),
    ("asa", r"^\s*(access-list \S+ (line \d+ )?(extended|remark|permit|deny|advanced)|access-group |object-group (network|service|protocol) |object network )"),
)
OTHERS = (("Cisco IOS or NX-OS", r"^\s*ip access-list "), ("Juniper", r"^\s*(set security policies|set firewall (family|filter)|security\s*\{\s*policies)"),
          ("MikroTik", r"^\s*/ip firewall|^\s*add (action|chain)="), ("pfSense or OPNsense", r"<(pfsense|opnsense)>"),
          ("Sophos", r"<FirewallRule\b"), ("Check Point", r"^\s*\(?:?rule-base|mgmt_cli "))


def detect(text: str) -> str | None:
    """Which vendor wrote this text, or None."""
    for name, pattern in LOOKS:
        if re.search(pattern, text, re.M):
            return name
    return None


def stranger(text: str) -> str:
    """What to say about a text that no importer reads."""
    who = next((n for n, p in OTHERS if re.search(p, text, re.M)), None)
    known = "Fortinet FortiGate, Palo Alto Networks, Huawei USG, Cisco ASA and Linux iptables-save"
    return (f"This looks like {who}, which cannot be read yet. " if who else "These rules are not of a kind that can be read. ") + f"Known: {known}."


def convert(text: str, vendor: str | None = None, name: str | None = None) -> list[Imported]:
    """One policy for each rule list in the text. Raises ImportError_ when it cannot be read as a whole."""
    text = re.sub(r"[ \t]*-{2,} ?More ?-{2,}[ \t]*(\x1b\[\d+D|\r|\x08)*[ \t]*(\x1b\[\d+D|\x08+ *)*", "", text.lstrip("\ufeff")).replace("\r\n", "\n").replace("\r", "\n")
    vendor = vendor or detect(text)
    if vendor is None:
        raise ImportError_(stranger(text))
    tables = VENDORS[vendor].read(text)
    made = []
    for i, t in enumerate(tables, 1):
        made.append(write(t, (name or f"imported_{vendor}") + (f"_{i}" if len(tables) > 1 else "")))
    return made


__all__ = ["CONVERTED", "LEFT_OUT", "UNSURE", "VENDORS", "Imported", "convert", "detect", "stranger"]
