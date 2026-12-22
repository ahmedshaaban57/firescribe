"""Well-known service names and their ports (IANA assignments).

Policies still define every name they use (`port https = 443`): a rule's meaning is always written in the
policy file itself, so a reviewer never has to know a hidden table. This table only helps people write those
definitions: `polc services` prints them ready to paste, an undefined well-known name gets the exact definition
as its error hint, and the GUI form adds the definition for the user. Idea from firewalld services, Capirca's
SERVICES.svc and ufw app profiles (docs/COMPETITOR_STUDY.md, M1); no code was taken from them.
"""
from __future__ import annotations

# name -> (ports as written in a polc `port` definition, usual protocol(s), description)
SERVICES: dict[str, tuple[str, str, str]] = {
    "ftp": ("21", "tcp", "FTP control"),
    "ssh": ("22", "tcp", "Secure Shell"),
    "telnet": ("23", "tcp", "Telnet (unencrypted)"),
    "smtp": ("25", "tcp", "mail transfer"),
    "dns": ("53", "udp, tcp", "Domain Name System"),
    "dhcp": ("67, 68", "udp", "DHCP server and client"),
    "http": ("80", "tcp", "web"),
    "kerberos": ("88", "udp, tcp", "Kerberos authentication"),
    "pop3": ("110", "tcp", "mail download"),
    "ntp": ("123", "udp", "time"),
    "imap": ("143", "tcp", "mail access"),
    "snmp": ("161", "udp", "device monitoring"),
    "ldap": ("389", "tcp", "directory"),
    "https": ("443", "tcp", "secure web"),
    "smb": ("445", "tcp", "Windows file sharing"),
    "syslog": ("514", "udp", "log shipping"),
    "submission": ("587", "tcp", "mail submission"),
    "ipp": ("631", "tcp", "printing"),
    "ldaps": ("636", "tcp", "directory over TLS"),
    "imaps": ("993", "tcp", "mail access over TLS"),
    "mysql": ("3306", "tcp", "MySQL / MariaDB"),
    "rdp": ("3389", "tcp", "Remote Desktop"),
    "postgres": ("5432", "tcp", "PostgreSQL"),
}


def definition(name: str) -> str | None:
    """The polc line that defines a well-known name, e.g. `port https = 443`."""
    s = SERVICES.get(name)
    return f"port {name} = {s[0]}" if s else None


def table_text() -> str:
    w = max(len(n) for n in SERVICES)
    lines = ["# Well-known services: paste the lines you need into your policy.",
             "# Protocol column is a reminder only; each rule says tcp or udp itself."]
    for n, (ports, proto, desc) in SERVICES.items():
        lines.append(f"{definition(n):<{w + 16}}  # {proto:<8} {desc}")
    return "\n".join(lines)
