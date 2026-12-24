"""Put a compiled policy on other machines: a script that needs only `sh` and `nft`, and its installation over SSH.

`polc script` writes one file that holds the ruleset and the commands check, start, try, confirm, rollback, stop, status,
enable and disable. `polc install` copies it to machines over the system's own `ssh` and runs it there, so neither polc
nor Python has to be on them.

Why a wrong ruleset cannot lock you out for good: `try` starts a timer on that machine before it loads the new rules.
polc then opens a NEW connection to say `confirm`. The new rules judge that connection from its first packet, so if they
block you it never arrives, and the timer puts the old rules back.
"""
from __future__ import annotations

import os
import shlex
import subprocess
import sys

from . import live
from .nftgen import table_name

SCRIPT = r'''#!/bin/sh
# FireScribe firewall script for policy "@NAME@". It needs only sh and nft; run it as root on the machine to protect.
#   check       read the rules and change nothing
#   start       load the rules now
#   try [SEC]   load them, and put the old rules back after SEC seconds (60) unless `confirm` runs
#   confirm     keep the rules that `try` loaded
#   rollback    put the old rules back now
#   stop        remove this policy's table; other tables are left alone
#   status      say what is loaded
#   enable      load the rules at every start of the machine (systemd); disable undoes it
# source sha256: @SHA@
set -eu
PATH=$PATH:/usr/sbin:/sbin; export PATH
TZ=UTC; export TZ      # nft shows and reads hours in this time zone
NAME=@NAME@
TABLE=@TABLE@
DIR=${POLC_STATE_DIR:-/run/polc}/$NAME
KEEP=/etc/polc/$NAME.sh
UNIT=polc-$NAME.service

rules() {
cat <<'POLC_RULES'
@RULES@POLC_RULES
}
say() { echo "polc: $*"; }
fail() { say "$*" >&2; exit 1; }
loaded() { nft list table inet "$TABLE" >/dev/null 2>&1; }
seen() {               # Rules for outgoing traffic let answers out only on connections the machine knows. If nothing tracked
                       # connections until now, the SSH connection that runs this would freeze: let it be seen first.
  [ "@HOOK@" = output ] || return 0
  nft -f - <<'SEEN'
@SEEN@
SEEN
  say "loading $TABLE"; sleep 1
}
load() {
  seen; rc=0; rules | nft -f - || rc=1
  if [ "@HOOK@" = output ]; then nft delete table inet polc_seen; fi
  return $rc
}
old_rules() {
  echo "table inet $TABLE"; echo "delete table inet $TABLE"
  if [ -f "$DIR/previous.nft" ]; then cat "$DIR/previous.nft"; fi
}
back() {               # rename is atomic, so only one of rollback, confirm and the timer can win
  mv "$DIR/pending" "$DIR/done" 2>/dev/null || return 1
  old_rules | nft -f -
}

case "${1:-help}" in
check) rules | nft -c -f - && say "the rules are valid here; nothing was changed" ;;
start) load && say "loaded $TABLE" ;;
try)
  SEC=${2:-60}
  case $SEC in *[!0-9]*|'') fail "seconds must be a number" ;; esac
  mkdir -p "$DIR"; chmod 700 "$DIR"
  [ ! -e "$DIR/pending" ] || fail "an earlier try is still waiting; run confirm or rollback first"
  rules | nft -c -f - || fail "the rules are not valid here; nothing was changed"
  rm -f "$DIR/previous.nft"
  if loaded; then nft -s list table inet "$TABLE" > "$DIR/previous.nft"; fi
  cp "$0" "$DIR/script.sh"
  echo "$$" > "$DIR/pending"
  if command -v setsid >/dev/null 2>&1; then S=setsid; else S=nohup; fi
  $S sh "$DIR/script.sh" _timer "$SEC" "$$" </dev/null >/dev/null 2>&1 &
  load || { rm -f "$DIR/pending"; fail "could not load the rules; nothing was changed"; }
  say "loaded $TABLE; the old rules return in $SEC seconds unless you confirm" ;;
_timer)
  sleep "$2"
  if [ "$(cat "$DIR/pending" 2>/dev/null)" = "$3" ]; then back && echo "the old rules came back: nobody confirmed" > "$DIR/last"; fi ;;
confirm)
  mv "$DIR/pending" "$DIR/done" 2>/dev/null || fail "nothing to confirm: $(cat "$DIR/last" 2>/dev/null || echo 'no try is waiting')"
  echo confirmed > "$DIR/last"; say "confirmed; $TABLE stays loaded" ;;
rollback) back || fail "no try is waiting"; echo "rolled back" > "$DIR/last"; say "the old rules are back" ;;
stop)
  loaded || { say "$TABLE is not loaded"; exit 0; }
  nft delete table inet "$TABLE"; say "removed $TABLE; it no longer filters anything" ;;
status)
  if loaded; then say "$TABLE is loaded"; else say "$TABLE is not loaded"; fi
  if [ -e "$DIR/pending" ]; then say "a try is waiting for confirm"; fi
  if [ -f "$KEEP" ]; then say "it loads at every start ($KEEP)"; fi ;;
enable)
  command -v systemctl >/dev/null 2>&1 || fail "this machine has no systemd; call '$0 start' from its own start-up scripts"
  mkdir -p /etc/polc; if [ ! "$0" -ef "$KEEP" ]; then cp "$0" "$KEEP"; fi; chmod 700 "$KEEP"
  cat > "/etc/systemd/system/$UNIT" <<UNIT_FILE
[Unit]
Description=FireScribe firewall policy $NAME
Wants=network-pre.target
Before=network-pre.target
After=nftables.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh $KEEP start

[Install]
WantedBy=multi-user.target
UNIT_FILE
  systemctl daemon-reload; systemctl enable "$UNIT" >/dev/null; say "the rules now load at every start" ;;
disable) systemctl disable "$UNIT" >/dev/null; rm -f "/etc/systemd/system/$UNIT" "$KEEP"; say "the rules no longer load at start" ;;
help) sed -n '2,11p' "$0" ;;
*) fail "unknown command '$1'; run it without one for help" ;;
esac
'''


def script(res) -> str:
    """The ruleset of a compiled policy as a shell script."""
    p = res.policy
    text = SCRIPT
    for k, v in (("@SEEN@", live.SEEN), ("@NAME@", p.name), ("@TABLE@", table_name(p)), ("@HOOK@", p.direction), ("@SHA@", p.source_sha256), ("@RULES@", res.nft)):
        text = text.replace(k, v)
    return text


class SshError(live.LiveError):
    pass


def _words(command: str) -> list[str]:
    """Split a command line. On Windows a backslash is part of a path, not an escape."""
    if os.name != "nt":
        return shlex.split(command)
    return [w.strip("\"'") for w in shlex.split(command, posix=False)]


class Host:
    """One machine reached with the system's `ssh`: its keys, known hosts and ~/.ssh/config apply."""

    def __init__(self, target: str, ssh: str = "ssh", wait: int = 10):
        if target.startswith("-") or not target.strip() or any(c.isspace() for c in target):
            raise SshError(f"'{target}' is not a machine; write user@address or a name from ~/.ssh/config")
        self.target = target
        # always a connection of its own: a shared one would pass even when the new rules block new connections
        self.ssh = [*_words(ssh), "-T", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={wait}",
                    "-o", "ControlMaster=no", "-o", "ControlPath=none", "--", target]
        self.wait = wait

    def run(self, command: str, stdin: str | None = None) -> subprocess.CompletedProcess:
        """Run a shell command as root there."""
        root = f"if [ \"$(id -u)\" = 0 ]; then sh -c {shlex.quote(command)}; else sudo -n sh -c {shlex.quote(command)}; fi"
        try:
            # bytes, not text: text mode on Windows would end every line with \r\n, and sh cannot read that
            p = subprocess.run([*self.ssh, root], input=(stdin or "").encode(), capture_output=True, timeout=self.wait * 6)
            return subprocess.CompletedProcess(p.args, p.returncode, p.stdout.decode(errors="replace").replace("\r\n", "\n"),
                                               p.stderr.decode(errors="replace").replace("\r\n", "\n"))
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(self.ssh, 255, "", "no answer")
        except OSError as e:
            raise SshError(f"cannot run {self.ssh[0]}: {e}") from None

    def must(self, command: str, stdin: str | None = None) -> str:
        p = self.run(command, stdin)
        if p.returncode:
            raise SshError((p.stderr or p.stdout).strip() or f"exit {p.returncode}")
        return p.stdout.strip()

    def nft(self, args, stdin=None) -> subprocess.CompletedProcess:
        """live.nft() for that machine."""
        return self.run("PATH=$PATH:/usr/sbin:/sbin TZ=UTC " + shlex.join(["nft", *args]), stdin)


def install(res, hosts: list[Host], timeout: int = 60, check_cmd: str | None = None, enable: bool = False,
            dry_run: bool = False, say=print) -> int:
    """Check on every machine first, then load on one after the other. Stops at the first machine that fails."""
    text, name = script(res), res.policy.name
    path = f"/root/polc-{name}.sh"
    for h in hosts:
        try:
            h.must(f"umask 077; cat > {path}", text)
            h.must(f"sh {path} check")
        except SshError as e:
            say(f"{h.target}: {e}")
            say("polc: nothing was changed on any machine")
            return 1
        say(f"{h.target}: reachable, and the rules are valid there")
    if dry_run:
        return 0
    for i, h in enumerate(hosts):
        rest = f"; not touched: {', '.join(x.target for x in hosts[i + 1:])}" if hosts[i + 1:] else ""
        try:
            h.must(f"sh {path} try {timeout}")
        except SshError as e:
            say(f"{h.target}: {e}{rest}")
            return 1
        why = _problem(res.policy, h, check_cmd)
        if why is None:
            p = h.run(f"sh {path} confirm")
            why = (p.stderr or p.stdout).strip() or "the confirm did not arrive" if p.returncode else None
        if why:
            p = h.run(f"sh {path} rollback")
            say(f"{h.target}: {why}")
            say(f"{h.target}: " + ("the old rules are back" if p.returncode == 0 else
                                   f"it cannot be reached now; it puts the old rules back by itself within {timeout} seconds") + rest)
            return 4
        say(f"{h.target}: loaded; a new connection got through, and the kernel's rules match the policy")
        if enable:
            try:
                say(f"{h.target}: {h.must(f'sh {path} enable').removeprefix('polc: ')}")
            except SshError as e:
                say(f"{h.target}: loaded, but not set to load at start: {e}{rest}")
                return 1
    return 0


def _problem(policy, h: Host, check_cmd) -> str | None:
    """What is wrong after loading, or None."""
    p = h.run("true")
    if p.returncode:
        return f"a new connection is blocked or failed ({p.stderr.strip() or 'no answer'})"
    with live.on(h.nft):
        problems = live.verify(policy)
    if problems:
        return "the kernel's rules do not match the policy: " + "; ".join(problems[:3])
    if check_cmd:
        code = subprocess.run(check_cmd, shell=True).returncode
        if code:
            return f"the check command failed (exit {code})"
    return None
