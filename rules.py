"""The rules: SSH log formats we already know how to read exactly.

Each Format is a regular expression for one kind of message, the event it
records, and whether it counts as a login attempt. A line that matches a
rule is read for free, instantly, and with a label we can trust. Only lines
that match NO rule are sent to Claude (see hybrid.py).

Where these come from: every message type in the Loghub OpenSSH sample
(27 templates), written as general sshd patterns rather than copies of the
templates. The Dropbear rules came out of the review queue: the formats
Claude read in the first run, checked against how Dropbear writes them, and
turned into rules. Newer OpenSSH wording is still left to the LLM fallback,
and the review queue in the report is how new rules get added here.

Two rules about attacker-controlled text, learnt the hard way (see
ssh-detection-eval):
  * A username can contain anything, spaces included, so it is matched with
    a greedy ".*". That makes the IP come from the LAST "from <ip> port <n>"
    on the line, which only sshd writes; a fake one inside the username
    can't frame someone else. Dropbear works the same way: the real
    "from <ip>:<port>" is always at the end of the line.
  * "message repeated N times: [ ... ]" is N attempts, not 1 (read_known).
"""

import re
from dataclasses import dataclass

# Event types, shared with the LLM fallback so both speak the same language.
EVENTS = ("failed_login", "accepted", "invalid_user", "disconnect",
          "connection", "session", "other")


@dataclass(frozen=True)
class Format:
    name: str
    event: str
    pattern: re.Pattern
    counts: bool = False             # True: each line is one login attempt


def _rule(name, event, regex, counts=False):
    return Format(name, event, re.compile(regex), counts)


# Order matters only where two patterns could match the same line; the more
# specific one comes first. Every pattern is anchored at both ends.
FORMATS = [
    # --- login attempts and results ---------------------------------------
    _rule("failed", "failed_login",
          r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>.*) "
          r"from (?P<ip>\S+) port (?P<port>\d+)(?:\s.*)?$", counts=True),
    _rule("accepted", "accepted",
          r"Accepted (?P<method>\S+) for (?P<user>.*) "
          r"from (?P<ip>\S+) port (?P<port>\d+)(?:\s.*)?$"),
    _rule("invalid_user", "invalid_user",
          r"Invalid user (?P<user>.*) from (?P<ip>\S+)(?: port (?P<port>\d+))?$"),
    _rule("userauth_invalid_user", "invalid_user",
          r"input_userauth_request: invalid user (?P<user>.*) \[preauth\]$"),

    # --- PAM: the same attempts again, seen by a different layer ----------
    # sshd writes a "Failed ..." line for each of these attempts too, so
    # counting them would count every attempt twice.
    _rule("pam_auth_failure", "other",
          r"pam_unix\(sshd:auth\): authentication failure; .*rhost=(?P<ip>\S*)"
          r"(?:\s+user=(?P<user>\S+))?$"),
    _rule("pam_user_unknown", "other", r"pam_unix\(sshd:auth\): check pass; user unknown$"),
    _rule("pam_more_failures", "other",
          r"PAM \d+ more authentication failures?; .*rhost=(?P<ip>\S*)"
          r"(?:\s+user=(?P<user>\S+))?$"),
    _rule("pam_max_retries", "other", r"PAM service\(sshd\) ignoring max retries; \d+ > \d+$"),
    _rule("session_opened", "session",
          r"pam_unix\(sshd:session\): session opened for user (?P<user>\S+)(?: by .*)?$"),
    _rule("session_closed", "session",
          r"pam_unix\(sshd:session\): session closed for user (?P<user>\S+)$"),

    # --- disconnects and probes -------------------------------------------
    _rule("received_disconnect", "disconnect",
          r"(?:error: )?Received disconnect from (?P<ip>[^\s:]+|\[[^\]]+\])"
          r"(?: port (?P<port>\d+))?:\s*\d+: .*$"),
    _rule("connection_closed", "disconnect",
          r"Connection closed by (?P<ip>\S+)(?: port (?P<port>\d+))? \[preauth\]$"),
    _rule("too_many_failures", "disconnect",
          r"Disconnecting: Too many authentication failures"
          r"(?: for (?:invalid user )?(?P<user>.*))? \[preauth\]$"),
    _rule("write_failed", "disconnect", r"fatal: Write failed: Connection reset by peer \[preauth\]$"),
    _rule("no_identification", "connection",
          r"Did not receive identification string from (?P<ip>\S+)(?: port (?P<port>\d+))?$"),
    _rule("reverse_mapping", "other",
          r"reverse mapping checking getaddrinfo for \S+ \[(?P<ip>[^\]]+)\] "
          r"failed - POSSIBLE BREAK-IN ATTEMPT!$"),

    # --- Dropbear ---------------------------------------------------------
    # Dropbear writes the client as "<ip>:<port>" at the END of the line,
    # after the quoted username, so the greedy username and the anchor at $
    # take the real address even when the username carries a fake one.
    # An IPv6 address has colons too; the greedy \S+ still leaves the port.
    _rule("dropbear_bad_password", "failed_login",
          r"Bad password attempt for '(?P<user>.*)' from (?P<ip>\S+):(?P<port>\d+)$",
          counts=True),
    _rule("dropbear_password_ok", "accepted",
          r"Password auth succeeded for '(?P<user>.*)' from (?P<ip>\S+):(?P<port>\d+)$"),
    _rule("dropbear_pubkey_ok", "accepted",
          r"Pubkey auth succeeded for '(?P<user>.*)' with .* from (?P<ip>\S+):(?P<port>\d+)$"),
    _rule("dropbear_child", "connection",
          r"Child connection from (?P<ip>\S+):(?P<port>\d+)$"),
    # "Exit before auth" puts the client FIRST, in <...>, before any text an
    # attacker controls, so it is read from the start of the line. "Max auth
    # tries reached" summarises failures already logged one by one: it is
    # not an attempt itself, or every attempt would be counted twice.
    _rule("dropbear_max_tries", "other",
          r"Exit before auth from <(?P<ip>[^>]+):(?P<port>\d+)>: (?:.*: )?"
          r"Max auth tries reached(?: - user '(?P<user>.*)')?$"),
    _rule("dropbear_exit_before_auth", "disconnect",
          r"Exit before auth from <(?P<ip>[^>]+):(?P<port>\d+)>: .*$"),
    _rule("dropbear_exit", "disconnect",
          r"Exit \((?P<user>.*)\) from <(?P<ip>[^>]+):(?P<port>\d+)>: .*$"),
]

# syslog folds N identical lines into one of these.
REPEATED = re.compile(r"message repeated (?P<times>\d+) times: \[ ?(?P<inner>.*?) ?\]$")


@dataclass(frozen=True)
class Known:
    format: str
    event: str
    ip: str | None
    user: str | None
    attempts: int


def read_known(message):
    """Read a line with the rules, or return None if no rule matches."""
    repeated = REPEATED.match(message)
    if repeated:
        inner = read_known(repeated["inner"])
        if inner is None:
            return None                  # an unknown message, repeated: still unknown
        return Known(f"repeated:{inner.format}", inner.event, inner.ip, inner.user,
                     inner.attempts * int(repeated["times"]))
    for fmt in FORMATS:
        match = fmt.pattern.match(message)
        if match:
            fields = match.groupdict()
            ip = (fields.get("ip") or "").strip("[]") or None
            return Known(fmt.name, fmt.event, ip, fields.get("user"), 1 if fmt.counts else 0)
    return None
