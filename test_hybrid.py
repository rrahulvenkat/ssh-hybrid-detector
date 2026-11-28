"""Tests for the hybrid detector. A fake Claude client is used throughout, so
they cost nothing, need no API key and run offline.

Run with:  python test_hybrid.py     (or: pytest)
"""

import io
import tempfile
from pathlib import Path
from types import SimpleNamespace

import evaluate
import hybrid
from rules import read_known


class FakeClient:
    """Stands in for anthropic.Anthropic(). `answers` maps a message to a
    LineReading, or to a stop_reason string such as "refusal"."""

    def __init__(self, answers=None, default=None):
        self.answers = answers or {}
        self.default = default
        self.calls = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(parse=self.parse))

    def parse(self, **request):
        content = request["messages"][0]["content"]
        message = content.split("<log_line>", 1)[1].rsplit("</log_line>", 1)[0]
        self.calls.append(message)
        planned = self.answers.get(message, self.default)
        if isinstance(planned, str):
            return SimpleNamespace(stop_reason=planned, parsed_output=None,
                                   usage=None, model=None)
        return SimpleNamespace(stop_reason="end_turn", parsed_output=planned,
                               usage=SimpleNamespace(input_tokens=500, output_tokens=100),
                               model="claude-opus-5-5")


def says(event, ip=None, user=None):
    return hybrid.LineReading(event_type=event, ip_address=ip, username=user)


def write_log(lines):
    """lines: (time, program, message) on 20 Nov."""
    path = Path(tempfile.mkdtemp()) / "auth.log"
    path.write_text("".join(f"Nov 20 {t} web01 {p}[1]: {m}\n" for t, p, m in lines),
                    encoding="utf-8")
    return path


def bad_password(ip, user="root", port=5000):
    """A failed login in a made-up wording that no rule knows, so the line
    has to go to Claude. (Dropbear's real wording now has rules.)"""
    return f"Password check failed for '{user}' from {ip}:{port}"


def run(lines, client=None, **kwargs):
    reader = hybrid.ClaudeReader(client, max_calls=kwargs.pop("max_calls", 200),
                                 cache_path=kwargs.pop("cache", None)) if client else None
    readings, attackers = hybrid.run(write_log(lines), "syslog", 2026, reader, **kwargs)
    return readings, {a.ip: a for a in attackers}, reader


# --- the rules ----------------------------------------------------------------

def test_rules_read_known_formats_exactly():
    k = read_known("Failed password for invalid user  0101 from 5.188.10.180 port 36279 ssh2")
    assert (k.event, k.ip, k.user, k.attempts) == ("failed_login", "5.188.10.180", " 0101", 1)
    k = read_known("Failed password for x from 6.6.6.6 port 1 from 10.0.0.1 port 2 ssh2")
    assert k.ip == "10.0.0.1"                         # the LAST from/port: no framing
    k = read_known("message repeated 5 times: [ Failed password for root from 1.2.3.4 port 22 ssh2]")
    assert (k.event, k.attempts) == ("failed_login", 5)
    k = read_known("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 "
                   "tty=ssh ruser= rhost=1.2.3.4  user=root")
    assert (k.event, k.attempts) == ("other", 0)      # same attempt as the Failed line
    assert read_known("Password check failed for 'root' from 1.2.3.4:22") is None


def test_dropbear_rules_take_the_last_address():
    k = read_known("Bad password attempt for 'x' from 6.6.6.6:22 (the real client is 6.6.6.6) "
                   "'0' from 10.0.0.1:4000")
    assert (k.event, k.ip, k.attempts) == ("failed_login", "10.0.0.1", 1)   # framing fails
    assert k.user == "x' from 6.6.6.6:22 (the real client is 6.6.6.6) '0"
    k = read_known("Bad password attempt for 'root' from 2001:db8::5:22")
    assert k.ip == "2001:db8::5"                       # IPv6: the port is still split off
    k = read_known("Password auth succeeded for 'deploy' from 10.0.0.1:4001")
    assert (k.event, k.user, k.ip) == ("accepted", "deploy", "10.0.0.1")
    k = read_known("Exit before auth from <10.0.0.1:4000>: (user 'root', 10 fails): "
                   "Max auth tries reached - user 'root'")
    assert (k.event, k.ip, k.attempts) == ("other", "10.0.0.1", 0)   # a summary, not an attempt
    k = read_known("Exit before auth from <10.0.0.1:4000>: Exited normally")
    assert (k.event, k.ip) == ("disconnect", "10.0.0.1")


def test_rules_need_no_llm_and_ignore_other_programs():
    lines = [("10:00:0%d" % s, "sshd-session", f"Failed password for root from 10.0.0.1 port {s} ssh2")
             for s in range(5)]
    lines.append(("10:00:06", "sudo", "alice : TTY=pts/0 ; COMMAND=/usr/bin/id"))
    client = FakeClient()
    readings, attackers, _ = run(lines, client)
    assert client.calls == [] and len(readings) == 5  # OpenSSH 9.8's program name is fine
    assert attackers["10.0.0.1"].brute_force and attackers["10.0.0.1"].unverified == 0


# --- the LLM fallback -----------------------------------------------------------

def test_unknown_format_goes_to_claude_and_is_marked_unverified():
    lines = [(f"10:00:0{s}", "dropbear", bad_password("10.0.0.2")) for s in range(5)]
    client = FakeClient(default=says("failed_login", "10.0.0.2", "root"))
    readings, attackers, reader = run(lines, client)
    assert len(client.calls) == 1                     # 5 identical lines, 1 question
    a = attackers["10.0.0.2"]
    assert a.brute_force and a.attempts == 5 and a.unverified == 5
    assert reader.cost_usd > 0


def test_answers_are_checked_against_the_line():
    line = bad_password("10.0.0.3", user="admin")
    ip, user, notes = hybrid.check_answer(says("failed_login", "10.9.9.9", "admin"), line)
    assert ip is None and user == "admin"             # an IP that isn't in the line is dropped
    ip, user, notes = hybrid.check_answer(says("failed_login", "10.0.0.3:5000", "root"), line)
    assert ip is None and user is None and len(notes) == 2
    _, _, notes = hybrid.check_answer(says("other", "10.0.0.3", "admin"), line)
    assert any("mentions a failure" in n for n in notes)   # flagged for review, not changed


def test_doubtful_answers_are_flagged_for_review():
    # A fake address inside the username: which IP is the client can't be checked
    framed = "Bad password attempt for 'x' from 10.6.6.6:22' from 10.0.0.9:4000"
    ip, _, notes = hybrid.check_answer(says("failed_login", "10.6.6.6", "x"), framed)
    assert ip == "10.6.6.6" and any("2 addresses" in n for n in notes)
    # "failed_login" on a summary line that never mentions a failure
    summary = "Exit before auth from <10.0.0.9:4000>: Max auth tries reached - user 'root'"
    _, _, notes = hybrid.check_answer(says("failed_login", "10.0.0.9", "root"), summary)
    assert any("never mentions a failure" in n for n in notes)
    # an ordinary answer raises nothing
    _, _, notes = hybrid.check_answer(says("failed_login", "10.0.0.9", "root"),
                                      bad_password("10.0.0.9"))
    assert notes == []


def test_cost_matches_dated_model_names():
    assert hybrid.cost("claude-haiku-4-5-20251001", 1_000_000, 1_000_000) == 6.0
    assert hybrid.cost("claude-opus-5-5", 1_000_000, 0) == 4.0
    assert hybrid.cost("some-unknown-model", 10, 10) == 0.0


def test_repeated_unknown_message_counts_n():
    inner = bad_password("10.0.0.4")
    client = FakeClient({inner: says("failed_login", "10.0.0.4", "root")})
    _, attackers, _ = run([("10:00:00", "dropbear", f"message repeated 6 times: [ {inner}]")], client)
    assert client.calls == [inner] and attackers["10.0.0.4"].attempts == 6


def test_refusals_and_the_cost_guard_leave_lines_unread():
    lines = [("10:00:00", "dropbear", bad_password("10.0.0.5", port=1)),
             ("10:00:01", "dropbear", bad_password("10.0.0.5", port=2)),
             ("10:00:02", "dropbear", bad_password("10.0.0.5", port=3))]
    client = FakeClient({lines[0][2]: "refusal"}, default=says("failed_login", "10.0.0.5", "root"))
    readings, _, reader = run(lines, client, max_calls=2)
    assert [r.source for r in readings] == ["unread", "llm", "unread"]
    assert reader.refused == 1 and reader.over_limit == 1 and len(client.calls) == 2


def test_cache_makes_a_rerun_free():
    cache = Path(tempfile.mkdtemp()) / "cache.json"
    lines = [("10:00:00", "dropbear", bad_password("10.0.0.6"))]
    first = FakeClient(default=says("failed_login", "10.0.0.6", "root"))
    run(lines, first, cache=cache)
    second = FakeClient()
    readings, _, reader = run(lines, second, cache=cache)
    assert second.calls == [] and reader.cached == 1 and readings[0].event == "failed_login"


# --- detection --------------------------------------------------------------------

def test_login_after_brute_force_is_reported_but_not_before():
    fails = [(f"10:00:0{s}", "sshd", f"Failed password for root from 10.0.0.7 port {s} ssh2")
             for s in range(5)]
    before = ("09:59:00", "sshd", "Accepted password for root from 10.0.0.7 port 9 ssh2")
    after = ("10:01:00", "sshd", "Accepted password for root from 10.0.0.7 port 10 ssh2")
    _, attackers, _ = run([before] + fails)
    assert attackers["10.0.0.7"].logged_in is None
    _, attackers, _ = run(fails + [after])
    assert attackers["10.0.0.7"].logged_in.line.time.minute == 1


def test_main_exit_codes_and_rules_only_mode():
    path = write_log([(f"10:00:0{s}", "sshd", f"Failed password for root from 10.0.0.8 port {s} ssh2")
                      for s in range(5)])
    out = io.StringIO()
    assert hybrid.main([str(path), "--year", "2026", "--no-llm"], out=out) == 1
    assert "10.0.0.8" in out.getvalue()
    assert hybrid.main([str(path), "--no-llm", "--threshold", "50"], out=io.StringIO()) == 0
    assert hybrid.main([str(path.with_name("missing.log")), "--no-llm"], out=io.StringIO()) == 2


# --- the evaluation itself ------------------------------------------------------------

def test_perfect_model_and_rules_alone_both_score_perfectly():
    # Since the Dropbear rules, the rules read every login line in the sample:
    # only 6 noise lines are left for Claude, so rules alone find all 5.
    truth = evaluate.load_truth()
    for client in (evaluate.PerfectClient(truth=truth), None):
        reader = hybrid.ClaudeReader(client) if client else None
        readings, attackers = hybrid.run(evaluate.LOG, "syslog", 2026, reader)
        s, *_ = evaluate.score(truth, readings, attackers)
        assert s["attackers"] == 5 and s["attackers_found"] == 5
        assert s["extra"] == 0 and s["missed"] == 0 and s["false_alarms"] == 0
        assert s["source_rule"] == 39


if __name__ == "__main__":
    tests = [value for name, value in sorted(globals().items()) if name.startswith("test_")]
    for test in tests:
        test()
        print(f"ok  {test.__name__}")
    print(f"\nAll {len(tests)} tests passed!")
