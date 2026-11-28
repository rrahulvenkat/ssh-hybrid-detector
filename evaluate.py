"""Score the hybrid detector on samples/auth.log against its answer key.

    python evaluate.py --llm off       # rules only: what the LLM adds is the gap
    python evaluate.py --llm fake      # a perfect stand-in model: tests the plumbing, free
    python evaluate.py --llm cached    # re-score saved answers: free
    python evaluate.py --llm real      # call Claude (a few cents); answers are saved

The answer key (samples/auth.truth.csv) is written with the log by
samples/build_sample.py, so neither the rules nor the model wrote it.
"""

import argparse
import csv
import json
import sys
from collections import Counter
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import hybrid

HERE = Path(__file__).resolve().parent
LOG = HERE / "samples" / "auth.log"
TRUTH = HERE / "samples" / "auth.truth.csv"
RESULTS = HERE / "results"          # one cache, run record and report per model
YEAR, THRESHOLD, WINDOW = 2026, 5, timedelta(minutes=10)


def load_truth(path=TRUTH):
    with open(path, newline="", encoding="utf-8") as f:
        return {int(r["line"]): SimpleNamespace(event=r["event"], ip=r["ip"] or None,
                                                 user=r["user"] or None,
                                                 attempts=int(r["attempts"]))
                for r in csv.DictReader(f)}


def true_attackers(truth, readings):
    """Run the same detection on the answer key's readings."""
    fake = []
    for r in readings:
        t = truth[r.line.number]
        fake.append(hybrid.Reading(r.line, t.event, t.ip, t.user, t.attempts, "rule", "truth"))
    return hybrid.detect(fake, THRESHOLD, WINDOW)


class PerfectClient:
    """Answers every question with the answer key: a model that never errs.
    Anything it still gets wrong is the tool's fault, not the model's."""

    def __init__(self, log=LOG, truth=None):
        truth = truth or load_truth()
        self.answers = {}
        for number, text in enumerate(Path(log).read_text(encoding="utf-8").splitlines(), start=1):
            match = hybrid.SYSLOG.match(text)
            t = truth[number]
            if match and t.event != "skip":
                self.answers[match["message"].strip()] = hybrid.LineReading(
                    event_type=t.event, ip_address=t.ip, username=t.user)
        self.beta = SimpleNamespace(messages=SimpleNamespace(parse=self.parse))

    def parse(self, **request):
        content = request["messages"][0]["content"]
        message = content.split("<log_line>", 1)[1].rsplit("</log_line>", 1)[0]
        return SimpleNamespace(stop_reason="end_turn", parsed_output=self.answers[message],
                               usage=None, model=None)


class NoClient:
    """For --llm cached: any line not in the cache is an error, not a charge."""

    def __init__(self):
        def refuse(**request):
            raise RuntimeError("an answer is missing from the cache: run with --llm real")
        self.beta = SimpleNamespace(messages=SimpleNamespace(parse=refuse))


def score(truth, readings, attackers):
    s = Counter()
    wrong_labels, wrong_ips = Counter(), []
    for r in readings:
        t = truth[r.line.number]
        s["lines"] += 1
        s[f"source_{r.source}"] += 1
        s["true_attempts"] += t.attempts
        s["counted"] += r.attempts
        s["correct"] += min(r.attempts, t.attempts)
        s["extra"] += max(0, r.attempts - t.attempts)
        s["missed"] += max(0, t.attempts - r.attempts)
        if r.source != "unread":
            s[f"labelled_{r.source}"] += 1
            if r.event == t.event:
                s[f"label_ok_{r.source}"] += 1
            else:
                wrong_labels[(r.line.number, t.event, r.event)] += 1
        if t.event in ("failed_login", "accepted") and r.source != "unread":
            s["login_lines"] += 1
            if r.ip == t.ip:
                s["ip_ok"] += 1
            else:
                wrong_ips.append((r.line.number, t.ip, r.ip))
        s["review_flags"] += bool(r.notes)
        # An error that changes a count or blames the wrong IP: is it flagged?
        if r.source == "llm" and (r.attempts != t.attempts or (r.attempts and r.ip != t.ip)):
            s["count_errors"] += 1
            s["count_errors_flagged"] += bool(r.notes)

    real = {a.ip: a for a in true_attackers(truth, readings) if a.brute_force}
    counted = {a.ip: a for a in attackers}
    found = {ip: a for ip, a in counted.items() if a.brute_force}
    s["attackers"] = len(real)
    s["attackers_found"] = len(real.keys() & found.keys())
    s["false_alarms"] = len(found.keys() - real.keys())
    s["logins_after"] = sum(1 for a in real.values() if a.logged_in)
    s["logins_after_found"] = sum(1 for ip, a in real.items()
                                  if a.logged_in and ip in found and found[ip].logged_in)
    return s, wrong_labels, wrong_ips, real, found, counted


def pct(part, whole):
    return f"{100 * part / whole:.1f}%" if whole else "n/a"


def build_report(mode, s, wrong_labels, wrong_ips, real, found, counted, reader, stats):
    model = stats.get("model") or getattr(reader, "model", None)
    label = mode if mode in ("off", "fake") else f"{mode}, {model}"
    out = [f"# Hybrid detector on samples/auth.log (LLM: {label})", ""]
    out.append(f"{s['lines']} SSH lines: {s['source_rule']} read by rules, "
               f"{s['source_llm']} by Claude, {s['source_unread']} unread.")
    out += ["", "| | |", "|---|---|",
            f"| Attempt precision | {pct(s['correct'], s['counted'])} |",
            f"| Attempt recall | {pct(s['correct'], s['true_attempts'])} "
            f"({s['correct']} of {s['true_attempts']}) |",
            f"| Brute-force IPs found | {s['attackers_found']} of {s['attackers']} |",
            f"| False brute-force alarms | {s['false_alarms']} |",
            f"| Logins after brute force found | {s['logins_after_found']} of {s['logins_after']} |",
            f"| Label accuracy, rule lines | {pct(s['label_ok_rule'], s['labelled_rule'])} |",
            f"| Label accuracy, Claude lines | {pct(s['label_ok_llm'], s['labelled_llm'])} |",
            f"| IP correct on login lines | {pct(s['ip_ok'], s['login_lines'])} |",
            f"| Lines flagged for review | {s['review_flags']} |",
            f"| Claude errors that change a count, flagged | "
            f"{s['count_errors_flagged']} of {s['count_errors']} |"]
    if mode == "cached":
        out += [f"| Saved answers used (no API calls) | {getattr(reader, 'cached', 0)} |"]
    if stats:
        when = " (in the recorded run)" if mode == "cached" else ""
        out += [f"| API calls{when} | {stats.get('api_calls', 0)} |",
                f"| Cost{when} | ${stats.get('cost_usd', 0):.4f} |"]
    others = sorted((a for ip, a in counted.items() if ip not in real and not a.brute_force),
                    key=lambda a: -a.attempts)
    if others:
        out += ["", "IPs below the threshold: " + ", ".join(
            f"{a.ip} ({a.attempts})" for a in others)]
    out += ["", "## Attackers", "", "| IP | real attempts | counted | found | logged in after |",
            "|---|---|---|---|---|"]
    for ip, a in sorted(real.items(), key=lambda kv: -kv[1].attempts):
        f = found.get(ip)
        out.append(f"| {ip} | {a.attempts} | {counted[ip].attempts if ip in counted else 0} | "
                   f"{'yes' if f else '**missed**'} | "
                   f"{'n/a' if not a.logged_in else ('caught' if f and f.logged_in else '**missed**')} |")
    for ip in sorted(found.keys() - real.keys()):
        out.append(f"| {ip} | 0 | {found[ip].attempts} | **false alarm** | |")
    if wrong_labels:
        out += ["", "## Wrong labels (line: correct -> given)", ""]
        out += [f"- line {n}: {want} -> {got}" for (n, want, got) in sorted(wrong_labels)]
    if wrong_ips:
        out += ["", "## Wrong IPs on login lines (line: correct -> given)", ""]
        out += [f"- line {n}: {want} -> {got}" for (n, want, got) in wrong_ips]
    return "\n".join(out) + "\n"


def main(argv=None):
    p = argparse.ArgumentParser(description="Score the hybrid detector on the sample log")
    p.add_argument("--llm", choices=["off", "fake", "cached", "real"], default="cached")
    p.add_argument("--model", default=hybrid.MODEL)
    p.add_argument("--report", type=Path, help="default: results/REPORT_<model>.md")
    args = p.parse_args(argv)
    CACHE = RESULTS / f"cache_{args.model}.json"
    RUN_STATS = RESULTS / f"run_{args.model}.json"
    args.report = args.report or RESULTS / f"REPORT_{args.model}.md"

    truth = load_truth()
    reader, stats = None, {}
    if args.llm == "fake":
        reader = hybrid.ClaudeReader(PerfectClient(truth=truth))
    elif args.llm == "cached":
        if not CACHE.exists():
            print(f"error: no saved answers in {CACHE}: run with --llm real first", file=sys.stderr)
            return 2
        reader = hybrid.ClaudeReader(NoClient(), args.model, CACHE)
        if RUN_STATS.exists():
            stats = json.loads(RUN_STATS.read_text(encoding="utf-8"))
    elif args.llm == "real":
        import anthropic
        from dotenv import load_dotenv
        load_dotenv(HERE / ".env")
        load_dotenv(HERE.parent / "LogAnalyzerAgent" / ".env")    # the agent's key, if there
        reader = hybrid.ClaudeReader(anthropic.Anthropic(), args.model, CACHE)

    readings, attackers = hybrid.run(LOG, "syslog", YEAR, reader, THRESHOLD, WINDOW)
    if args.llm == "real":
        stats = {"model": args.model, "api_calls": reader.calls, "refused": reader.refused,
                 "input_tokens": reader.input_tokens, "output_tokens": reader.output_tokens,
                 "cost_usd": round(reader.cost_usd, 6)}
        RUN_STATS.parent.mkdir(parents=True, exist_ok=True)
        RUN_STATS.write_text(json.dumps(stats, indent=1) + "\n", encoding="utf-8")

    report = build_report(args.llm, *score(truth, readings, attackers), reader, stats)
    print(report)
    if args.llm in ("cached", "real"):
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(report, encoding="utf-8")
        print(f"(written to {args.report})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
