# Hybrid detector on samples/auth.log (LLM: cached, claude-haiku-4-5)

45 SSH lines: 39 read by rules, 6 by Claude, 0 unread.

| | |
|---|---|
| Attempt precision | 96.8% |
| Attempt recall | 100.0% (30 of 30) |
| Brute-force IPs found | 5 of 5 |
| False brute-force alarms | 0 |
| Logins after brute force found | 1 of 1 |
| Label accuracy, rule lines | 100.0% |
| Label accuracy, Claude lines | 50.0% |
| IP correct on login lines | 100.0% |
| Lines flagged for review | 3 |
| Claude errors that change a count, flagged | 1 of 1 |
| Saved answers used (no API calls) | 6 |
| API calls (in the recorded run) | 27 |
| Cost (in the recorded run) | $0.0213 |

IPs below the threshold: 198.51.100.60 (2)

## Attackers

| IP | real attempts | counted | found | logged in after |
|---|---|---|---|---|
| 198.51.100.20 | 7 | 7 | yes | caught |
| 203.0.113.10 | 6 | 6 | yes | n/a |
| 192.0.2.30 | 5 | 6 | yes | n/a |
| 198.51.100.40 | 5 | 5 | yes | n/a |
| 198.51.100.50 | 5 | 5 | yes | n/a |

## Wrong labels (line: correct -> given)

- line 28: other -> failed_login
- line 29: disconnect -> invalid_user
- line 30: disconnect -> invalid_user
