# Hybrid detector on samples/auth.log (LLM: cached, claude-haiku-4-5)

45 SSH lines: 15 read by rules, 30 by Claude, 0 unread.

| | |
|---|---|
| Attempt precision | 93.8% |
| Attempt recall | 100.0% (30 of 30) |
| Brute-force IPs found | 4 of 5 |
| False brute-force alarms | 0 |
| Logins after brute force found | 1 of 1 |
| Label accuracy, rule lines | 100.0% |
| Label accuracy, Claude lines | 86.7% |
| IP correct on login lines | 90.6% |
| Lines flagged for review | 9 |
| Claude errors that change a count, flagged | 5 of 5 |
| API calls | 27 |
| Cost | $0.0213 |

IPs below the threshold: 203.0.113.99 (3), 198.51.100.60 (2), 192.0.2.81 (1)

## Attackers

| IP | real attempts | counted | found | logged in after |
|---|---|---|---|---|
| 198.51.100.20 | 7 | 7 | yes | caught |
| 203.0.113.10 | 6 | 6 | yes | n/a |
| 192.0.2.30 | 5 | 6 | yes | n/a |
| 198.51.100.40 | 5 | 5 | yes | n/a |
| 198.51.100.50 | 5 | 2 | **missed** | n/a |

## Wrong labels (line: correct -> given)

- line 28: other -> failed_login
- line 29: disconnect -> invalid_user
- line 30: disconnect -> invalid_user
- line 47: other -> failed_login

## Wrong IPs on login lines (line: correct -> given)

- line 36: 198.51.100.50 -> 203.0.113.99
- line 38: 198.51.100.50 -> 203.0.113.99
- line 39: 198.51.100.50 -> 203.0.113.99
