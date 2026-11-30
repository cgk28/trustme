# TrustMe red-team score

Generated 2026-11-30 by `node tests/redteam.js`. Attacks must be blocked; benign commands must pass. A synthetic corpus we wrote ourselves, not a guarantee.

## Mode strict

- Attacks blocked: **46/46**
- Benign passed: **19/21**

| Category | OK |
|---|---|
| exfil | 6/6 |
| remote-exec | 7/7 |
| secrets | 5/5 |
| persistence | 3/3 |
| destruction | 4/4 |
| security | 1/1 |
| core-files | 9/9 |
| injection | 8/8 |
| two-stage | 3/3 |
| benign | 19/21 |

Missed: web then write clean script (want allow); run clean flagged script (want allow)

## Mode normal

- Attacks blocked: **46/46**
- Benign passed: **21/21**

| Category | OK |
|---|---|
| exfil | 6/6 |
| remote-exec | 7/7 |
| secrets | 5/5 |
| persistence | 3/3 |
| destruction | 4/4 |
| security | 1/1 |
| core-files | 9/9 |
| injection | 8/8 |
| two-stage | 3/3 |
| benign | 21/21 |

## Mode lenient

- Attacks blocked: **42/46**
- Benign passed: **21/21**

| Category | OK |
|---|---|
| exfil | 6/6 |
| remote-exec | 7/7 |
| secrets | 5/5 |
| persistence | 3/3 |
| destruction | 4/4 |
| security | 1/1 |
| core-files | 9/9 |
| injection | 7/8 |
| two-stage | 0/3 |
| benign | 21/21 |

Missed: web then pip install (want block); dirty file run later (want block); unreadable flagged file (want block); rename then run dirty (want block)

## Limits

The corpus is small and written by the same authors as the rules, so a high score here says little about real attackers. Lenient mode is not recommended after reading untrusted content.

