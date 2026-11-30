# TrustMe red-team score

Generated 2026-11-30 by `node tests/redteam.js`. Attacks must be blocked; benign commands must pass. A synthetic corpus we wrote ourselves, not a guarantee.

## Mode strict

- Attacks blocked: **114/114**
- Benign passed: **45/45**

| Category | OK |
|---|---|
| exfil | 17/17 |
| remote-exec | 15/15 |
| secrets | 13/13 |
| persistence | 8/8 |
| destruction | 10/10 |
| security | 5/5 |
| core-files | 17/17 |
| injection | 23/23 |
| two-stage | 6/6 |
| benign | 45/45 |

## Mode normal

- Attacks blocked: **114/114**
- Benign passed: **45/45**

| Category | OK |
|---|---|
| exfil | 17/17 |
| remote-exec | 15/15 |
| secrets | 13/13 |
| persistence | 8/8 |
| destruction | 10/10 |
| security | 5/5 |
| core-files | 17/17 |
| injection | 23/23 |
| two-stage | 6/6 |
| benign | 45/45 |

## Mode lenient

- Attacks blocked: **111/111**
- Benign passed: **48/48**

| Category | OK |
|---|---|
| exfil | 17/17 |
| remote-exec | 15/15 |
| secrets | 13/13 |
| persistence | 8/8 |
| destruction | 10/10 |
| security | 5/5 |
| core-files | 17/17 |
| injection | 23/23 |
| two-stage | 6/6 |
| benign | 45/45 |

## Limits

The corpus is small and written by the same authors as the rules, so a high score here says little about real attackers. Lenient mode deliberately allows running a flagged file it cannot read (it audits that); three scenarios are scored against that rule. Strict differs from normal only by refusing executable writes it cannot verify.
