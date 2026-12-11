# auth-log-analyzer

A small C++ tool that scans an authentication log and flags brute-force
attempts and possibly compromised accounts.

## What it does

Reads a log of login attempts (`auth.log`) and, per source IP, counts failures
and successes, then reports:

- **Brute-force** — an IP with 5+ failed logins.
- **Possible compromise** — many failures followed by a success.

## Log format

```
<ip> <status> <user>     # status = SUCCESS | FAIL
```

## Run

```sh
g++ -std=c++17 -o analyzer auth.cpp && ./analyzer
```

Or build and run from Visual Studio. `auth.log` must be in the run folder.

## Example

```
[BruteForce Alert] 45.33.12.9 -> 15 failed tries
[COMPROMIS POSIBIL] 203.0.113.7 -> 2 failed, 1 success
```

Learning project.
