# auth-log-analyzer

A small C++ command-line tool that scans an authentication log and flags
suspicious activity: brute-force attempts and potentially compromised accounts.

Built as a learning project while getting into C++ and blue-team / detection
security work.

## What it does

The tool reads an authentication log where each line is a single login attempt
and, for every source IP, counts how many attempts failed and how many
succeeded. It then raises two kinds of alerts:

- **Brute-force attempt** — an IP with many failed logins (default: 5 or more).
  Typical of someone trying lots of usernames/passwords against the server.
- **Possible compromise** — an IP with many failed logins **followed by at least
  one success**. This is the important one: it suggests a brute-force attack that
  eventually worked, i.e. an account that may now be in someone else's hands.

## Log format

Plain text, one attempt per line, three space-separated fields:

```
<ip> <status> <user>
```

`status` is either `SUCCESS` or `FAIL`. Example (`auth.log` is included):

```
192.168.0.10 SUCCESS alice
45.33.12.9 FAIL root
45.33.12.9 FAIL admin
203.0.113.7 FAIL admin
203.0.113.7 SUCCESS admin
```

## Build and run

### Visual Studio
Open the project, build (Ctrl+Shift+B) and run. Make sure `auth.log` is in the
same folder the program runs from (the project folder when running from Visual
Studio).

### g++ (Linux / MinGW)
```sh
g++ -std=c++17 -o analyzer main.cpp
./analyzer
```

## Example output

```
[BruteForce Alert] 45.33.12.9 -> 15 failed tries
[COMPROMIS POSIBIL] 203.0.113.7 -> 2 failed, 1 success
192.168.0.10 -> 0
```

## How it works

- Reads the file line by line with `ifstream` and the `>>` operator.
- Aggregates per-IP counts in a `std::map<std::string, IpStats>`, where
  `IpStats` is a small struct holding `fails` and `successes`.
- Walks the map once at the end and prints an alert per IP based on the
  thresholds.

## Possible improvements

- Read the log filename from a command-line argument or a menu.
- Track statistics per **user** as well as per IP.
- Detect suspicious request strings in web-server logs (e.g. `../`, SQL
  injection patterns).
- Make the brute-force threshold configurable.

## Note

This is a learning project. It is meant for understanding how log-based
detection works, not as a production security tool.
