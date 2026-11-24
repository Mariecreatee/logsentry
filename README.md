# LogSentry

A beginner Python tool that parses authentication logs into structured data (timestamp, user, IP, status).

## Legal & Ethical Note
Scanning or attacking systems you do not own or do not have written permission to test is illegal.
This project uses **logs that are hand-made with fictional users and private IPs**.
Only analyse logs from systems you own or are explicitly authorised to use. Respecting authorization boundaries is the foundation of defensive security, and synthetic logs let me practise analysis without risking real systems.

## Usage
```
python logsentry.py sample_auth.log
```
`sample_auth.log` can be replaced with any log in the same format. Run with `--help` to see the available options.

## What it does

- Reads the authentication log line by line and extracts the timestamp, username, IP address, and login status.
- Counts total lines along with successful, failed, and malformed entries.
- Skips and counts any line that does not match the expected format (such as missing fields, wrongly formatted timestamps, empty lines, or invalid statuses) instead of crashing the script.
- Prints all counts with clear labels.

## Log format

Each line must follow this format:

```
2026-11-23 09:06:21 user=guest ip=192.168.1.99 status=FAILED
```

Fields:
- `timestamp`: YYYY-MM-DD HH:MM:SS
- `user`: letters, digits or underscore
- `ip`: IPv4 address, e.g. 192.168.1.99
- `status`: SUCCESS or FAILED

## Example output
```
Total lines: 65
Successful logins: 38
Failed logins: 22
Malformed logins: 5
```
## Limitations

Parser checks the shape of timestamps and IPs, not whether the values are real(so 09:99:99 would pass).

