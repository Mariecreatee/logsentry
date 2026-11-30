# LogSentry

A beginner Python tool that parses authentication logs into structured data (timestamp, user, IP, status) and detects rapid failed-login bursts.

## Legal & Ethical Note
Scanning or attacking systems you do not own or do not have written permission to test is illegal.
This project uses **logs that are hand-made with fictional users and private IPs**.
Only analyse logs from systems you own or are explicitly authorised to use. Respecting authorization boundaries is the foundation of defensive security, and synthetic logs let me practise analysis without risking real systems.

## Setup
Requires **Python 3.x**. Install `pytest` to run the test suite:
```bash
python -m pip install pytest
```

## How detection works

LogSentry flags any IP address with 5 or more failed logins *within 2 minutes* (120 seconds) by sorting each IP's failure timestamps and checking sliding windows of consecutive attempts. You can adjust this rule by changing THRESHOLD and WINDOW_SECONDS at the top of logsentry.py. Using a time window avoids false alarms on scattered mistakes—for example, an IP like 192.168.1.99 with 7 failures spread over ~40 minutes isn't an attack burst, so it isn't flagged.

## What it does

- Reads the authentication log line by line and extracts the timestamp, username, IP address, and login status.

- Counts total lines along with successful, failed, and malformed entries.

- Skips and counts any line that does not match the expected format (such as missing fields, wrongly formatted timestamps, empty lines, or invalid statuses) instead of crashing the script.

- Ranks the top 5 IPs by failed login count and flags IPs that exceed the failure burst threshold.

- Prints all counts and detection results with clear labels.

## Usage

Run the log analyzer against a log file:

```bash
python logsentry.py sample_auth.log
```
sample_auth.log can be replaced with any log in the same format. Run with --help to see the available options.

Run the unit tests:

```bash
python -m pytest
```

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
Top 5 IPs by failed logins:
192.168.1.99 7
192.168.1.210 6
192.168.1.160 5
192.168.1.50 2
192.168.1.22 2
Total lines: 73
Successful logins: 41
Failed logins: 31
Malformed logins: 1
Flagged IPs: ['192.168.1.210']
```
## Screenshot

![LogSentry output flagging 192.168.1.210](logsentry_output.png)

## Risks

**What the tool found:** `192.168.1.210` failed to log in 6 times in about 78 seconds, trying three different accounts (`admin`, `root` and `service`). Then it logged in successfully as `service`, 9 seconds after the last failure.

**Why it matters:** A burst of failures followed by a success looks like someone guessing passwords until one worked. If that is what happened, the attacker now has access to the `service` account and can do whatever that account is allowed to do.

**What a defender would do:**
- Reset the password of the `service` account and sign out its active sessions.
- Block or rate-limit `192.168.1.210` while the activity is investigated.
- Check what the account did after 09:16:31.
- Turn on multi-factor authentication and lock accounts after a number of failed attempts, so guessing stops working.

## Limitations

Detection flags by IP address only, so a distributed attack across multiple IPs or a slow attack that stays under the rate threshold wouldn't be caught.

