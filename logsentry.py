import re
import argparse

parser = argparse.ArgumentParser(description="Parses an authentication log and gives you the summarized info about successful, failed and malformed logins.")
parser.add_argument("logfile", help="path to the log file")
args = parser.parse_args()
pattern = r"(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) user=(?P<user>\w+) ip=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}) status=(?P<status>SUCCESS|FAILED)$"

records = []              
total_lines = 0
success = 0
failed = 0
malformed = 0

with open(args.logfile) as f:
    for line in f:
        total_lines += 1
        clean = line.strip()
        match = re.match(pattern, clean)
        if match:
            records.append(match.groupdict())
        else:
            malformed += 1

for record in records:
    if record["status"] == "SUCCESS":
        success += 1
    else:
        failed += 1

print("Total lines:", total_lines)
print("Successful logins:", success)
print("Failed logins:", failed)
print("Malformed logins:", malformed)