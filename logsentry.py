import re
import argparse
from datetime import datetime
from collections import Counter  
from collections import defaultdict  

THRESHOLD = 5          # failures needed to flag
WINDOW_SECONDS = 120   # time window in seconds

pattern = r"(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) user=(?P<user>\w+) ip=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}) status=(?P<status>SUCCESS|FAILED)$"

def find_flagged_ips(records, threshold=THRESHOLD, window_seconds=WINDOW_SECONDS):
    failure_times = defaultdict(list)
    for record in records:
        if record["status"] == "FAILED":
            failure_times[record["ip"]].append(record["timestamp"])

    flagged = []
    for ip, times in failure_times.items():
        times.sort()
        for i in range(len(times) - threshold + 1):
            span = (times[i + threshold - 1] - times[i]).total_seconds()
            if span <= window_seconds:
                flagged.append(ip)
                break
    return flagged

if __name__ == "__main__":

    parser = argparse.ArgumentParser(description="Parses an authentication log and gives you the summarized info about successful, failed and malformed logins.")
    parser.add_argument("logfile", help="path to the log file")
    args = parser.parse_args()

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
                try:
                    record = match.groupdict()
                    record["timestamp"] = datetime.strptime(record["timestamp"], "%Y-%m-%d %H:%M:%S")
                    records.append(record)
                except ValueError:
                    malformed += 1
            else:
                malformed += 1

    for record in records:
        if record["status"] == "SUCCESS":
            success += 1
        else:
            failed += 1


    failed_by_ip = Counter()

    for record in records:
        if record["status"] == "FAILED":
            failed_by_ip[record["ip"]] += 1


    flagged = find_flagged_ips(records)



    print()
    print("Top 5 IPs by failed logins:")
    for ip, count in failed_by_ip.most_common(5):
        print(ip, count)
    print("Total lines:", total_lines)
    print("Successful logins:", success)
    print("Failed logins:", failed)
    print("Malformed logins:", malformed)
    print("Flagged IPs:", flagged)