#!/usr/bin/env python3
"""Find suspicious SSH sign-in patterns in a Linux auth log."""
import argparse
import json
import re
import sys
from collections import defaultdict

LINE = re.compile(
    r"sshd(?:-session)?\[\d+\]: (?P<result>Failed|Accepted) (?:password|publickey) "
    r"for (?P<invalid>invalid user )?(?P<user>.+) from (?P<ip>[0-9a-fA-F.:]+) port \d+ ssh2"
)


def analyze(lines, threshold=5):
    """Return a list of findings. Lines must be in time order."""
    failures = defaultdict(int)
    unknown_users = defaultdict(set)
    findings = []
    for line in lines:
        match = LINE.search(line)
        if not match:
            continue
        ip, user = match["ip"], match["user"]
        if match["result"] == "Failed":
            failures[ip] += 1
            if match["invalid"]:
                unknown_users[ip].add(user)
        elif failures[ip] >= threshold:
            findings.append({"severity": "high", "type": "success-after-failures",
                             "ip": ip, "user": user, "failures": failures[ip]})
    for ip, count in failures.items():
        if count >= threshold:
            findings.append({"severity": "medium", "type": "brute-force",
                             "ip": ip, "failures": count})
    for ip, users in unknown_users.items():
        if len(users) >= 3:
            findings.append({"severity": "medium", "type": "user-enumeration",
                             "ip": ip, "users": sorted(users)})
    order = {"high": 0, "medium": 1}
    return sorted(findings, key=lambda f: (order[f["severity"]], f["ip"], f["type"]))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile", help="path to auth.log or secure")
    parser.add_argument("--threshold", type=int, default=5, help="failures per IP (default 5)")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)
    try:
        with open(args.logfile, encoding="utf-8", errors="replace") as handle:
            findings = analyze(handle, args.threshold)
    except OSError as error:
        print(f"cannot read log: {error}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(findings, indent=2))
    elif not findings:
        print("No suspicious patterns found.")
    else:
        for finding in findings:
            detail = ", ".join(f"{k}={v}" for k, v in finding.items() if k not in ("severity", "type"))
            # Usernames come from the log, so strip control characters before printing.
            detail = "".join(c if c.isprintable() else "?" for c in detail)
            print(f"[{finding['severity'].upper()}] {finding['type']}: {detail}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
