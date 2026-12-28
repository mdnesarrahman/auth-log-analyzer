# Auth Log Analyzer

A dependency-free Python tool that reads a Linux SSH auth log and points out:

- **Brute force:** many failed sign-ins from one address
- **Success after failures:** a sign-in that worked after many failures, the one to check first
- **User enumeration:** one address trying several accounts that do not exist

## Use
```bash
python3 analyze.py sample/auth.log
python3 analyze.py /var/log/auth.log --threshold 10 --json
python3 -m unittest discover -s tests
```
Exit status: 0 nothing found, 1 findings, 2 the log could not be read.

## About the sample data
`sample/auth.log` is made up. Its addresses come from ranges reserved for documentation (RFC 5737).

## Limits
It counts over the whole file, not a time window, and reads OpenSSH "Failed/Accepted" lines only.
It is a teaching and triage aid, not a SIEM.

## Testing status
Passes its automated tests on made-up log data. Not yet tried on large real logs.
