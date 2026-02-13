# SOC Detection Lab (Mini SIEM) – Log Analysis in Python

This project demonstrates a small **SOC-style detection pipeline** built in Python.
It parses Linux authentication logs and applies detection rules to identify suspicious activity, producing a Markdown incident report.

## What it shows
- Log parsing & normalization
- Basic detection engineering (rule-based analytics)
- Security monitoring mindset (SOC / incident triage)
- Clear reporting & documentation

## Detections included
- **R001**: Possible SSH brute force from single IP (failed login bursts)
- **R002**: Successful login after multiple failures (possible credential guessing)
- **R003**: Root login during off-hours
- **R004**: Suspicious sudo commands (e.g., reading `/etc/shadow`, installing recon tools)
- **R005/R006**: Local account creation and password changes

## Repo structure
