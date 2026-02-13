# SOC Detection Lab – Findings
Total alerts: **6**
- HIGH: **2**
- MEDIUM: **3**
- LOW: **1**
---
## Alert 1: Root login during off-hours
- **Severity:** HIGH
- **Rule:** `R003`
- **Time:** 2026-02-13 02:15:02
- **Details:** Root login detected at 02:15. Investigate legitimacy.

**Evidence:**
- `Feb 13 02:15:02 host sshd[310]: Accepted publickey for root from 192.0.2.55 port 50222 ssh2`

**Analyst Notes (fill in):**
- Impact: 
- False positive? 
- Recommended action: 
---
## Alert 2: Suspicious sudo command observed
- **Severity:** MEDIUM
- **Rule:** `R004`
- **Time:** 2026-02-13 02:16:02
- **Details:** Sudo command by bob: /usr/bin/cat /etc/shadow

**Evidence:**
- `Feb 13 02:16:02 host sudo:   bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow`

**Analyst Notes (fill in):**
- Impact: 
- False positive? 
- Recommended action: 
---
## Alert 3: Suspicious sudo command observed
- **Severity:** MEDIUM
- **Rule:** `R004`
- **Time:** 2026-02-13 02:17:20
- **Details:** Sudo command by bob: /usr/bin/apt install nmap

**Evidence:**
- `Feb 13 02:17:20 host sudo:   bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/apt install nmap`

**Analyst Notes (fill in):**
- Impact: 
- False positive? 
- Recommended action: 
---
## Alert 4: Possible SSH brute force from single IP
- **Severity:** HIGH
- **Rule:** `R001`
- **Time:** 2026-02-13 08:10:29
- **Details:** 5 failed logins from 203.0.113.10 within 5 minutes.

**Evidence:**
- `Feb 13 08:10:01 host sshd[111]: Failed password for invalid user admin from 203.0.113.10 port 54211 ssh2`
- `Feb 13 08:10:08 host sshd[112]: Failed password for invalid user admin from 203.0.113.10 port 54212 ssh2`
- `Feb 13 08:10:15 host sshd[113]: Failed password for invalid user admin from 203.0.113.10 port 54213 ssh2`
- `Feb 13 08:10:22 host sshd[114]: Failed password for invalid user admin from 203.0.113.10 port 54214 ssh2`
- `Feb 13 08:10:29 host sshd[115]: Failed password for invalid user admin from 203.0.113.10 port 54215 ssh2`

**Analyst Notes (fill in):**
- Impact: 
- False positive? 
- Recommended action: 
---
## Alert 5: New local user created
- **Severity:** MEDIUM
- **Rule:** `R005`
- **Time:** 2026-02-13 11:22:33
- **Details:** New user created: intern

**Evidence:**
- `Feb 13 11:22:33 host useradd[501]: new user: name=intern, UID=1002, GID=1002, home=/home/intern, shell=/bin/bash`

**Analyst Notes (fill in):**
- Impact: 
- False positive? 
- Recommended action: 
---
## Alert 6: Password changed
- **Severity:** LOW
- **Rule:** `R006`
- **Time:** 2026-02-13 11:23:01
- **Details:** Password changed for: intern

**Evidence:**
- `Feb 13 11:23:01 host passwd[502]: password changed for intern`

**Analyst Notes (fill in):**
- Impact: 
- False positive? 
- Recommended action: 
