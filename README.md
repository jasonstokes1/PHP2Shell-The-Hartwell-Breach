# PHP2Shell: The Hartwell Breach (Web Server Compromise to Data Theft)

**Analyst:** Jason Stokes · **Completed:** 8 November 2026 · **Platform:** Microsoft Sentinel (KQL)  
**[Full investigation report (PDF)](report/PHP2Shell-Hartwell-Breach-Investigation-Report.pdf)**

> **Lab notice:** Threat hunt completed during my **LOG(N) Pacific internship** in the Cyber Range lab environment. The company (Hartwell Medical Group), its server and all log data are simulated. The attack models a critical PHP vulnerability in the `session.upload_progress` feature (CVE-2026-109618 / CVE-2026-109619 in the scenario) that allows remote code execution without a login.

---

## At a Glance

**What happened:** An outside computer scanned a medical group's public website, then abused a bug in PHP, the programming language the website runs on, to plant a hidden file called `health-check.php`. That file was a **webshell**: a back door that runs any command the attacker sends through ordinary-looking web requests. Through it, the attacker looked around the server, read the database password from a settings file, copied the website's user accounts and password hashes, and sent the stolen data out hidden inside the webshell's own replies. They also tried to switch off the security monitoring and set up a scheduled task to keep their access.

**What did not happen:** The monitoring kept running, the attacker never gained administrator ("root") access, and I found no sign that they moved on to any other computer. A colleague had suggested the attack spread across the network; the evidence did not support that.

**What I did:** I rebuilt the attack from seven log sources in Microsoft Sentinel using KQL. I proved what the attacker did, proved what they *failed* to do, showed how the stolen data left without any new network connection, and was explicit about what the logs could not show.

## Key Results

| | |
|---|---|
| **7** | log sources correlated (web access, web errors, network capture, process, audit, system, authentication) |
| **62** | attacker commands traced through the webshell |
| **8,005** | monitoring records written *after* the attacker tried to stop monitoring, proving the attempt failed |
| **4,004 bytes** | webshell reply at the exact second the stolen settings file was encoded, against 196 to 351 bytes for normal replies |
| **0** | signs of lateral movement, validated with a control so the empty result could be trusted |
| **14** | MITRE ATT&CK techniques mapped |

**Classification:** Confirmed compromise of one web server, with credential theft and data exfiltration. Contained to a single host.

## Skills Demonstrated

`Microsoft Sentinel` · `KQL` · `Threat Hunting` · `Incident Response` · `Linux` · `Web Application Attacks` · `Sysmon for Linux` · `auditd` · `Zeek` · `MITRE ATT&CK`

- Correlating one attacker across seven log tables, including tables with different column names and clock offsets
- Decoding the attacker's hidden commands (two layers: Base64, then ROT13)
- Proving *negative* findings: monitoring was not disabled, no root access, no lateral movement
- Measuring data theft from response sizes when the logs do not record content
- Separating what the evidence proves from what it only suggests

---

## The Environment

```mermaid
flowchart LR
    A["External host<br/>192.168.1.100<br/>attacker"]
    subgraph H["Hartwell network (192.168.1.0/24)"]
        W["debian13<br/>192.168.1.120<br/>WordPress, Apache, PHP<br/>MySQL on 127.0.0.1"]
        S["Staff admin machines<br/>192.168.1.50 / .80<br/>SSH, business hours"]
    end
    A -->|"HTTP: scan, exploit,<br/>webshell commands"| W
    S -->|SSH| W
    classDef target stroke:#d9534f,stroke-width:3px;
    class W target;
```

*One server, `debian13`, runs the public website and its database. It is monitored by Sysmon for Linux (programs started), auditd (system activity) and a Splunk forwarder (log shipping). The web server runs as the low-privilege account `www-data`, which should never start a command shell.*

---

## How the Attack Worked

| Step | Time (UTC) | What happened |
|---|---|---|
| 1. Reconnaissance | earlier | Nmap scans the website: 1,419 requests from one external address |
| 2. Initial access | 04:34 | Fake file uploads trigger the PHP bug; `health-check.php` goes from "not found" to working in 11 seconds |
| 3. Execution | 04:36 onward | Commands arrive in a hidden web header and run as `www-data` |
| 4. Discovery | 12:22 to 12:25 | The attacker maps the network and checks for 9 security tools, finding 3 |
| 5. Credential theft | 12:24 | Database password read from `wp-config.php`; website accounts and password hashes read from the database |
| 6. Defense evasion (failed) | 12:26 and 14:13 to 14:14 | Attempts to stop Sysmon, auditd and the Splunk forwarder |
| 7. Persistence | 12:25 and 14:15 to 14:16 | A hidden program in memory-backed storage plus a scheduled task every 5 minutes |
| 8. Exfiltration | 14:14 to 14:15 | Settings file and user table encoded and returned in webshell replies |

*Times come from the process log (Sysmon) and web access log, which agree with each other. Two other tables run on different clocks; see [What the Evidence Can't Show](#what-the-evidence-cant-show).*

---

## Investigation Detail

*Each step shows the plain-English finding first. Click "Show query and results" for the KQL and the data behind it.*

### 1. Finding the scanner

One external address, `192.168.1.100`, sent **1,419** requests. Its tool identified itself as the **Nmap Scripting Engine** on 93 of them. A tool's self-reported name (its "User-Agent") is a claim, not proof, but the pattern of probing for sensitive pages matched a scanner.

<details>
<summary>Show query and results</summary>

```kql
HartwellApache_CL
| where OriginalTime between (datetime("2026-10-23 04:00") .. datetime("2026-10-23 16:00"))
| summarize count() by SourceIP
| sort by count_ desc
```

| SourceIP | Requests | Meaning |
|---|---|---|
| 192.168.1.100 | 1,419 | The only external scanning source |
| 192.168.1.120 | | The server itself, not a visitor |
| ::1 | 48 | The server's own loopback address |

</details>

### 2. How the attacker got in

PHP logged the same three session warnings 25 times, all at "Request Startup", before any website code ran. That led to PHP's `session.upload_progress` feature, which only activates for file uploads. The network capture confirmed it: the attacker sent **8 file-upload style requests** (`multipart/form-data`), three of them carrying the tell-tale marker `----0x4148php2shell`. Eleven seconds after the first request for `health-check.php` returned "not found", the same request returned "OK": the webshell now existed.

![Attacker requests by method and content type](screenshots/04-s2q2-method-content-type.png)

<details>
<summary>Show query and results</summary>

```kql
HartwellApache_CL
| where OriginalTime between (datetime("2026-10-23 04:00") .. datetime("2026-10-23 16:00"))
| where SourceIP == "192.168.1.100"
| where URI has "health-check.php"
| summarize count(), min(OriginalTime), max(OriginalTime) by Method, StatusCode
```

| Method | Status | Count | First | Last |
|---|---|---|---|---|
| GET | 404 (not found) | 1 | 04:34:23 | 04:34:23 |
| GET | 200 (OK) | 109 | 04:34:34 | 15:07:18 |
| POST | 200 (OK) | 6 | 04:36:45 | 04:37:19 |
| GET | 500 (error) | 8 | 12:22:04 | 14:19:26 |

</details>

### 3. The hidden control channel

The webshell ignored normal requests (it replied `{"status":"healthy"}`) and only obeyed commands placed in a custom header, `X-HMG-Debug`, named to look like a harmless company debugging setting. The standard web access log does not record custom headers, so this channel was only visible in the network capture (Zeek). The commands were disguised in two layers: Base64, then ROT13 (each letter shifted 13 places).

![Decoding the hidden header in two layers](screenshots/09-s3q3-base64-layer-removed.png)

<details>
<summary>Show query and results</summary>

```kql
HartwellHTTPEnriched_CL
| where OriginalTime between (datetime("2026-10-23 04:00") .. datetime("2026-10-23 16:00"))
| where id_orig_h == "192.168.1.100"
| where isnotempty(x_hmg_debug_raw)
| extend Layer1 = base64_decode_tostring(x_hmg_debug_raw)
| project OriginalTime, x_hmg_debug_raw, Layer1, x_hmg_debug_decoded
| sort by OriginalTime asc
| take 5
```

| Header value (sent) | After removing Base64 | After reversing ROT13 |
|---|---|---|
| `ZmxmZ3J6KCJ2cSIpOw==` | `flfgrz("vq");` | `system("id");` |
| `ZmxmZ3J6KCdqdWJuenYnKTs=` | `flfgrz('jubnzv');` | `system('whoami');` |

</details>

### 4. Which account the attacker controlled

Apache started **62** programs as `www-data` (the attacker's commands) and **6** as `root`. Rather than ignore the root rows, I checked each one: all six were Apache's own log handling (`logger`, `tee`, and a backup script) at 15:08 to 15:09. The attacker never ran a command as root.

<details>
<summary>Show query and results</summary>

```kql
HartwellSysmon_CL
| where OriginalTime between (datetime("2026-10-23 04:00") .. datetime("2026-10-23 16:00"))
| where RuleName == "ProcessCreate"
| where ParentImage has "apache2"
| summarize count() by User, ParentImage
```

| User | Started by | Programs |
|---|---|---|
| www-data | /usr/sbin/apache2 | 62 |
| root | /usr/sbin/apache2 | 6 (all Apache logging, checked individually) |

</details>

### 5. Looking around: network and security tools

The attacker listed the server's network addresses (`ip addr`), nearby computers (`ip neigh`) and listening services (`ss`), which revealed the database on port 3306. They then searched for **9** security products by name and found **3**: Sysmon, auditd and Splunk.

![Security tool discovery and stop attempts](screenshots/12-s4q2-monitoring-checks.png)

### 6. Stealing the credentials

WordPress keeps its database password in plain text in `wp-config.php`, because it needs the password every time a page loads. The attacker searched that file for database settings at 12:24:23, then logged in to the database **5 seconds later** with the password it contained. Across 7 database commands they read the user table, including the `user_pass` column of password hashes.

![Database commands against the wp_users table](screenshots/14-s5q2-database-dump.png)

<details>
<summary>Show query and results</summary>

```kql
HartwellSysmon_CL
| where OriginalTime between (datetime("2026-10-23 04:00") .. datetime("2026-10-23 16:00"))
| where RuleName == "ProcessCreate"
| where User == "www-data"
| where Image has "dash"
| where CommandLine contains "SELECT"
| project OriginalTime, CommandLine
| sort by OriginalTime asc
```

| Time | Request |
|---|---|
| 12:24:28 | Login names, emails, account creation dates |
| 12:24:33 | Login names and **password hashes** |
| 14:03:31, 14:03:42 | Same two requests without a password (then repeated with it, suggesting these failed) |
| 14:09:06, 14:09:16 | Same two requests with the password |
| 14:15:15 | **Every column**, converted to Base64 |

The database password appears in the logs because it was typed on the command line. It is simulated and shown here as evidence.

</details>

### 7. The monitoring that held

The attacker tried to stop Sysmon, auditd and the Splunk forwarder four times. Every attempt ran as `www-data`, which does not have permission to stop system services. The logs prove the result: Sysmon wrote **8,005 more records** after the last attempt, through the end of the window, and auditd kept writing records in every hour, including after the attempt to delete its rules.

![Sysmon records after the last stop attempt](screenshots/16-s6q2-sysmon-after-stop.png)

<details>
<summary>Show query and results</summary>

```kql
HartwellSysmon_CL
| where OriginalTime between (datetime("2026-10-23 14:14:08") .. datetime("2026-10-23 16:00"))
| summarize count(), min(OriginalTime), max(OriginalTime) by RuleName
```

| Service | Evidence after the attempts |
|---|---|
| Sysmon | 8,005 records (537 programs started, 772 network connections, 23 files created, 6,673 other), last at 15:59:55 |
| auditd | 306 / 869 / 199 / 1,252 / 1,499 records in the hours 11:00 to 15:00, never silent |
| Splunk forwarder | Its programs active 14:19:59 to 14:22:00 (a short window, so weaker evidence) |

</details>

### 8. Staying in: the scheduled back door

The attacker downloaded a program into `/dev/shm/.cache-helper`, started it in the background, and added a **cron job** (a scheduled task) to run it every 5 minutes. The location is deliberate: `/dev/shm` is normally kept in memory rather than on disk, so a disk copy taken for forensics would not contain it, and a restart wipes it. The leading dot hides the file from a normal directory listing.

![Implant download, launch and cron job](screenshots/21-s7q2-implant-commands.png)

### 9. How the data left

There was no separate transfer. The attacker converted the settings file and the user table to Base64 on the server, and the webshell simply returned that text as its reply. The web access log does not record reply content, but it does record reply size: the two replies at the exact seconds of the encoding commands were **4,004** and **1,240** bytes, against **196 to 351** bytes for every other reply in the same two minutes.

![Webshell reply sizes around the encoding commands](screenshots/22-s8q1-webshell-response-sizes.png)

<details>
<summary>Show query and results</summary>

```kql
HartwellApache_CL
| where OriginalTime between (datetime("2026-10-23 14:14:00") .. datetime("2026-10-23 14:16:00"))
| where SourceIP == "192.168.1.100"
| where URI has "health-check.php"
| project OriginalTime, Method, StatusCode, ResponseSize
| sort by OriginalTime asc
```

| Time | Bytes returned | Command at that second |
|---|---|---|
| 14:14:01 | 333 | Stop Sysmon |
| 14:14:07 | 351 | Stop Splunk forwarder |
| 14:14:14 | 218 | Check service status |
| **14:14:39** | **4,004** | **Encode wp-config.php** |
| **14:15:15** | **1,240** | **Encode the user table** |
| 14:15:49 | 293 | Replace the implant |
| 14:16:00 | 196 | Install the cron job |

</details>

### 10. Testing the lateral movement claim

I searched every program the attacker's account started for 9 remote-access and file-transfer tools (`ssh`, `scp`, `sftp`, `rsync`, `nc`, `ncat`, `netcat`, `socat`, `telnet`) and searched every command for another address on the internal network. **None appeared.** An empty result can simply mean a broken query, so each search included a known positive as a control (`curl` and `127.0.0.1`, which the attacker did use). Both controls appeared, so the empty result is real.

![Lateral movement tool check with curl as a control](screenshots/23-s8q2-lateral-tools-check.png)

<details>
<summary>Show query and results</summary>

```kql
HartwellSysmon_CL
| where OriginalTime between (datetime("2026-10-23 04:00") .. datetime("2026-10-23 16:00"))
| where RuleName == "ProcessCreate"
| where User == "www-data"
| where Image has_any ("ssh", "scp", "sftp", "rsync", "nc", "ncat", "netcat", "socat", "telnet", "curl")
| summarize count(), min(OriginalTime), max(OriginalTime) by Image
```

| Program | Count | Meaning |
|---|---|---|
| /usr/bin/curl | 1 (12:25:23) | The control: the implant download, from the server's own address |
| Any remote-access tool | 0 | No lateral movement tools used |

The attacker did look for neighbours (`ip neigh`) and SSH keys, but never used either result to reach another machine.

</details>

---

## What the Evidence Can't Show

The process log records which commands ran, not what they printed, and the web log records reply sizes, not contents. So the stolen hashes and file contents were never seen directly; the theft is supported by matching times and reply sizes. Whether the scheduled back door ever actually ran, and why the implant was later replaced with a copy of a harmless system program, were not established. The web error log and network capture use clocks that do not match the other sources, so exact times in this write-up come only from the process and access logs, which agree.

---

## Recommendations

1. **Contain:** isolate `debian13` from the network but keep it powered on, and capture its memory first, because the implant lives in memory-backed storage and is lost on restart.
2. **Remove the attacker's access:** delete `health-check.php`, the `www-data` cron entries and `/dev/shm/.cache-helper` after evidence is preserved.
3. **Reset credentials:** change the database password, replace the WordPress secret keys, and reset every website user's password, since the hashes may have left the server.
4. **Fix the way in:** disable PHP session upload progress (the documented mitigation) and apply PHP security updates.
5. **Detect it next time:** alert when the web server account starts a command shell, and when anyone runs `systemctl stop` against monitoring services.

<details>
<summary>Show detection queries (KQL)</summary>

**The web server account starting a command shell:**

```kql
HartwellSysmon_CL
| where RuleName == "ProcessCreate"
| where User == "www-data"
| where Image has_any ("dash", "bash")
| project OriginalTime, ParentImage, Image, CommandLine
```

**Attempts to stop security monitoring:**

```kql
HartwellSysmon_CL
| where RuleName == "ProcessCreate"
| where CommandLine has "systemctl" and CommandLine has "stop"
| where CommandLine has_any ("sysmon", "auditd", "Splunk")
| project OriginalTime, User, CommandLine
```

</details>

<details>
<summary>Show indicators of compromise</summary>

| Indicator | Type | Action |
|---|---|---|
| `192.168.1.100` | IP address | Scanner and webshell operator, block |
| `/var/www/html/health-check.php` | File | Webshell, preserve then remove |
| `X-HMG-Debug` | HTTP header | Webshell command channel, alert on it |
| `----0x4148php2shell` | Upload boundary | Exploit marker, alert on it |
| `/dev/shm/.cache-helper` | File | Implant, preserve then remove |
| `*/5 * * * * /dev/shm/.cache-helper` | Cron entry (www-data) | Persistence, remove |
| `wpuser` | Database account | Password exposed, rotate |

</details>

<details>
<summary>Show MITRE ATT&CK mapping</summary>

| Stage | Technique |
|---|---|
| Reconnaissance | T1595, Active Scanning · T1595.002, Vulnerability Scanning |
| Initial Access | T1190, Exploit Public-Facing Application |
| Persistence | T1505.003, Web Shell · T1053.003, Scheduled Task/Job: Cron |
| Execution | T1059.004, Command and Scripting Interpreter: Unix Shell |
| Defense Evasion | T1027, Obfuscated Files or Information · T1562.001, Impair Defenses: Disable or Modify Tools (attempted, failed) · T1036.005, Masquerading: Match Legitimate Name or Location |
| Discovery | T1016, System Network Configuration Discovery · T1518.001, Security Software Discovery |
| Credential Access | T1552.001, Unsecured Credentials: Credentials In Files · T1555, Credentials from Password Stores |
| Exfiltration | T1041, Exfiltration Over C2 Channel |
| Lateral Movement | T1021, Remote Services: **ruled out** |

</details>

---

## Key Takeaways

- **Trying is not succeeding.** The attacker ran commands to stop monitoring, but the logs that kept arriving afterward proved those commands failed.
- **An empty result needs a control.** "No lateral movement" only counts because the same query found the one tool the attacker did use.
- **When content is missing, measure something else.** Reply sizes proved the data theft even though the logs never stored the data.
- **Low privilege limits damage.** Running the website as a restricted account stopped the attacker from disabling monitoring or reaching system passwords.
- **Separate proof from inference.** Every finding in this write-up says which it is.

## Evidence

All 24 screenshots are in [`screenshots/`](screenshots/), numbered in investigation order. The [full report](report/PHP2Shell-Hartwell-Breach-Investigation-Report.pdf) includes the complete findings table, timeline and evidence limits.

## References

- [MITRE ATT&CK](https://attack.mitre.org/)
- [PHP manual: Session Upload Progress](https://www.php.net/manual/session.upload-progress.php)
