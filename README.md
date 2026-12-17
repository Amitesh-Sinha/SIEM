# SEMI
Wazuh SIEM lab for generating and detecting Mimikatz credential-theft telemetry: custom rules, decoders, Sysmon config, and sample alerts.
# Wazuh + Sysmon: Detecting Mimikatz (LSASS Credential Dumping)

A home-lab write-up showing how to detect Mimikatz accessing LSASS using **Sysmon** (sysmon-modular config) and **Wazuh**, and how to troubleshoot the case where Sysmon logs the activity but the Wazuh dashboard shows nothing.

![MITRE](https://img.shields.io/badge/MITRE-T1003.001-red)
![Wazuh](https://img.shields.io/badge/Wazuh-4.x-blue)
![Sysmon](https://img.shields.io/badge/Sysmon-15.3-green)
![Scope](https://img.shields.io/badge/scope-lab%20only-orange)

> **Disclaimer:** This project is for education and defensive research in an isolated lab. Run Mimikatz only on systems you own and are authorized to test. Never disable endpoint protection on production machines.

## Table of Contents

- [Summary](#summary)
- [Architecture](#architecture)
- [Lab Environment](#lab-environment)
- [Setup](#setup)
- [Detection Result](#detection-result)
- [Troubleshooting Journey](#troubleshooting-journey)
- [Dashboard Tips](#dashboard-tips)
- [Findings and Recommendations](#findings-and-recommendations)
- [Command Reference](#command-reference)
- [References](#references)

## Summary

| Item | Result |
|---|---|
| Technique | OS Credential Dumping: LSASS Memory (T1003.001) |
| Data source | Sysmon Event ID 10 (ProcessAccess) |
| Wazuh rule | **92900**, level **12** (default ruleset) |
| Custom rules needed | No |




## Architecture

```mermaid
flowchart LR
    A[Windows 10 VM<br/>Sysmon] -->|Microsoft-Windows-Sysmon/Operational| B[Wazuh Agent]
    B -->|eventchannel| C[Wazuh Manager<br/>decoders + rules]
    C -->|alerts.json| D[Filebeat]
    D --> E[Wazuh Indexer]
    E --> F[Wazuh Dashboard]
```

## Lab Environment

| Component | Detail |
|---|---|
| Endpoint | Windows 10 VM with Wazuh agent |
| Sysmon | v15.3 (schema 4.91) |
| Sysmon config | sysmon-modular `sysmonconfig.xml` |
| Manager | Wazuh on Linux, NTP synchronized |
| Test tool | `mimikatz.exe` |

## Setup

### 1. Forward the Sysmon channel (Windows agent)

In `C:\Program Files (x86)\ossec-agent\ossec.conf`:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Restart the agent:

```powershell
Restart-Service WazuhSvc
```

### 2. Apply the sysmon-modular configuration

Check your Sysmon version, then download the matching config from the [latest release](https://github.com/olafhartong/sysmon-modular/releases/latest):

```powershell
sysmon64 -c
Invoke-WebRequest -Uri "https://github.com/olafhartong/sysmon-modular/releases/latest/download/sysmonconfig.xml" -OutFile "$env:USERPROFILE\Downloads\sysmonconfig.xml"
sysmon64 -c "$env:USERPROFILE\Downloads\sysmonconfig.xml"
```

The unversioned file targets Sysmon 15.21. For older versions use the versioned file, for example `sysmonconfig-14.16.xml`.

### 3. Run the test (lab VM only)

From an elevated prompt, with real-time protection off or the test folder excluded:

```
privilege::debug
sekurlsa::logonpasswords
```

## Detection Result

| Field | Value |
|---|---|
| Rule ID | 92900 |
| Level | 12 |
| Description | Lsass process was accessed by mimikatz.exe with read permissions, possible credential dump |
| Groups | `sysmon`, `sysmon_eid10_detections`, `windows` |
| MITRE | T1003.001 (Credential Access, LSASS Memory) |
| Decoder | `windows_eventchannel` |

Key fields from the alert:

| Field | Value |
|---|---|
| `data.win.eventdata.sourceImage` | `C:\Users\l\Downloads\mimikatz.exe` |
| `data.win.eventdata.targetImage` | `C:\Windows\system32\lsass.exe` |
| `data.win.eventdata.grantedAccess` | `0x1010` |
| `data.win.eventdata.sourceUser` | `DESKTOP-9VPE986\l` |
| `data.win.eventdata.targetUser` | `NT AUTHORITY\SYSTEM` |
| `data.win.system.eventID` | `10` |

`0x1010` is `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ`, a typical access mask for credential dumping.

## Troubleshooting Journey

Follow these steps in order when Sysmon logs events locally but Wazuh shows nothing.

### Step 1: Are any Sysmon events reaching the manager?

On the manager, enable `<logall_json>yes</logall_json>` in `ossec.conf`, restart, then:

```bash
grep -c "Microsoft-Windows-Sysmon" /var/ossec/logs/archives/archives.json
```

A non-zero count means collection works.

### Step 2: Is the specific activity logged?

```bash
grep -i mimikatz /var/ossec/logs/archives/archives.json | grep -i eventchannel
```

A match with only `"location":"syscollector"` is a process inventory record, not a Sysmon event.

### Step 3: Which event IDs and source images appear?

```bash
grep "Microsoft-Windows-Sysmon" /var/ossec/logs/archives/archives.json | grep -o '"eventID":"[0-9]*"' | sort | uniq -c
grep '"eventID":"10"' /var/ossec/logs/archives/archives.json | grep -o '"sourceImage":"[^"]*"' | sort | uniq -c
```

If events 1 and 10 exist but none involve the tool, the Sysmon config is not capturing it. Review it with `sysmon64 -c`.

### Step 4: Fix the config, rerun, and verify the alert

```bash
grep -i mimikatz /var/ossec/logs/alerts/alerts.json | tail -1 | jq '.rule'
```

### Step 5: Check the dashboard

If the alert is in `alerts.json` but not visible, check the time range, filters, search syntax, and indexing (see below).

> **Note on `wazuh-logtest`:** pasting a raw Sysmon JSON event into logtest decodes it with the generic `json` decoder, so no Windows rule fires and Phase 3 is empty. Test with real traffic and `alerts.json` instead.

## Dashboard Tips

**Plain-text search fails.** A search for `mimikatz` returns nothing because the word only appears inside longer values such as a file path, and most alert fields are stored as exact-match keywords. Use wildcards or exact values:

```
*mimikatz*
rule.id: 92900
rule.groups: sysmon_eid10_detections
data.win.eventdata.sourceImage: *mimikatz*
data.win.eventdata.targetImage: *lsass.exe
```

**Which timestamp is used?** The dashboard filters and sorts by the **manager's** `timestamp`. The endpoint's own time is only stored in `data.win.system.systemTime` and `data.win.eventdata.utcTime`. The browser displays times in your local time zone.

**If the alert is in `alerts.json` but not the dashboard:**

```bash
systemctl status filebeat
filebeat test output
timedatectl status
```

## Findings and Recommendations

1. **Sysmon config was the root cause.** The original include-only configuration never logged Mimikatz. sysmon-modular includes LSASS access rules.
2. **No custom Wazuh rules were required.** Default rule 92900 covers this behavior.
3. **Endpoint clock drift.** The VM clock was about 8 hours ahead of the manager. This did not hide the alert, but it makes in-event timestamps misleading. Enable automatic time sync on endpoints.
4. **Not yet validated:** process-creation detection (Sysmon Event ID 1) and renamed-binary evasion. Test both.
5. **Tune for false positives.** Legitimate software can access LSASS. Add exclusions by source image only after review.
6. **Keep test tooling isolated** and remove any Defender exclusions after testing.

## Command Reference

| Where | Purpose | Command |
|---|---|---|
| Windows | Show Sysmon version and active rules | `sysmon64 -c` |
| Windows | Apply a new Sysmon config | `sysmon64 -c config.xml` |
| Windows | Check local Sysmon events | `Get-WinEvent -FilterHashtable @{LogName="Microsoft-Windows-Sysmon/Operational"; Id=1,10} -MaxEvents 200` |
| Manager | Confirm raw events arrive | `grep -i mimikatz /var/ossec/logs/archives/archives.json` |
| Manager | Confirm alert generated | `grep -i mimikatz /var/ossec/logs/alerts/alerts.json \| tail -1 \| jq '.rule'` |
| Manager | Check indexing pipeline | `filebeat test output` |
| Manager | Check clock sync | `timedatectl status` |

## References

- [sysmon-modular](https://github.com/olafhartong/sysmon-modular) by Olaf Hartong
- [Wazuh documentation](https://documentation.wazuh.com/)
- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [MITRE ATT&CK T1003.001](https://attack.mitre.org/techniques/T1003/001/)
