# SuddenNetworkSlowdownThreatHunt
The server team has noticed a significant network performance degradation on some of their older devices attached to the network in the 10.0.0.0/16 network. After ruling out external DDoS attacks, the security team suspects something might be going on internally.
Timeline Summary and Findings:
Multiple targets were found failing connections against 10.0.0.5, with the most failed connections coming from “salehsalehvm” and “awl4114awl-mde”

![image alt](https://github.com/awalla23/SuddenNetworkSlowdownThreatHunt/blob/6a761be7beb699a8eb820023c7781178f09a0f14/Screenshot%202025-10-30%20120020.png)
___

After observing failed connection requests from our suspected hosts (10.0.0.30, 10.0.0.145) in chronological order, I noticed a port scan was taking place due to the sequential order of the ports. There were several port scans being conducted, seemingly at random intervals.



DeviceNetworkEvents
| where ActionType == "ConnectionFailed"
| where LocalIP == IPInQuestion
| summarize FailedConnectionsAttempts = count() by DeviceName, ActionType, LocalIP
| order by FailedConnectionsAttempts desc


___


We pivoted to the DeviceProcessEvents table to see if we could see anything that was suspicious around the time the port scan started. We noticed a PowerShell script named “portscan.ps1” launch at 2025-10-23T16:37:11.7288323Z


let VMName = "awl4114awl-mde";
let specificTime = datetime(2025-10-23T16:37:46.0512736Z);
DeviceProcessEvents
| where Timestamp between ((specificTime - 10m) .. (specificTime + 10m))
| where DeviceName == VMName
| order by Timestamp desc
| project Timestamp, FileName, InitiatingProcessCommandLine


___


I logged into the suspect computer and observed the PowerShell script that was used to conduct the port scan.

![image alt](https://github.com/awalla23/SuddenNetworkSlowdownThreatHunt/blob/e0b47acd864f25a6e79eb3659d2502d87e4b1b65/Screenshot%202025-10-30%20122827.png)



___


We observed that the port scan script was launched by the “SYSTEM” account, this is not expected behavior and is not something that was set up by the admins, so I isolated the device and ran a malware scan.


___


The malware scan produced no results, so out of caution we kept the device isolated and put in a ticket to have it reimaged/rebuilt.


___


MITRE ATT&CK Framework Related TTPs:


T1059.001 – Command and Scripting Interpreter: PowerShell — Tactic: Execution (TA0002)


T1046 – Network Service Scanning — Tactic: Discovery (TA0007)


T1548.002 – Bypass User Account Control (UAC) — Tactic: Privilege Escalation (TA0004)


T1036 – Masquerading — Tactic: Defense Evasion (TA0005)
