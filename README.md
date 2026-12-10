# Windows-Linux-Security-Controls

A home lab where I set up security controls on Windows and Linux, tested what they allow and block, and followed the resulting events into a Wazuh SIEM.

This is a learning project built in VirtualBox, not a production deployment. The goal was to understand how these controls behave and what they look like in the logs.

| Stage | Control | What I tested | Main evidence |
|---|---|---|---|
| 1 | AppLocker through Active Directory Group Policy | Audit Only mode and enforcement for a domain user | AppLocker events 8003 and 8004 |
| 2 | Windows Defender Firewall through Group Policy | Ping and TCP 8080 from Kali | Windows events 5152 and 5157, Wazuh alert |
| 3 | UFW, file permissions, custom Wazuh rule | TCP 443 and 8080 from Kali | `[UFW BLOCK]` logs, Wazuh rule 100003 |

## Project objectives

The lab follows one workflow in all three stages:

1. Configure a security control.
2. Apply the policy or restriction.
3. Try allowed and blocked activity.
4. Generate security events.
5. Collect and read the relevant logs.
6. Confirm the control worked by finding it in the monitoring data.

## Lab architecture

```mermaid
flowchart LR
    DC["DC01 (192.168.1.10)<br/>Active Directory + Group Policy"]
    WIN["Windows 10 workstation (192.168.1.102)<br/>AppLocker + Windows Defender Firewall<br/>Wazuh agent"]
    UBU["Ubuntu (192.168.1.100)<br/>Wazuh manager + dashboard<br/>UFW firewall"]
    KALI["Kali Linux (192.168.1.101)<br/>Test machine"]

    DC -->|"Group Policy: AppLocker, firewall"| WIN
    KALI -->|"ICMP and TCP 8080 tests"| WIN
    KALI -->|"TCP 443 and 8080 tests"| UBU
    WIN -->|"Security events via Wazuh agent"| UBU
```

- **DC01** manages the Windows domain and pushes security policy through Group Policy.
- **The Windows 10 workstation** is joined to the domain and receives those policies. It also runs a Wazuh agent that sends its Security events to the manager.
- **Ubuntu** hosts the Wazuh manager and dashboard, and also runs UFW. It is the manager itself, not an enrolled endpoint. Its local events show up in Discover under agent ID `000`.
- **Kali Linux** is the test machine. It sends the traffic that the Windows firewall and UFW are meant to allow or block.

pfSense was part of the wider lab network, but all the tests in this repo ran between VMs on the same subnet. That traffic did not pass through pfSense, so nothing here comes from pfSense inspection or logs.

## Lab environment and tools

| System | Role | IP address |
|---|---|---|
| DC01 | Windows Server domain controller, Active Directory, Group Policy | 192.168.1.10 |
| Ubuntu | Wazuh manager and dashboard, UFW host | 192.168.1.100 |
| Kali Linux | Security testing machine | 192.168.1.101 |
| Windows 10 (`DESKTOP-1VJALS9`) | Domain-joined workstation | 192.168.1.102 |

- Domain: `corp.local` (controller: `DC01.corp.local`)
- Test user: `CORP\mbrown`
- Virtualization: Oracle VirtualBox
- Windows tools: Active Directory Users and Computers, Group Policy Management, AppLocker, Event Viewer, Windows Defender Firewall with Advanced Security, PowerShell, `auditpol`
- Linux tools: UFW, `journalctl`, Netcat, `chmod`
- SIEM: Wazuh

## Project implementation

### Stage 1: Windows application control with Active Directory and AppLocker

Goal: control which applications a domain user can run, using one central policy instead of per-machine settings.

1. Created the OU structure in Active Directory, including `Security-Lab-Computers` under `Cybersecurity-Lab`.
2. Moved the Windows 10 workstation from the default Computers container into that OU.
3. Created Group Policy Objects for the AppLocker and related security settings, linked to the OU, with Authenticated Users in the security scope.
4. Set the Application Identity service (`AppIDSvc`) to start automatically, since AppLocker needs it.
5. Started with AppLocker in **Audit Only** mode so I could see what would be affected before blocking anything.
6. Added a custom deny rule (`GPO-Deny-Notepad-mbrown`) that stops `mbrown` from running `%WINDIR%\System32\notepad.exe`. The AppLocker default rules were left in place.
7. Set the executable rules to **Enforce rules** and tested again.
8. Checked that the policy reached the workstation with `gpresult /scope computer /r` and `Get-AppLockerPolicy -Effective -Xml`.

The same domain setup also pushed a Windows legal logon notice through Group Policy. That is an extra domain setting, not part of AppLocker.

### Stage 2: Windows Defender Firewall configuration and monitoring

Goal: control inbound traffic to the workstation, then see the blocked traffic in Windows logs and in Wazuh.

1. Created a firewall GPO (`GPO-Windows-Defender-Firewall`). The Domain, Private and Public profiles are on, with inbound connections blocked by default and outbound allowed.
2. Turned on logging for dropped packets and successful connections on the Domain profile (log file `pfirewall.log`, 4,096 KB limit).
3. Created two custom inbound rules on the Domain profile, both limited to Kali's address:

| Rule | Action | Protocol and port | Remote address |
|---|---|---|---|
| `LAB-Allow-ICMPv4-Echo-From-Kali` | Allow | ICMPv4 | 192.168.1.101 |
| `LAB-Block-TCP-8080-From-Kali` | Block | TCP 8080 | 192.168.1.101 |

4. Enabled auditing for Filtering Platform Packet Drop and Filtering Platform Connection (failure events), because the Windows Filtering Platform events only appear once that auditing is on.
5. Started a TCP listener on port 8080 so there was a real service to test against:

```powershell
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Any, 8080)
$listener.Start()
```

```powershell
auditpol /get /subcategory:"Filtering Platform Packet Drop"
auditpol /get /subcategory:"Filtering Platform Connection"
gpupdate /force
```

### Stage 3: Linux firewall and monitoring with UFW and Wazuh

Goal: apply a default-deny host firewall on Ubuntu, test it from Kali, and detect the blocked traffic in Wazuh with a rule of my own.

1. Configured UFW with incoming denied and outgoing allowed by default:

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from 192.168.1.0/24 to any port 443 proto tcp
sudo ufw allow from 192.168.1.102 to any port 1514 proto tcp
sudo ufw enable
sudo ufw status verbose
```

Port 443 is open to the lab subnet. Port 1514 is open only to the Windows 10 workstation, which is where the Wazuh agent connects from.

2. Restricted a test file with `chmod 600` and checked that another user could not read it.
3. Added a custom Wazuh rule to `local_rules.xml` so UFW block messages produce an alert:

```xml
<group name="local,syslog,sshd,">
  <rule id="100003" level="5">
    <match>UFW BLOCK</match>
    <description>Linux Firewall: UFW blocked incoming network traffic</description>
    <group>firewall,network_security,</group>
  </rule>
</group>
```

## Security testing and validation

### Stage 1: audit mode compared with enforcement

| Mode | What AppLocker does | Event you get |
|---|---|---|
| Audit Only | Lets the app run and logs what would have been blocked | 8003 (EXE/DLL), 8006 (MSI/Script) |
| Enforce rules | Blocks the app that matches a deny rule or has no allow rule | 8004 (EXE/DLL), 8007 (MSI/Script) |

| Event ID | Meaning | Captured in this lab |
|---|---|---|
| 8002 | EXE/DLL allowed to run | Yes (Microsoft Edge executable) |
| 8003 | EXE/DLL audited, would have been blocked under enforcement | Yes |
| 8004 | EXE/DLL blocked | Yes |
| 8005 | MSI/Script allowed to run | Yes (Firefox MSI installer) |
| 8006 | MSI/Script audited | Yes (test script) |
| 8007 | MSI/Script blocked | No, I did not test or capture this one |

What I observed as `mbrown`:

- In audit mode, `notepad.exe` and a `whoami.exe` from the Downloads folder both ran and logged 8003. The default rules only allow the Program Files and Windows folders (plus everything for administrators), so a program running from Downloads has no allow rule. That is why it showed up.
- A test script, `applocker-test.ps1`, run from Downloads logged 8006.
- In enforcement mode, Notepad showed the "This app has been blocked by your system administrator" message and logged 8004.
- Normal software kept running: Edge logged 8002 and the Firefox MSI installer logged 8005.
- Enforcement was applied to the executable rules. The script and installer rules were tested in audit mode only.
- The GPO kept its original name (`GPO-AppLocker-AuditOnly`) even when it was set to enforce executable rules.

### Stage 2: firewall rules and blocked traffic

From Kali:

```bash
ping -c 4 192.168.1.102
nc -vz -w 3 192.168.1.102 8080
```

- **ICMP:** The first ping failed with 100% packet loss, since inbound traffic was blocked by default. After the allow rule was applied with `gpupdate /force`, the ping got 4 of 4 replies.
- **TCP 8080:** Even with the listener running, `nc` timed out because of the block rule.
- **Events:** The workstation logged Event ID 5152 (a packet was blocked) and 5157 (a connection was blocked). Both show inbound TCP from 192.168.1.101 to 192.168.1.102 port 8080, with `powershell.exe` as the application, because it was running the listener.

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5152,5157; StartTime=(Get-Date).AddMinutes(-5)} -ErrorAction SilentlyContinue |
  Select-Object TimeCreated,Id,Message | Format-List
```

| Event ID | Description |
|---|---|
| 5152 | Windows Filtering Platform blocked a packet |
| 5157 | Windows Filtering Platform blocked a connection |

**Why this matters for an analyst:** these events give the source IP, destination IP, destination port, protocol, direction and the process involved. That is enough to ask useful questions. Who tried to connect? To what port? Was anything expected to be listening there? Many blocked attempts from one source across many ports could point to scanning, while one blocked attempt to a known port is often a misconfiguration.

### Stage 3: UFW, file permissions and detection

From Kali:

```bash
nc -vz -w 3 192.168.1.100 8080
nc -vz -w 3 192.168.1.100 443
```

- Port 443 reported `open`. Port 8080 timed out.
- On Ubuntu, the kernel log showed the blocked attempts (shortened here):

```
kernel: [UFW BLOCK] IN=enp0s3 OUT= ... SRC=192.168.1.101 DST=192.168.1.100 ... PROTO=TCP SPT=45508 DPT=8080 ... SYN
```

- Source and destination, protocol and destination port are all in the log line, the same fields an analyst reads in the Windows events.
- **File permissions:** after `chmod 600 ~/linux-security-lab/confidential.txt`, the file showed `-rw-------`. Running `sudo -u nobody cat` on it returned `Permission denied`. The `600` mode gives read and write to the owner only.

## SIEM monitoring and detection

| Source | How Wazuh sees it | What I looked at |
|---|---|---|
| Windows 10 | Wazuh agent (agent ID 004, name `Windows10`) | Threat Hunting and Discover, events 5152 and 5157 |
| Ubuntu | The manager's own local events (agent ID `000`) | Discover, `rule.id:100003` and `agent.id:000` |

**Windows.** The blocked-traffic events reached Wazuh and matched rule 60104, "Windows audit failure event" (level 5). The alert details in Discover show the event ID 5152, source address 192.168.1.101, destination address 192.168.1.102 and destination port 8080.

**Linux.** The UFW messages arrive from `journald` and my rule 100003 turns them into alerts with the description "Linux Firewall: UFW blocked incoming network traffic" at level 5. In Discover, `rule.id:100003` with `agent.id:000` returned 14 hits in the time range I used. I also ran the log line through Wazuh's rule test output (`wazuh-logtest`), which showed it decoded and matched to rule 100003 ("Alert to be generated").

| Item | Built-in or custom |
|---|---|
| AppLocker default rules | Built-in |
| `GPO-Deny-Notepad-mbrown` | Custom |
| `LAB-Allow-ICMPv4-Echo-From-Kali`, `LAB-Block-TCP-8080-From-Kali` | Custom |
| Wazuh rule 60104 (Windows audit failure event) | Built-in |
| Wazuh rule 100003 (UFW block) | Custom |

## Key findings and learning outcomes

- Audit Only mode is a safe way to see what a policy would affect. An 8003 event is a warning of what enforcement would do, and an 8004 event is the actual block.
- AppLocker's default rules only trust Program Files and the Windows folder, so programs run from user folders like Downloads stand out quickly.
- With inbound traffic blocked by default, every allowed service needs a rule. Scoping a rule to one source address (Kali) keeps it narrow.
- Windows only writes the 5152 and 5157 events once Filtering Platform auditing is turned on.
- The same kind of event looks different on each OS. Windows gives structured Event IDs, while Linux gives a kernel log line that needs a rule to become an alert. The useful fields are the same.
- A custom Wazuh rule can be very small. Mine matches the text `UFW BLOCK`, which works for this test but is broad. It does not tell blocked ports apart.

## Skills demonstrated

- Active Directory: OUs, moving computers, Group Policy creation, linking and scope
- AppLocker rules, audit mode, enforcement and event review
- Windows Defender Firewall: profiles, custom inbound rules, logging
- Windows Filtering Platform auditing and event analysis (5152, 5157)
- UFW configuration, Linux file permissions, `journalctl` log reading
- Wazuh: Discover queries, reading alerts, writing and testing a custom rule
- Testing controls with ping and Netcat, and confirming results in logs

## Repository structure

```
Windows-Linux-Security-Controls/
├── 01-Windows-Application-Control/
│   └── Screenshots/
├── 02-Windows-Firewall-Monitoring/
│   └── Screenshots/
├── 03-Linux-Firewall-Monitoring/
│   └── Screenshots/
└── README.md
```

| Section | Screenshots |
|---|---:|
| Windows Application Control | 15 |
| Windows Firewall Monitoring | 14 |
| Linux Firewall Monitoring | 8 |
| Total | 37 |

## Screenshots and evidence

Eight representative screenshots are shown below. The full sets are in each stage's folder:
[Stage 1](01-Windows-Application-Control/Screenshots) | [Stage 2](02-Windows-Firewall-Monitoring/Screenshots) | [Stage 3](03-Linux-Firewall-Monitoring/Screenshots)

**Stage 1: AppLocker**

![AppLocker deny rule for Notepad](01-Windows-Application-Control/Screenshots/04-applocker-deny-rule.png)

*The custom deny rule for `mbrown`, next to the default allow rules.*

![Application blocked message](01-Windows-Application-Control/Screenshots/05-application-blocked.png)

*Notepad blocked after enforcement was turned on.*

![AppLocker event 8004](01-Windows-Application-Control/Screenshots/06-applocker-enforcement-event-8004.png)

*Event 8004 recording the block.*

**Stage 2: Windows Firewall**

![Windows Firewall custom rules](02-Windows-Firewall-Monitoring/Screenshots/03-Allow-ICMPv4-From-Kali.png)

*The two custom inbound rules, scoped to Kali's address.*

![TCP 8080 blocked from Kali](02-Windows-Firewall-Monitoring/Screenshots/14-Windows-Kali-TCP8080-Blocked.png)

*Kali's connection to port 8080 timing out, with the matching 5152 events on Windows.*

![Wazuh event 5152](02-Windows-Firewall-Monitoring/Screenshots/13-Wazuh-Event-5152-TCP8080.png)

*The same event in Wazuh, with the addresses and event ID highlighted.*

**Stage 3: Linux**

![UFW rules on Ubuntu](03-Linux-Firewall-Monitoring/Screenshots/01-Ubuntu-UFW-Firewall-Rules.png)

*UFW default policy and the two allow rules.*

![Wazuh alert for UFW block](03-Linux-Firewall-Monitoring/Screenshots/06-Wazuh-Linux-UFW-Alert-Details.png)

*Alert from rule 100003 in Wazuh Discover.*

## Limitations and scope

- This is a small, isolated lab with one workstation and one test user. It is not a production setup.
- All test traffic stayed inside one subnet, so pfSense was not part of the test path.
- AppLocker enforcement was applied to executable rules only. I did not capture an 8007 event for scripts or installers.
- The Windows 10 events reach Wazuh through an agent. Ubuntu is the Wazuh manager, so its events come from the manager's local log collection rather than an enrolled agent.
- Rule 100003 is a plain text match. It has no tuning, no port-level logic and no correlation.
- I tested a few ports and protocols from one machine. This is not a full firewall test.
- The project covers detection of blocked traffic only. It does not cover alert response or investigation workflows.

## Disclaimer

Everything here was done in my own isolated virtual lab for learning. The IP addresses, hostnames and accounts are lab values. The configurations are examples of what I tested and should not be copied into a production environment without review.
