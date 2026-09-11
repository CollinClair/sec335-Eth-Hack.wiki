For Task 1, I read through both the ACSC advisory and the NSA and CISA joint guidance on living off the land techniques, both of which document how the Volt Typhoon threat group, a PRC state sponsored actor, used built in Windows binaries instead of custom malware to compromise and maintain access inside US critical infrastructure networks. My job was to go through both advisories and pull out every native Windows tool referenced as being abused, then record for each one its full path, its legitimate intended function, how the actor specifically used it to abuse that function, and the matching MITRE ATT&CK technique or sub technique ID. I was required to document at least twelve distinct binaries and to prioritize the ones that showed up in both advisories, since those represent the most consistently abused tools across separate incident response efforts. The end result had to be submitted as a table with four columns, Binary, Legitimate Purpose, Abuse Method, and MITRE ATT&CK ID, with each entry grounded in a quote or paraphrase from the actual advisory text rather than general knowledge about the tool. This task also set up the rest of the assignment, since the binaries I catalogued here are the pool I'll be choosing from when I move into actually executing discovery and evasion techniques on my Windows 10 VM in Tasks 2 and 3.

| Binary | Legitimate Purpose | Abuse Method | MITRE ATT&CK ID |
|---|---|---|---|
| certutil.exe | Manages certificates and CA data on Windows | The advisory groups this in with the built-in discovery/collection tools. In practice it's a favorite for encoding or downloading files since it's Microsoft-signed and most AV won't blink at it. | T1105 |
| dnscmd.exe | Manages DNS records and zones on a Windows DNS server | I saw the actor run `dnscmd . /enumrecords /zone` and `/enumzones` just to map out what DNS infrastructure existed internally, before moving anywhere else. | T1018 |
| ldifde.exe | Exports/imports AD data in LDAP format | Ran as `ldifde.exe -f c:\windows\temp\filename.txt -p subtree`, dumping the whole directory subtree to a flat text file they could read offline later. | T1087.002 |
| makecab.exe | Compresses files into cabinet archives | Nothing fancy here, it's just how they compressed staged data before moving it off the box, smaller footprint, less obvious than a zip tool. | T1560.001 |
| net.exe | User/group/share management from the CLI | `net localgroup administrators`, `net group /dom`, `net group "Domain Admins" /dom`, all straightforward enumeration of who has the keys before deciding who to target. | T1069.002 |
| netsh.exe | Configures interfaces, firewall, routing | Sets up a port proxy rule (`netsh interface portproxy add v4tov4`), basically a backdoor that skips the firewall entirely since it forwards traffic at the OS level. | T1090 |
| nltest.exe | Diagnoses DC and domain trust issues | Used for mapping domain trusts, gives an attacker a picture of which domains they could pivot into from wherever they're sitting. | T1482 |
| ntdsutil.exe | Maintains the AD database | The big one. `ntdsutil "activate instance ntds" ifm "create full <path>"` pulls a full copy of ntds.dit plus the SYSTEM hive off a shadow copy, meaning every password hash in the domain, for offline cracking. | T1003.003 |
| PowerShell.exe | Built-in scripting/automation shell | `Get-EventLog security -instanceid 4624` checks who's successfully logged in and gives away how much logging is even happening on the box. | T1059.001 |
| reg.exe | Reads/writes the registry from the CLI | `reg save hklm\sam ss.dat` and `reg save hklm\system sy.dat`, dumps SAM and SYSTEM locally so the hashes can be pulled out later. | T1003.002 |
| systeminfo.exe | Displays local machine configuration | Grabs OS build, patch level, hardware specs, standard first-look recon before deciding what exploits might even apply. | T1082 |
| tasklist.exe | Lists running processes | Checks what's running, including any AV or EDR process names, before deciding what they can get away with. | T1057 |
| wevtutil.exe | Queries/exports/clears event logs | `wevtutil qe security` pulls specific event IDs like 4624 straight from the CLI, skips Event Viewer entirely and is quieter about it. | T1070.001 |
| wmic.exe | CLI for Windows Management Instrumentation | Pulled drive info directly, but also used to launch ntdsutil indirectly through `process call create`, so ntdsutil.exe itself never shows up running on its own. | T1007 |
| xcopy.exe | Copies files/directories | `xcopy C:\windows\temp\hp d:\`, just staging files somewhere else before exfil, nothing complicated. | T1570 |

## Questions to Answer

**Which LOLBin appears in both advisories?**
ntdsutil.exe. The ACSC advisory documents it directly, used to dump ntds.dit and the SYSTEM registry hive off a shadow copy for offline password cracking. The NSA/CISA joint guidance singles it out again specifically for detection guidance, which is the strongest signal that it's the binary both agencies consider worth flagging across separate publications.
**Why do state-sponsored actors prefer LOLBins over custom malware?**
Because they're already trusted. Every one of these binaries ships with Windows and is signed by Microsoft, so they don't trip application allowlisting and most AV/EDR products won't flag their execution the way they would a dropped third party exe. On top of that, custom malware can be reverse engineered, signatured, and burned after one detection, whereas a LOLBin command just looks like normal sysadmin activity unless a defender already knows exactly what pattern to hunt for. The ACSC advisory says this outright, that the technique lets the actor blend in with normal Windows system and network activities and limits what shows up in default logging.

**What is the "living off the land" naming convention based on?**
It's a survivalist term originally, using only what's already available in an environment rather than bringing in outside resources. Applied to this attack style, it means the actor never has to bring their own tools onto the box, everything they need to recon, escalate, and exfiltrate is already sitting there as a native Windows binary.

## Task 2: Discovery and Reconnaissance LOLBin Execution

For this task I selected eight LOLBins used for system discovery and reconnaissance based on the categories called out in the advisories, system information gathering, network configuration, user and group enumeration, process listing, domain trust exploration, and credential discovery. I ran each command on my Windows 10 VM, captured the output, and documented what that output specifically reveals to an attacker along with the matching MITRE ATT&CK technique. A few of these commands failed with domain-related errors since this VM isn't sitting on an actual domain controller, which the assignment notes upfront is expected and still worth documenting, since even a failed command tells an attacker something about the environment they're in.

### Command 1: systeminfo

**Command:** `systeminfo`

**Screenshot:** *<img width="694" height="452" alt="Screenshot 2026-09-11 102800" src="https://github.com/user-attachments/assets/92c3c561-7c11-477a-a6fe-f33781398238" />*

**What the Output Reveals to an Attacker:**
My output shows the hostname as DESKTOP-64LA2VE, running Windows 10 Enterprise LTSC build 17763, with the domain listed as WORKGROUP rather than joined to any Active Directory domain. That domain field matters most to an attacker, since it immediately tells them there's no domain controller to pivot toward from this host, ruling out a chunk of lateral movement options. The System Manufacturer and Model fields, QEMU and Standard PC i440FX + PIIX, along with the SeaBIOS version string, are also a giveaway that this is a virtual machine rather than physical hardware, which changes how an attacker might approach persistence since VM snapshots and resets are a factor. The Hotfix list showing six KBs installed gives a patch level an attacker could cross-reference against known CVEs for this build. The network card section shows a single NIC with DHCP enabled and an IP of 10.0.17.64, telling them what subnet they're sitting in for any further internal scanning.

**MITRE ATT&CK:** T1082 (System Information Discovery)

### Command 2: ipconfig /all

**Command:** `ipconfig /all`

**Screenshot:** *<img width="581" height="358" alt="Screenshot 2026-09-11 102913" src="https://github.com/user-attachments/assets/99339e1a-c0bd-490a-8e2d-1b3c1355dc2b" /*

**What the Output Reveals to an Attacker:**
This output actually contradicts what systeminfo showed. The DNS Suffix Search List and Connection-specific DNS Suffix both show cyber.local, meaning this box is domain joined after all, not sitting isolated on WORKGROUP the way it first appeared. That single field reopens the domain controller pivot path an attacker would have otherwise ruled out. The Physical Address BC-24-11-AA-A5-59 gives a MAC an attacker could use to fingerprint or spoof the host on the local segment. The DHCP Server and Default Gateway both sitting at 10.0.17.2 tell them where the network's central chokepoint is, worth targeting for a MITM position or ARP spoofing later. The Lease Obtained and Lease Expires dates also indirectly confirm how long this VM has been up and reachable on the network, useful for gauging whether it's a fresh build or an established host worth spending more time on.

**MITRE ATT&CK:** T1016 (System Network Configuration Discovery)

### Command 3: net localgroup administrators

**Command:** `net localgroup administrators`

**Screenshot:** *<img width="592" height="152" alt="Screenshot 2026-09-11 103511" src="https://github.com/user-attachments/assets/6776bf2c-0299-4353-965b-6c5d1c5fdeb5" />*

**What the Output Reveals to an Attacker:**
My output lists two members of the local Administrators group, Administrator and champuser. That second name is the important one, it tells an attacker that a standard-sounding user account, not just the built-in Administrator, already has full local admin rights on this box. If they manage to compromise champuser's credentials through phishing or password spraying, they get elevated access immediately without needing to chain a separate privilege escalation exploit. The Comment field confirming "complete and unrestricted access to the computer/domain" also underscores why this group is always the first thing checked, membership here is the shortest path to full control of the host.

**MITRE ATT&CK:** T1069.001 (Permission Groups Discovery: Local Groups)

### Command 4: net group /dom

**Command:** `net group /dom`

**Screenshot:** *<img width="500" height="84" alt="Screenshot 2026-09-11 104853" src="https://github.com/user-attachments/assets/2d22eba6-4ca8-4dcb-b5dc-a0b3564b70c5" />*

**What the Output Reveals to an Attacker:**
This one came back as an error, "System error 1355 has occurred. The specified domain either does not exist or could not be contacted," and the line above it shows the request was processed against domain WORKGROUP rather than cyber.local. That's actually a useful correction to what I noted after the ipconfig output. Having cyber.local as a DNS suffix doesn't necessarily mean the machine is domain joined for authentication purposes, it can just mean that suffix is being appended for name resolution while the machine account itself is still local, which lines up with systeminfo's original WORKGROUP result. For an attacker this error is still informative even though it failed, it confirms there's no reachable domain controller from this host's perspective, meaning any domain-account enumeration or Domain Admins targeting has to happen from a different foothold, not this box.

**MITRE ATT&CK:** T1069.002 (Permission Groups Discovery: Domain Groups)

### Command 5: tasklist /v

**Command:** `tasklist /v`

**Screenshot:** *<img width="717" height="587" alt="Screenshot 2026-09-11 105326" src="https://github.com/user-attachments/assets/db49bad7-5929-40be-8590-7ef5eff595a4" />*

**What the Output Reveals to an Attacker:**
The verbose flag adds the User Name column, which is the field an attacker actually cares about here, since it maps every running process back to the account context it's executing under. Most of the visible processes run as NT AUTHORITY\SYSTEM, which is expected for core Windows services like lsass.exe, services.exe, and svchost.exe, but it's worth checking since a SYSTEM-level process with a vulnerability would hand an attacker the highest privilege on the box without needing a separate escalation step. lsass.exe specifically stands out on this list, that's the process that holds credential material in memory, and knowing its PID here is the first step toward a credential dumping tool targeting it later. The Window Title column also shows dwm.exe is actively Running rather than just idling as a service, telling an attacker there's an active interactive desktop session rather than the box sitting headless, which changes how conspicuous certain actions might be to a logged-in user.

**MITRE ATT&CK:** T1057 (Process Discovery)

### Command 6: nltest /domain_trusts

**Command:** `nltest /domain_trusts`

**Screenshot:** *<img width="478" height="38" alt="Screenshot 2026-09-11 105731" src="https://github.com/user-attachments/assets/491c4f90-9afc-4a03-aba7-c2408ae11b4d" />*

**What the Output Reveals to an Attacker:**
This failed with "Status = 1722 0x6ba RPC_S_SERVER_UNAVAILABLE," which lines up with the domain error from command 4, there's no reachable domain controller for this host to query trust relationships against. For an attacker this is another confirming data point rather than a dead end, RPC being unreachable specifically points to either no DC existing on this network segment at all, or a firewall blocking RPC traffic outbound from this host. Either explanation is useful, it tells them domain trust mapping and cross-domain pivoting aren't viable from this particular foothold, so they'd need to either find a different compromised host closer to a DC, or focus their next steps on local privilege escalation and credential theft instead, since that's it also lines up with what tasklist's lsass.exe entry from command 5 sets up as the next logical target.

**MITRE ATT&CK:** T1482 (Domain Trust Discovery)

### Command 7: reg query hklm\software\OpenSSH

**Command:** `reg query hklm\software\OpenSSH`

**Screenshot:** *<img width="338" height="47" alt="Screenshot 2026-09-11 105859" src="https://github.com/user-attachments/assets/205f8b8c-e4cc-4085-8fa8-8fdb9ed50c44" />*

**What the Output Reveals to an Attacker:**
The query returns a single subkey, HKEY_LOCAL_MACHINE\SOFTWARE\OpenSSH\Agent, confirming OpenSSH is installed on this host with its agent service present in the registry. That matters to an attacker because the OpenSSH agent typically holds or manages private key material used for authentication to other systems, so its presence flags this box as a potential source of credentials that could unlock lateral movement to other hosts trusting those same keys. It also tells them there's a remote access path already configured here, meaning if they can get at the agent's cached keys or the user's known_hosts file, they inherit whatever trust relationships that key already has, without needing to brute force or phish their way into a fresh set of credentials.

**MITRE ATT&CK:** T1552.004 (Unsecured Credentials: Private Keys)

### Command 8: wmic service list brief

**Command:** `wmic service list brief`

**Screenshot:** *<img width="550" height="593" alt="Screenshot 2026-09-11 110044" src="https://github.com/user-attachments/assets/0f4125fa-7fe7-4083-b4a1-aa3a75679c6e" />*

**What the Output Reveals to an Attacker:**
This gives a full inventory of every service on the host along with its StartMode and current State, Running versus Stopped. An attacker scans this for two things. First, anything set to Auto and currently Running with a ProcessId attached, like BFE, BITS, or CryptSvc here, since those are active attack surface they could target directly. Second, and more useful for evasion, services that are Disabled or set to Manual and currently Stopped, since a security-relevant service sitting disabled, like AppXSvc or DsmSvc in this output, could mean a feature that would otherwise flag suspicious activity simply isn't running on this box. Cross-referencing this list against known security tooling service names is usually the first move, if an EDR or antivirus service isn't listed as Running here, that's effectively a green light for the attacker to operate more freely.

**MITRE ATT&CK:** T1007 (System Service Discovery)


## Questions to Answer

**Which binary revealed the most useful information for lateral movement?**
net localgroup administrators. Finding champuser sitting in the local Administrators group alongside the built-in Administrator account is the most directly actionable result out of the eight, since it hands an attacker a specific named account that already has full local control if they can compromise its credentials, no privilege escalation exploit required afterward.

**Which binary's output would be most suspicious to a defender?**
reg query hklm\software\OpenSSH is the one I'd flag hardest. Querying registry keys tied to a remote access agent isn't something a normal user or routine admin task does, so a defender watching command line logging would likely see this as a deliberate, targeted look for stored key material rather than generic system enumeration, which is a much narrower and more suspicious behavior pattern than something broad like systeminfo or tasklist.

**Why might a threat actor use wmic.exe instead of PowerShell for system queries?**
Mainly for logging visibility. PowerShell has fairly mature built-in logging, script block logging and module logging both capture a lot of detail by default on modern systems, while wmic activity is only captured if WMI Tracing is specifically enabled, which the advisory itself points out isn't the default. Running the same recon through wmic instead of PowerShell means the actor's queries are far less likely to show up in whatever logs a defender is actually reviewing.