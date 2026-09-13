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

## Task 3: Execution, Download, and Defense Evasion LOLBin Execution

For this task I selected LOLBins used for file download, code execution without writing to disk, and defense evasion, working from the same two advisories as Task 1. Before running anything I created a C:\temp folder to keep every test contained, and cleaned up the folder after each demo. My first attempt used certutil for the download demo, but that got blocked outright by Windows Defender's Attack Surface Reduction rules, a real and expected result given how well documented certutil-as-a-downloader is at this point, so I swapped that binary out rather than weaken the demo by disabling protections on the VM. My second attempt at mshta ran into repeated PowerShell quoting and line-wrap issues rather than a security block, so I swapped that one out too rather than keep fighting the console. For each binary I actually executed, I documented the exact command, a screenshot of my own output, an explanation of why the technique evades typical detection, and the matching MITRE ATT&CK technique ID.

### Command 1: bitsadmin.exe (download demo)

**Command:** `bitsadmin /transfer myDownloadJob /download /priority normal https://raw.githubusercontent.com/CollinClair/sec335-Eth-Hack/main/README.md C:\temp\bits_test.txt`

**Screenshot:** *<img width="966" height="140" alt="Screenshot 2026-09-13 102447" src="https://github.com/user-attachments/assets/cf1e4cee-02cd-49c0-a55a-34ba51a0a7f8" />*

**Why This Technique Evades Detection:**
BITS, Background Intelligent Transfer Service, is the same mechanism Windows Update itself uses to download files in the background, so traffic generated by bitsadmin blends into a category of activity most network monitoring tools are configured to allow by default. Unlike a browser download or a custom tool making an HTTP request, BITS jobs are throttled, resumable, and designed to run quietly in the background without a visible window, which means there's no obvious process a user would notice and no popped-up download bar to raise suspicion. My output shows the job completed at normal priority with a full acknowledgment, DOWNLOAD STATE ACKNOWLEDGED and Transfer complete, meaning the file reached C:\temp\bits_test.txt without the kind of prompt, warning, or AV flag a direct download tool typically would generate. Because BITS jobs also persist across reboots and can be queued to run later, an attacker can stage a download now and have it complete at an arbitrary point afterward, further separating the download event from whatever action triggered it.

**MITRE ATT&CK:** T1197 (BITS Jobs)

### Command 2: rundll32.exe

**Command:** `rundll32.exe shell32.dll,Control_RunDLL`

**Screenshot:** *<img width="973" height="744" alt="Screenshot 2026-09-13 103216" src="https://github.com/user-attachments/assets/556de6a0-1558-4496-9e71-f812634230d1" />*

**Why This Technique Evades Detection:
rundll32.exe's entire legitimate purpose is calling exported functions out of DLL files, so any process monitoring tool sees exactly what it expects to see, a signed Microsoft binary calling a function in another signed Microsoft DLL. In this demo I called Control_RunDLL out of shell32.dll, which opened the Control Panel, a completely benign result, but the same mechanism lets an attacker point rundll32 at a malicious DLL's exported function instead, with no separate executable ever touching disk and no process name other than rundll32.exe showing up in a process list. Because that process name is common and constantly running for legitimate reasons across a normal Windows environment, defenders can't just alert on "rundll32 executed" without massive false positive noise, they have to dig into which DLL and which specific exported function was called, information that's easy to overlook in a busy environment or not logged in detail at all by default.



**MITRE ATT&CK:** T1218.011 (System Binary Proxy Execution: Rundll32)


### Command 3: msbuild.exe

**Command:** `& "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe" "C:\temp\test.csproj" /t:Test`

**Screenshot:** *<img width="960" height="338" alt="Screenshot 2026-09-13 103952" src="https://github.com/user-attachments/assets/bcaeeba3-42bb-442b-8a36-4cc41c2eff28" />*

**Why This Technique Evades Detection:**
MSBuild.exe is a signed Microsoft binary that ships as part of the .NET Framework, present on huge numbers of enterprise machines whether or not the user ever touches Visual Studio, since plenty of software silently depends on it. Because its entire job is compiling and building projects, a defender watching process execution sees a completely mundane, expected event, a build tool building a project file, rather than a script interpreter or unrecognized executable running code. My demo used the Exec task inside the project XML to run a simple shell command, but the same task can just as easily run a full command chain, and MSBuild also supports fully inline C# code compiled and executed as part of the build itself, meaning the actual malicious logic never needs to exist as a separate script or binary anywhere on disk, it's baked directly into what looks like an ordinary project file. That's what makes it a favorite for defense evasion, application allowlisting policies that block script interpreters like PowerShell or cscript often don't think to block MSBuild, since it's categorized as a build tool rather than a scripting engine, even though it can achieve the exact same result.

**MITRE ATT&CK:** T1127.001 (Trusted Developer Utilities Proxy Execution: MSBuild)


### Command 4: forfiles.exe

**Command:** `forfiles /p C:\Windows\System32 /m notepad.exe /c "cmd /c echo LOLBin test successful > C:\temp\forfiles_test.txt"`

**Screenshot:** *<img width="952" height="110" alt="Screenshot 2026-09-13 104233" src="https://github.com/user-attachments/assets/e6ce0cfb-483a-483a-9172-cd5bc703e409" />*

**Why This Technique Evades Detection:**
forfiles.exe's ordinary purpose is batch processing files that match a search pattern, so seeing it run against a system directory like this looks like a routine file management task rather than code execution. The /c flag is the part that matters, it lets you specify an arbitrary command to run against each matched file, meaning forfiles becomes a command execution wrapper disguised as a file search utility. Because the actual payload is nested inside a quoted string passed to a search tool, command-line logging that isn't specifically parsing forfiles' /c argument could easily log the forfiles invocation itself as benign without flagging the embedded command as the real point of the entry. It's also a binary defenders rarely think to monitor closely compared to something like PowerShell or cmd.exe directly, since on the surface it doesn't look like an execution tool at all.

**MITRE ATT&CK:** T1218 (System Binary Proxy Execution)

### Command 5: powershell.exe (encoded command)

**Command:** `powershell.exe -EncodedCommand JABjAG0AZAAg...` (base64-encoded version of `Add-Content C:\temp\ps_test.txt LOLBinTestSuccessful`)

**Screenshot:** *<img width="734" height="127" alt="Screenshot 2026-09-13 110321" src="https://github.com/user-attachments/assets/386b9f8b-7eb7-491d-b26d-58728c72082d" />*

**Why This Technique Evades Detection:**
The -EncodedCommand flag lets PowerShell accept a base64-encoded string instead of plain text, so whatever appears in the command line itself is a meaningless block of encoded characters rather than readable code. A defender glancing at process command-line logging sees a long base64 blob, not the actual instruction being executed, which makes it far harder to eyeball what a script is actually doing without taking the extra step of decoding it first. My output confirms the decoded command still ran exactly as intended, writing LOLBinTestSuccessful into C:\temp\ps_test.txt, proving the encoding step doesn't limit what the command can do, it just obscures it from casual inspection. This is exactly the technique the ACSC advisory itself calls out, PowerShell being one of the built-in tools abused across this campaign, and it's especially effective since basic logging setups often only capture that powershell.exe ran with some argument, not what that argument actually decodes to.

**MITRE ATT&CK:** T1027 (Obfuscated Files or Information) alongside T1059.001 (Command and Scripting Interpreter, PowerShell)

### Command 6: wevtutil.exe

**Command:** `wevtutil cl Security` (followed by `wevtutil qe Security /c:1` to verify)

**Screenshot:** *<img width="967" height="192" alt="Screenshot 2026-09-13 110646" src="https://github.com/user-attachments/assets/5cc6ae1d-8896-4c78-8553-abed8d5937f4" />*

**Why This Technique Evades Detection:**
wevtutil is the built-in Windows utility for querying, exporting, and clearing event logs, and the cl flag wipes an entire log channel in one command, in this case the Security log where logon events and privilege use get recorded. For an attacker who just performed something loggable, like a suspicious logon or a privilege escalation attempt, clearing this log removes the evidence trail a defender would otherwise pull during incident response. What my output actually reveals, though, is that this technique isn't as clean as it sounds. Immediately after clearing the log, querying it again showed a single new entry, Event ID 1102, the built-in LogFileCleared event, which explicitly recorded that user champuser cleared the Security log at 2026-09-13T15:06:22 with process ID 1132. So while the old evidence is gone, the act of clearing itself generates a fresh, highly specific alert that a properly configured SIEM watches for by default, meaning this technique trades hiding old activity for creating a very loud new signal, and it only evades detection in environments that aren't specifically monitoring for Event ID 1102.

**MITRE ATT&CK:** T1070.001 (Indicator Removal: Clear Windows Event Logs)

## Task 3: Execution, Download, and Defense Evasion LOLBin Execution

For this task I selected LOLBins used for file download, code execution without writing to disk, and defense evasion, working from the same two advisories as Task 1. Before running anything I created a C:\temp folder to keep every test contained, and cleaned up the folder after each demo. My first attempt used certutil for the download demo, but that got blocked outright by Windows Defender's Attack Surface Reduction rules, a real and expected result given how well documented certutil-as-a-downloader is at this point, so I swapped that binary out rather than weaken the demo by disabling protections on the VM. I also swapped out an initial mshta attempt and a regsvr32 scriptlet attempt after running into repeated console quoting and line-wrap issues rather than any actual security block. For each binary I actually executed, I documented the exact command, a screenshot of my own output, an explanation of why the technique evades typical detection, and the matching MITRE ATT&CK technique ID. One result, wevtutil's log-clearing command, turned out to generate its own detection event in the process of trying to erase evidence, which ended up being one of the more interesting findings of the task.

## Questions to Answer

**Which LOLBin can download files without triggering typical firewall alerts?**
bitsadmin.exe. BITS is the same background transfer mechanism Windows Update itself relies on, so traffic generated through a BITS job blends into a category of activity most firewalls and network monitoring tools are configured to allow by default, rather than flagging as an unrecognized process reaching out to the internet.

**How can regsvr32.exe execute code without writing files to disk?**
Through the technique known as Squiblydoo. Regsvr32's /i flag combined with scrobj.dll lets it register and immediately execute a COM scriptlet pulled from a URL or file path, entirely in memory through the scripting engine, rather than dropping a traditional executable anywhere on disk. Since regsvr32.exe's normal job is registering DLLs, the execution looks like routine DLL registration activity rather than script execution, which is what let this bypass application allowlisting tools like AppLocker for years before it became widely documented.

**Why is msbuild.exe dangerous in environments with .NET installed?**
Because it's a signed, trusted build tool that ships with the .NET Framework on huge numbers of enterprise machines, and it can execute inline C# code or shell commands embedded directly inside an XML project file as part of a normal build process. My own test confirmed this, a simple Exec task inside a .csproj file ran a shell command and wrote output to disk with zero errors and zero warnings. Because application allowlisting policies often categorize MSBuild as a build tool rather than a scripting engine, it frequently isn't blocked the way PowerShell or cscript would be, even though it can achieve the exact same code execution result.


## Task 4, Part A: Sysmon Detection

I installed Sysmon using the standalone Sysinternals download and configured it with the SwiftOnSecurity sysmonconfig-export.xml ruleset, which installed cleanly with schema version 4.91 validated against the config on the first attempt. With Sysmon running, I re-executed 5 of my previously documented LOLBins, wevtutil, bitsadmin, tasklist, net localgroup administrators, and rundll32, then queried the Sysmon Operational log filtered to Event ID 1, Process Create, to confirm each one generated a matching detection event.

**Screenshot 1:** *<img width="905" height="736" alt="Screenshot 2026-09-13 113524" src="https://github.com/user-attachments/assets/c602bbe0-9354-49a5-9a94-878ca957faea" />*

**Screenshot 2:** *<img width="904" height="719" alt="Screenshot 2026-09-13 113532" src="https://github.com/user-attachments/assets/c156a4d9-9680-4c2d-bd01-5834ce12cb78" />*

**Screenshot 3:** *<img width="904" height="715" alt="Screenshot 2026-09-13 113538" src="https://github.com/user-attachments/assets/ef71d644-ccd0-4d40-abe0-1a8aa6fbe59e" />*



Every entry Sysmon captured included far more than a bare process name. Each event logged the full command line exactly as executed, the file hashes (MD5, SHA256, and IMPHASH) of the binary that ran, the user and logon context, and critically, the ParentProcessGuid and ParentImage fields showing what actually launched each LOLBin. In my case, both wevtutil.exe and bitsadmin.exe show powershell.exe as the parent process, which is a meaningful detection signal on its own, a defender seeing a native admin tool spawned directly from an interactive PowerShell session, rather than from Explorer or a scheduled task, gets a strong hint that this wasn't routine user activity. This is exactly the kind of visibility the LOLBin techniques in Tasks 2 and 3 rely on defenders not having, default Windows auditing rarely captures this level of command-line and parent-process detail, which is why Sysmon with a tuned configuration like SwiftOnSecurity's closes a real gap rather than just adding noise.

## Task 4, Part B: Threat Intelligence Report

# Living Off the Land Binaries: Threat Intelligence Report

## Executive Summary

Living Off the Land Binaries, or LOLBins, are legitimate, signed Windows executables that ship as part of the operating system but can be repurposed by threat actors to carry out malicious activity without introducing custom malware onto a target system. Because these binaries are trusted by default, signed by Microsoft, and present on nearly every Windows install, their abuse blends in with routine administrative activity and frequently evades both signature-based antivirus detection and naive application allowlisting policies. This technique has been documented at scale in real-world intrusions, most notably by Volt Typhoon, a PRC state-sponsored threat group that used LOLBins extensively to compromise and maintain long-term, low-visibility access inside US critical infrastructure networks. The ACSC and NSA/CISA jointly published advisories on this activity, both of which informed the research and hands-on execution documented in this report. LOLBin abuse spans nearly every phase of an intrusion, from initial discovery and credential access through lateral movement, execution, and anti-forensic log tampering, which is why detecting and mitigating it requires visibility well beyond what default Windows logging provides.

## LOLBIN Documentation

The following table catalogs 15 LOLBins identified directly from the ACSC advisory, each mapped to its legitimate function, its documented abuse method, and the corresponding MITRE ATT&CK technique.

| Binary | Legitimate Purpose | Abuse Method | MITRE ATT&CK ID |
|---|---|---|---|
| certutil.exe | Manages certificates and CA data on Windows | Used for encoding, decoding, or downloading files, since it is Microsoft-signed and most AV won't flag it. | T1105 |
| dnscmd.exe | Manages DNS records and zones | Used to enumerate DNS records and zones to map internal infrastructure. | T1018 |
| ldifde.exe | Exports/imports AD data in LDAP format | Used to export directory subtree data to a flat file for offline review. | T1087.002 |
| makecab.exe | Compresses files into cabinet archives | Used to compress staged data before exfiltration. | T1560.001 |
| net.exe | User/group/share management | Used to enumerate local and domain group membership, including administrators. | T1069.001 / T1069.002 |
| netsh.exe | Configures interfaces, firewall, routing | Used to create a port proxy rule, bypassing the firewall at the OS level. | T1090 |
| nltest.exe | Diagnoses DC and domain trust issues | Used to map domain trusts for lateral pivoting. | T1482 |
| ntdsutil.exe | Maintains the AD database | Used to dump ntds.dit and the SYSTEM hive from a shadow copy for offline password cracking. | T1003.003 |
| PowerShell.exe | Built-in scripting/automation shell | Used to review logon events, and to run encoded commands that obscure the true payload from command-line logging. | T1059.001 / T1027 |
| reg.exe | Reads/writes the registry | Used to dump SAM and SYSTEM hives, and to check for stored credential material such as OpenSSH agent keys. | T1003.002 / T1552.004 |
| systeminfo.exe | Displays local machine configuration | Used for baseline recon of OS build, patch level, and hardware. | T1082 |
| tasklist.exe | Lists running processes | Used to check what is running, including AV or EDR processes. | T1057 |
| wevtutil.exe | Queries/exports/clears event logs | Used to query specific event IDs directly, and to clear the Security log as anti-forensics. | T1070.001 |
| wmic.exe | CLI for Windows Management Instrumentation | Used for service and drive enumeration, and to launch other LOLBins indirectly. | T1047 / T1007 |
| xcopy.exe | Copies files/directories | Used to stage files at a secondary location before exfiltration. | T1570 |

## Execution Evidence

Across Tasks 2 and 3, I executed 14 LOLBins on an isolated Windows 10 VM and documented the exact command, my own captured output, and the corresponding ATT&CK mapping for each. Task 2 focused on discovery and reconnaissance, covering systeminfo, ipconfig, net, tasklist, nltest, reg, and wmic, and surfaced a genuinely useful inconsistency between systeminfo and ipconfig regarding whether the host was domain joined, which net group /dom and nltest /domain_trusts later resolved by returning domain connectivity errors, themselves a legitimate recon result for an attacker. Task 3 focused on execution, download, and defense evasion, covering bitsadmin, rundll32, msbuild, forfiles, PowerShell with an encoded command, and wevtutil's log-clearing capability. One notable result came from an initial certutil download attempt, which Windows Defender's Attack Surface Reduction rules blocked outright, itself a valid demonstration that hardened endpoint protection can defeat even a well-documented technique. Another came from the wevtutil log-clearing test, which generated its own Event ID 1102 LogFileCleared entry, showing that the act of covering tracks can itself become a detection signal.

## Detection Recommendations

Default Windows auditing does not reliably capture the command-line arguments or parent-process context needed to distinguish LOLBin abuse from routine administrative activity, which is why Sysmon deployment with a maintained configuration such as SwiftOnSecurity's ruleset is a foundational recommendation. Sysmon Event ID 1, Process Create, should be the primary detection point, since it logs the full command line, the parent process image, and file hashes for every process launched, which is exactly what let me observe that both wevtutil.exe and bitsadmin.exe in my own testing were spawned from an interactive PowerShell session rather than a scheduled task or Explorer, a strong contextual signal on its own. Windows Event ID 4688 (Process Creation) with command-line auditing enabled through Group Policy provides a native fallback where Sysmon cannot be deployed. Event ID 1102 (Security Log Cleared) and Sysmon Event ID 1 entries specifically for wevtutil.exe with a "cl" argument should be treated as high-priority alerts, since legitimate log clearing is rare and this exact pattern showed up in my own testing as an immediate, specific signal. PowerShell Script Block Logging (Event ID 4104) should be enabled to counter the obfuscation benefit of -EncodedCommand, since it logs the decoded script content regardless of how the command line itself was obscured. Network detection should include monitoring for BITS job creation events (Event ID 3 and related BITS-Client operational log entries) given how easily BITS traffic blends into expected Windows Update activity.

## Mitigation Recommendations

Application allowlisting through Windows Defender Application Control or AppLocker should restrict which LOLBins are permitted to execute in contexts outside legitimate administrative use, particularly binaries like regsvr32.exe, mshta.exe, and msbuild.exe that have narrow legitimate use cases for most end users but broad execution capability. Attack Surface Reduction rules, which directly blocked my own certutil download attempt during testing, should be enabled broadly rather than selectively, since ASR rules specifically target well-documented LOLBin abuse patterns like certutil-based downloads and Office-spawned child processes. Least-privilege access controls should limit which accounts can run tools like ntdsutil.exe or access the Security event log's clear function, since both require elevated context that should be tightly scoped and monitored. Centralized, tamper-resistant log forwarding, sending Sysmon and Windows Event Logs to a separate SIEM in near real time, mitigates the anti-forensic value of local log clearing entirely, since the evidence already exists off the host before an attacker can act. Regular patching and disabling of unused legitimate tools, such as removing or restricting PsExec-style remote execution utilities where they are not operationally required, reduces the overall attack surface these techniques depend on. The clear trade-off, discussed further below, is that aggressive blocking of these binaries risks breaking legitimate administrative workflows, so any allowlisting policy should be piloted against real administrative usage before broad enforcement.

## Questions to Answer

**Which LOLBin would be hardest to detect with standard logging?**
PowerShell run with -EncodedCommand is the hardest of what I tested. Standard Windows logging without Script Block Logging enabled only records that powershell.exe launched with some base64 argument, not what that argument actually does once decoded, so a defender relying on default auditing sees a meaningless string rather than the real command. Sysmon closes part of this gap by logging the full command line, but even that still shows the encoded blob rather than the decoded intent unless Script Block Logging specifically is also turned on, which most environments don't enable by default.

**What is the trade-off between blocking LOLBin execution and breaking legitimate system functionality?**
Nearly every LOLBin has a genuine administrative purpose that IT staff, help desk scripts, or even Windows itself relies on. Blocking certutil entirely breaks certificate management workflows, blocking wmic breaks a huge amount of legacy inventory and monitoring tooling, and blocking msbuild breaks build pipelines on any machine doing .NET development. The safer path is usually restricting these binaries by context rather than outright disabling them, allowing them for specific accounts, specific parent processes, or specific command-line patterns, rather than a blanket block that risks breaking routine operations the moment it ships.

**How would you prioritize which LOLBins to monitor first?**
I'd start with the ones that provide the most direct path to credential access or anti-forensics, since those cause the most damage if missed, meaning ntdsutil.exe and wevtutil.exe's log-clearing capability would be my first priority. After that I'd prioritize binaries that are rarely used legitimately by regular end users but carry high abuse potential, regsvr32.exe and mshta.exe fall here, since alerting on their execution outside a narrow administrative context generates far fewer false positives than trying to monitor something like PowerShell or wmic, which run constantly for entirely legitimate reasons across a normal environment.