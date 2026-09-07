Task 1: WinPEAS Enumeration

For this task I set out to download, verify, and run WinPEAS on my Windows 10 VM to look for local privilege escalation paths. I downloaded the full PEASS-ng repository as a zip directly from GitHub rather than pulling the raw ps1 file, since the standalone script is no longer published as a release asset on its own. I extracted the zip into my Downloads folder and located winPEAS.ps1 inside the winPEAS winPEASps1 folder.

Before running anything I confirmed the file with a hash check.

Get-FileHash .\winPEAS.ps1 -Algorithm SHA256

The hash came back as 20122BF2BB2EC53BF6D5B83D55BC8AAD23EEDA3C78C8223BE3805566AEA5CB42, which uses the SHA256 algorithm. I confirmed this matched a classmate's independently downloaded copy of the same script, which gave me added confidence the file was not tampered with in transit even though the repository itself does not publish an official hash to check against.

I set the execution policy scoped only to my current user so I would not have to loosen policy machine wide.

Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope CurrentUser

I ran the script by dot sourcing it, which triggered execution immediately without needing a separate invoke command.

<img width="870" height="615" alt="Screenshot 2026-09-05 095944" src="https://github.com/user-attachments/assets/bf6684fc-6f14-423b-94e2-a7fef6a79639" />


. .\winPEAS.ps1

This produced the WinPEAS banner along with an advisory that the tool is meant for authorized penetration testing and educational use only. From there it moved through its enumeration checks, covering system information, running processes, services, and eventually file and permission searches.

On the color coding, red text flags a misconfiguration or a special permission worth investigating, green text indicates something is already configured correctly, and yellow text points to reference links or additional resources related to a finding. Dark blue text marks the section headers for each test being run.

For documentation I captured the initial banner and a mid scan screenshot showing a mix of red, yellow, and green output, and I saved the full session output to [winpeas_output_collin.txt](https://github.com/CollinClair/sec335-Eth-Hack/blob/main/winpeas_output_collin.txt) using output redirection so I would have a complete record of everything the scan produced.
This run ran for approximately 30 minutes before freezing during the group and privileges information section, which typically completes quickly. I believe this is because of the VM's limited resources causing the process to hang rather than this being an especially slow check. I stopped the process and relied on the output captured up to that point.

Task 2: Setup Vulnerable VM

To run Setup-Lab.ps1, I opened an elevated PowerShell prompt and set the execution policy to bypass for the current user only, the same scoped approach I used in Task 1, rather than loosening policy machine wide.

Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope CurrentUser

.\Setup-Lab.ps1 -BenignServicePath "./benign-service/benign-service.exe" -ExploitPayloadPath "exploit-payload/exploit-payload.exe" -LabUser "champuser"

<img width="618" height="450" alt="Screenshot 2026-09-05 123052" src="https://github.com/user-attachments/assets/fe4520fd-d0a8-4f4a-ac54-db445477970b" />

<img width="647" height="600" alt="Screenshot 2026-09-05 123134" src="https://github.com/user-attachments/assets/a37d2f30-63b4-4c76-a264-c281a3a75a34" />

The script configured all ten vulnerabilities successfully and saved a manifest to C:\SEC335-Lab-Manifest.json. It also provided a built-in detection command for verifying the vulnerabilities later:

.\Invoke-Privesc.ps1 -Groups 'Users,Everyone,Authenticated Users' -Whoami

1. Unquoted Service Path — VulnSvc

This vulnerability exploits how Windows parses service executable paths that contain spaces but are not wrapped in quotes. When a path like C:\Program Files\Vulnerable Service\Vulnerable Service.exe is left unquoted, Windows tries each space-separated segment in order, first looking for C:\Program.exe, then C:\Program Files\Vulnerable.exe, before finally reaching the real file. If any writable directory sits earlier in that search order, a user can drop a malicious executable there and have it run in place of the intended service, at whatever privilege level that service runs under.

To exploit, find writable folders along the unquoted path chain and place an executable matching the name Windows would try first.

To fix, wrap all service executable paths in double quotes so Windows treats the full path as a single unit.

Reference: https://medium.com/@SumitVerma101/windows-privilege-escalation-part-1-unquoted-service-path-c7a011a8d8ae

2. AlwaysInstallElevated — HKLM + HKCU

This registry-based method relies on the AlwaysInstallElevated value being set to 1 under both HKLM and HKCU installer policy keys. When both are enabled, Windows allows any user, regardless of privilege level, to install .msi packages with SYSTEM-level rights.

To exploit, a user builds a malicious .msi installer using a tool like msfvenom and runs it normally, the OS elevates the installation automatically because of the registry setting.

To fix, remove or disable the AlwaysInstallElevated keys in both registry hives.

Reference: https://github.com/nickvourd/Windows-Local-Privilege-Escalation-Cookbook/blob/master/Notes/AlwaysInstallElevated.md

3. Weak Service Permissions — WeakSvc

This vulnerability comes from a service being configured so that a normal user can directly modify its configuration, including which executable it points to, without needing administrator rights.

To exploit, a user can reconfigure the service's binary path directly using sc config, pointing it to their own executable, then start or restart the service to have it run at the service's privilege level.

To fix, restrict service configuration permissions so only administrators or the service's dedicated account can modify it.

Reference: https://github.com/nickvourd/Windows-Local-Privilege-Escalation-Cookbook/blob/master/Notes/WeakServicePermissions.md

4. Weak Registry Permissions — RegSvc

Similar to weak service permissions, but the weakness sits in the registry rather than the service manager itself. If the registry key controlling a service's ImagePath is writable by a normal user, that user can redirect the service to run a different executable entirely.

To exploit, a user modifies the ImagePath value directly with a command like reg add, pointing it to a malicious executable, then restarts the service.

To fix, lock down permissions on service registry keys so only administrators can modify them.

Reference: https://github.com/nickvourd/Windows-Local-Privilege-Escalation-Cookbook/blob/master/Notes/WeakRegistryPermissions.md

5. DLL Hijacking — DLLHijackSvc

This method takes advantage of a service that loads a DLL from a writable directory or without specifying a fully qualified path. Because of how Windows searches for DLLs, if an attacker places a malicious DLL with the expected name earlier in the search order, the service loads the attacker's code instead of the legitimate library.

To exploit, identify which DLL a vulnerable service is trying to load and from where, then place a malicious DLL with a matching name in a writable directory that the service checks before the real one.

To fix, load libraries using fully qualified paths and ensure library directories are not writable by standard users.

Reference: https://support.microsoft.com/en-us/servicing/os/windows/2017/01/secure-loading-of-libraries-to-prevent-dll-preloading-attacks

6. Missing Service Binary — MissingBinSvc

This vulnerability occurs when a service is configured to point to an executable that does not actually exist on disk. If the directory it expects the file in is writable, an attacker can simply create the missing file themselves.

To exploit, place an executable at the exact path the service is already configured to look for, then start the service.

To fix, verify a service's executable actually exists whenever the service is created, and lock down write access on the containing directory.

7. Writable PATH Directory

This vulnerability exists when a folder in the system PATH environment variable is writable by normal users. Since Windows searches PATH directories in order when resolving an executable or missing DLL, a writable folder that comes early in that order lets an attacker plant malicious files that get run in place of legitimate ones, especially if some other program or service is trying to load something that doesn't already exist.

To exploit, identify a writable directory in PATH and place a malicious file there using a name that some other elevated process is already trying to load.

To fix, ensure no directory listed in the system PATH is writable by standard users.

Reference: https://www.praetorian.com/blog/red-team-local-privilege-escalation-writable-system-path-privilege-escalation-part-1/

8. Startup Folder Permissions

This vulnerability comes from weak permissions on the all-users startup folder, the directory Windows checks and runs programs from automatically whenever any user logs in. If a standard user can write to that folder, they can add a program that will execute the next time an administrator logs into the machine.

To exploit, place a malicious executable in the shared startup folder and wait for a higher-privileged user to log in, at which point it runs automatically under their session.

To fix, restrict write permissions on the startup folder so only administrators can add items to it.

Reference: https://github.com/nickvourd/Windows-Local-Privilege-Escalation-Cookbook/blob/master/Notes/LogonAutostartExecutionStartupFolder.md

9. Unattend.xml with Credentials

Unattend.xml files are used during Windows setup to automate configuration steps like domain joining or account creation, and they can end up storing account passwords, sometimes in plaintext or as base64-encoded text that is trivial to decode.

To exploit, locate the unattend.xml file left behind after setup and read the stored credentials directly to log in as that account.

To fix, configure Windows to delete the unattend.xml file automatically after setup completes, or ensure only pre-hashed credentials are used so no plaintext password is ever written to disk.

Reference: https://www.immersivelabs.com/resources/blog/the-return-of-unattend-xml-revenge-of-the-cleartext-credentials

10. Vulnerable Scheduled Task — VulnScheduledTask

This vulnerability mirrors the unquoted service path and weak permission issues, but applies to a scheduled task instead of a service. If a task runs with elevated privileges and either uses an unquoted path or points to an executable in a writable directory, the same substitution technique applies.

To exploit, identify the task's executable path, and if it is unquoted or sits in a writable directory, place a malicious file that will run in its place the next time the task fires.

To fix, ensure scheduled task paths are fully quoted and stored in directories that standard users cannot write to.

Task 3: Vulnerability Verification

WinPEAS's file and registry search phase froze both times I ran it, on Task 1 and again on this re-run, before it ever finished. I let the Task 3 run sit for over half an hour past the freeze point with no new output, then cut it and searched the partial output file for every one of the ten vulnerability names. Every search came back empty, meaning the scan froze before reaching any section that would have surfaced these findings. Because of that, I verified all ten vulnerabilities directly with individual PowerShell commands instead of relying on WinPEAS output for this task. Each of the following pairs the command I ran and what it showed with the same explanation and fix I wrote for Task 2.

Vulnerability 1, Unquoted Service Path, VulnSvc

I confirmed the service's path with Get-WmiObject win32_service filtered to VulnSvc, which returned C:\Program Files\Vulnerable Service\Vulnerable Service.exe with a Manual start mode. I then ran icacls against the Vulnerable Service folder itself, since the top level Program Files directory only grants read and execute to standard users. That check showed full control granted directly to a standard user account on the Vulnerable Service subfolder, meaning a writable directory sits inside the unquoted path chain before Windows ever reaches the real executable.

<img width="728" height="51" alt="Screenshot 2026-09-06 152902" src="https://github.com/user-attachments/assets/284df1c9-9886-49d9-a064-f1952b39d156" />
<img width="543" height="26" alt="Screenshot 2026-09-06 152850" src="https://github.com/user-attachments/assets/c6250707-82d2-40fc-870e-262a2c18a698" />


This vulnerability exploits how Windows parses service executable paths that contain spaces but are not wrapped in quotes. When a path like C:\Program Files\Vulnerable Service\Vulnerable Service.exe is left unquoted, Windows tries each space separated segment in order, first looking for C:\Program.exe, then C:\Program Files\Vulnerable.exe, before finally reaching the real file. If any writable directory sits earlier in that search order, a user can drop a malicious executable there and have it run in place of the intended service, at whatever privilege level that service runs under. To exploit, find writable folders along the unquoted path chain and place an executable matching the name Windows would try first. To fix, wrap all service executable paths in double quotes so Windows treats the full path as a single unit.

Reference: https://medium.com/@SumitVerma101/windows-privilege-escalation-part-1-unquoted-service-path-c7a011a8d8ae

Vulnerability 2, AlwaysInstallElevated

I ran Get-ItemProperty against the HKLM installer policy key and got back a confirmed value of 1. I ran the same command against the equivalent HKCU path and got no result, sinc

e that key does not exist under my current user hive. Only the HKLM side is confirmed set, which is the more impactful half of this vulnerability anyway since it applies system wide rather than to a single user.

<img width="734" height="146" alt="Screenshot 2026-09-06 153052" src="https://github.com/user-attachments/assets/af110dc0-7fa7-4abf-925e-37a979100c57" />

This registry based method relies on the AlwaysInstallElevated value being set to 1 under both HKLM and HKCU installer policy keys. When both are enabled, Windows allows any user, regardless of privilege level, to install .msi packages with SYSTEM level rights. To exploit, a user builds a malicious .msi installer using a tool like msfvenom and runs it normally, and the OS elevates the installation automatically because of the registry setting. To fix, remove or disable the AlwaysInstallElevated keys in both registry hives.

Reference: https://github.com/nickvourd/Windows-Local-Privilege-Escalation-Cookbook/blob/master/Notes/AlwaysInstallElevated.md

Vulnerability 3, Weak Service Permissions, WeakSvc

I ran sc.exe sdshow WeakSvc, which returned the service's security descriptor as an SDDL string. The relevant part of that string reads A;;CCLCSWLOCRRC;;;IU and A;;CCLCSWLOCRRC;;;SU. IU and SU are the well known identifiers for interactive users and service logon accounts, and the access mask attached to them includes write permission, meaning a standard logged in user can modify this service's configuration rather than just query it.

<img width="722" height="116" alt="Screenshot 2026-09-06 153142" src="https://github.com/user-attachments/assets/af163a4a-b367-414a-9b94-83eebd77c6a0" />


This vulnerability comes from a service being configured so that a normal user can directly modify its configuration, including which executable it points to, without needing administrator rights. To exploit, a user can reconfigure the service's binary path directly using sc config, pointing it to their own executable, then start or restart the service to have it run at the service's privilege level. To fix, restrict service configuration permissions so only administrators or the service's dedicated account can modify it.

Reference: https://github.com/nickvourd/Windows-Local-Privilege-Escalation-Cookbook/blob/master/Notes/WeakServicePermissions.md