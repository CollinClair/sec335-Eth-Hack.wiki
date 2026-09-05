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
