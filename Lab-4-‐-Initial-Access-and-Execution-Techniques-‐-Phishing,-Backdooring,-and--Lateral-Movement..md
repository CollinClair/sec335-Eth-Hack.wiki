Task 1: Macro Creation and Delivery

https://drive.google.com/file/d/1MtdSOCQTTkz2fQ-w6dkHsuFCMTLSg2KH/view?usp=sharing

The macro achieves code execution by abusing Microsoft Word's built-in VBA scripting engine. When the document is opened, the AutoOpen subroutine fires automatically without any additional user interaction beyond opening the file itself. The macro begins by defining the target URL pointing to my Kali attack machine on port 8080 where shell.exe is being hosted, and sets the destination path to the victim's Documents folder as launcher.exe using the USERPROFILE environment variable to dynamically resolve the correct user path. It then uses the MSXML2.XMLHTTP COM object to send an HTTP GET request to my Kali machine and pull down the payload over the network. Once the download completes it checks the HTTP status code to verify the transfer succeeded, then uses ADODB.Stream to write the raw binary response body to disk. After verifying the file actually exists on disk, it uses WScript.Shell to execute launcher.exe via cmd /c, which runs the payload and initiates the reverse TCP connection back to my Metasploit listener.

https://drive.google.com/file/d/1kymdJI3QTVcthEp8tigGijhJlIBIODUt/view?usp=sharing

Once the macro executes, the Windows machine reaches out to my Kali HTTP server and pulls down shell.exe, saving it locally as launcher.exe in the Documents folder. The HTTP server log on Kali confirms the GET request and successful file transfer, and the file appears in the Documents directory immediately after execution.

https://drive.google.com/file/d/1mmZKnp0cLKyxx35glqupbgpX45bJsAKp/view?usp=sharing

With the payload executed on the Windows VM, my Metasploit multi/handler receives the reverse TCP connection and opens a Meterpreter session, giving me remote access to the target machine.

MITRE ATT&CK technique: T1059.005, Command and Scripting Interpreter: Visual Basic.

The AutoOpen macro name is significant because it is a reserved Word macro name that executes automatically the moment a document is opened, requiring no additional interaction from the victim beyond opening the file. This is what makes it so effective in phishing campaigns because the attacker only needs to convince the target to open the document and the payload fires immediately without any further prompting. In contrast, a macro with a generic name would require the victim to manually navigate to and run it, adding a layer of friction that reduces effectiveness.

Organizations can defend against macro-based attacks through several layers of control. At the policy level, macros can be disabled entirely via Group Policy for users who have no legitimate need for them, and macro execution can be restricted to only digitally signed macros from trusted publishers. Protected View should be enforced so that documents arriving from email attachments or downloaded from the internet open in a read-only sandbox by default, preventing the macro from running unless the user explicitly enables editing. Microsoft Defender's Attack Surface Reduction rules can block Office applications from spawning child processes, which cuts off the WScript.Shell execution step even if the macro does run. Network-level controls like web filtering and egress monitoring can catch the outbound HTTP download to an unfamiliar IP. Finally, user awareness training remains critical since the entire attack chain depends on a user opening a document in the first place.

Task 2: Backdoor an Executable

https://drive.google.com/file/d/18UHKfZecSapS9Hl4QbYVrhmIQIyCM9Bs/view?usp=sharing

To backdoor PuTTY I first downloaded the legitimate 64-bit standalone putty.exe directly onto my Kali machine using wget from the official PuTTY website. I then used msfvenom to embed a stageless Meterpreter reverse TCP payload into the executable using the -x flag to inject into the original binary and the -k flag to keep the original program functionality running alongside the payload. The resulting putty_backdoored.exe looks and behaves identically to the legitimate PuTTY application from the end user's perspective. I served the backdoored file over a Python HTTP server on Kali and downloaded it onto the Windows VM using Invoke-WebRequest in PowerShell, bypassing Chrome's built-in download protection which flagged it as dangerous. Once executed on the Windows VM, the payload initiated a reverse TCP connection back to my Metasploit multi/handler listener on Kali, establishing a full Meterpreter session while PuTTY opened its GUI simultaneously and successfully connected to the Kali SSH server, confirming the original functionality remained completely intact.

This technique achieves persistence because the backdoored executable can be re-run any time the user launches what they believe to be a legitimate application, re-establishing the Meterpreter session each time. It achieves evasion because the file retains the original program's icon, behavior, and functionality, giving the victim no indication anything malicious occurred.

MITRE ATT&CK technique: T1027.009, Obfuscated Files or Information: Embedded Payloads.

Antivirus software struggles to detect backdoored executables because the malicious payload is embedded inside a legitimate, often trusted binary. Traditional signature-based detection looks for known patterns of malicious code, but when that code is blended into a real application the overall file hash and structure differ from known malware signatures. Additionally, msfvenom can encode payloads to further obscure the malicious sections of the binary, making static analysis even less effective. Behavioral detection can catch it at runtime but only after execution has already begun.

An attacker could distribute a backdoored executable at scale through several methods. The most effective is a supply chain attack where the attacker compromises the official download source or a mirror site and replaces the legitimate installer with the backdoored version, meaning anyone downloading the software receives the malicious copy without any indication something is wrong. Attackers can also distribute backdoored executables through phishing emails, fake software crack or keygen sites, torrent files, and malicious ads that redirect users to spoofed download pages.

The risk of using unsigned or unverified software from third party sources is significant because there is no way to verify the integrity of the file without checking its cryptographic signature against the developer's published signature. A legitimate developer signs their software with a certificate tied to their identity, meaning any modification to the binary after signing invalidates the signature. Software downloaded from unofficial mirrors, torrent sites, or any source other than the official vendor should always be treated as potentially compromised.

Task 3: Credential-Based Lateral Movement with PSExec

<img width="1402" height="779" alt="Screenshot 2026-09-26 104318" src="https://github.com/user-attachments/assets/992bfd4d-d10e-462a-909a-35ba443b3252" />

<img width="1391" height="762" alt="Screenshot 2026-09-26 104343" src="https://github.com/user-attachments/assets/85b30a9f-bc60-4370-9358-bf3f87e9a413" />



https://drive.google.com/file/d/1LgRUd_9f5Gn8pubhydufpXYW5D-3iHcd/view?usp=sharing

https://drive.google.com/file/d/1wV4sfXWFSsBc1wSPezaDMy4J0cdBtxFw/view?usp=sharing

To establish lateral movement I used Metasploit's PSExec module which leverages SMB authentication to deploy a Meterpreter session using stolen credentials. I configured the module with the target IP 10.0.17.64, the champuser credentials, and a windows/x64/meterpreter/reverse_https payload over port 8443 to blend with normal HTTPS traffic. I set the target to Native upload mode to bypass Defender's cloud protection and executed the module, which authenticated over SMB, uploaded and executed a payload on the target, and opened a Meterpreter session running as NT AUTHORITY\SYSTEM.

MITRE ATT&CK technique for PSExec lateral movement: T1021.002, Remote Services: SMB/Windows Admin Shares. MITRE ATT&CK techniques for enumeration: T1016 for network configuration discovery, T1057 for process discovery, T1049 for network connections, T1003.002 for credential dumping via SAM.

getuid revealed the session was running as NT AUTHORITY\SYSTEM, confirming the stolen credentials were sufficient to gain the highest privilege level on the target through PSExec's service-based execution mechanism. ipconfig revealed the target's network interfaces and IP addressing, which is critical for understanding the network topology and planning further lateral movement. sysinfo revealed the hostname, OS version, and architecture, informing which additional exploits or tools would be compatible with the target. ps revealed all running processes including their PIDs and user context, useful for identifying security tools and finding processes to migrate into. netstat -an revealed all active connections and listening ports, showing which services are running and what other systems the target is communicating with. hashdump extracted the NTLM password hashes for all local accounts from the SAM database, which can be cracked offline or used directly in pass-the-hash attacks against other systems. arp revealed the ARP cache showing recently contacted hosts, giving a list of live targets on the local network without needing a noisy scan. route revealed the routing table showing which networks the target can reach, identifying additional segments accessible through the compromised host. pwd revealed the current working directory, helping orient further file system enumeration or data exfiltration.

Reverse HTTPS is preferable over reverse TCP because HTTPS traffic blends in with normal encrypted web browsing and most organizations allow it outbound by default. Network monitoring tools are less likely to flag it as suspicious, and the encryption makes it harder for security tools to inspect the payload contents.

Using a non-default port is important because port 4444 is one of the most well-known indicators of Metasploit activity. Intrusion detection systems often have rules specifically alerting on port 4444 traffic, so using 8443 makes the connection far less likely to trigger those signature-based detections.

The most valuable enumeration command for lateral movement was hashdump because it provided NTLM hashes that can be used to authenticate to other systems through pass-the-hash attacks without needing to crack them first. Combined with arp and route showing reachable hosts and networks, hashdump provides the keys needed to continue moving laterally across the environment.

The getuid output showing NT AUTHORITY\SYSTEM confirms the stolen credential attack was successful because it proves that authenticating as champuser via PSExec resulted in the highest privilege level on the target. This demonstrates that the stolen credentials provided complete compromise of the machine, not just limited user access.