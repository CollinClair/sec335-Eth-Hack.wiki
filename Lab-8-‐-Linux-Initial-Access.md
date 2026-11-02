<html>
<body>
<!--StartFragment--><h1 dir="ltr">SEC-335 Initial Access on Linux</h1>

<p dir="ltr"><strong>Name:</strong> Collin Clair<br>
<strong>Container:</strong> ws-04</p>

<hr>
<h2 dir="ltr">Lesson 2 — Backdoor an Application</h2>

<h3 dir="ltr">Task: ELF Payload via Meterpreter</h3>

<p dir="ltr">Generated an ELF backdoor using msfvenom, staged it on Kali at 192.168.77.60, executed it on ws-04, and caught a Meterpreter session via the multi/handler module.</p>

<p dir="ltr"><strong>Screenshot — Meterpreter session with sysinfo output:</strong></p>

<p><span>Lesson 2 Screenshot</span></p>
<img width="249" height="73" alt="Screenshot 2026-11-02 133045" src="https://github.com/user-attachments/assets/dd676b4f-0f0d-4621-9043-544ca3746d24" />

<hr>
<h3 dir="ltr">Enumeration Table</h3>

<div dir="ltr">
Meterpreter command | Worked on Linux? (Y/N) | Notes
-- | -- | --
sysinfo | Y | Shows hostname, OS, architecture
getuid | Y | Shows current user
getpid | Y | Shows process ID of the session
ps | Y | Lists running processes, different format than Windows
ls | Y | Lists files in current directory
pwd | Y | Shows current working directory

</div>

<hr>
<h2 dir="ltr">Lesson 3 — Backdoor a .deb Package</h2>

<h3 dir="ltr">Task: DEBIAN/postinst payload</h3>

<p dir="ltr">Downloaded the legitimate waveterm-linux-amd64-0.14.5.deb, unpacked it, appended a silent reverse shell payload to the DEBIAN/postinst script, rebuilt the package, and installed it on ws-04. The payload fetched a base64-encoded ELF binary from the Kali staging server, decoded it into /dev/shm, and executed it in the background while the installer output remained clean. A Meterpreter session connected back to the handler on Kali.</p>

<p dir="ltr"><strong>Video — .deb install and RAT callback:</strong></p>

<p dir="ltr"><a href="https://drive.google.com/file/d/147x4vk7yOJ5SKkCxJGk8iJIHBrMdfJ8W/view?usp=sharing">Watch Video</a></p>

<hr>
<h2 dir="ltr">Lesson 4 — Stolen Credentials: ssh_login</h2>

<h3 dir="ltr">Task: auxiliary/scanner/ssh/ssh_login</h3>

<p dir="ltr">Loaded the ssh_login module in msfconsole, set RHOSTS to 192.168.77.50, RPORT to 22, USERNAME to bthomas, and PASSWORD to ChamplainPickles1. The module successfully authenticated and opened a session, demonstrating how reused credentials provide silent access across machines.</p>

<p dir="ltr"><strong>Screenshot — sessions output:</strong></p>

<p><span>Lesson 4 Screenshot</span></p>
<img width="1311" height="473" alt="Screenshot 2026-11-02 141447" src="https://github.com/user-attachments/assets/c169f32b-59d2-44ea-9603-535cfcef2a4d" />

<hr>
<h2 dir="ltr">Lesson 5 — Cleanup</h2>

<ul dir="ltr">
<li>Payload removed from /dev/shm/runrun</li>
<li>All Meterpreter sessions closed</li>
<li>No leftover payload processes confirmed via ps aux</li></ul><!--EndFragment-->
</body>
</html>