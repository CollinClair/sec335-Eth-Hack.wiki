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