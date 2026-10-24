Output files and script: https://github.com/CollinClair/sec335-Eth-Hack/tree/main/Lab7

Task 1: Enumeration

All output files saved to /tmp/enumeration/ on the Kali host (champuser@kali).

Command 1 — Current User, Groups, and Privileges
bash
id > /tmp/enumeration/01_current_user.txt

<img width="1235" height="235" alt="Screenshot 2026-10-23 105110" src="https://github.com/user-attachments/assets/645ba328-b634-4de4-8d0b-5edbefe8e697" />


The output shows the current username, numeric UID and GID, and every supplementary group the account belongs to. An attacker checks this first to understand what the compromised account can reach. Membership in sudo means privilege escalation may be trivial if a password is known or NOPASSWD rules are in place. Group memberships like docker are effectively equivalent to root access on the host.

MITRE ATT&CK: T1033 (System Owner/User Discovery), T1087.001 (Account Discovery: Local Accounts)

Command 2 — Running Processes
bash
ps aux > /tmp/enumeration/02_processes.txt

<img width="1181" height="529" alt="Screenshot 2026-10-23 105157" src="https://github.com/user-attachments/assets/7c9d61c0-8983-4bb1-be21-dcb42c34a29a" />


This lists every running process on the system along with the user it is running as, the PID, CPU and memory usage, and the full command line. An attacker uses this to identify what software is active, spot any security tools or monitoring agents, find processes running as root that might be exploitable, and locate services worth targeting for lateral movement.

MITRE ATT&CK: T1057 (Process Discovery)

Command 3 — Open Network Sockets and Connections
bash
ss -tulnp > /tmp/enumeration/03_network_sockets.txt

<img width="1038" height="245" alt="Screenshot 2026-10-23 105239" src="https://github.com/user-attachments/assets/341eb2fa-fa74-429e-827c-b1c958914e35" />


The output shows all listening TCP and UDP sockets, the local address and port they are bound to, and the process that owns each socket. An attacker uses this to map what services are running internally, find ports not visible from the outside, and identify targets for local exploitation or tunneling.

MITRE ATT&CK: T1049 (System Network Connections Discovery)

Command 4 — Running Services
bash
systemctl list-units --type=service > /tmp/enumeration/04_services.txt

<img width="1157" height="598" alt="Screenshot 2026-10-23 105313" src="https://github.com/user-attachments/assets/5641df8b-e333-4d2a-97b8-a825b58561a0" />

This lists all active systemd service units along with their load, active, and sub states. An attacker uses this to understand what is running on the system beyond what process listings show, and to identify misconfigured or third-party services that might be writable or exploitable.

MITRE ATT&CK: T1007 (System Service Discovery)

Command 5 — All Local User Accounts
bash
cat /etc/passwd > /tmp/enumeration/05_local_users.txt

<img width="1039" height="573" alt="Screenshot 2026-10-23 105347" src="https://github.com/user-attachments/assets/eff9e6d5-0ece-4041-831e-b555beb1baf1" />


Each line in /etc/passwd represents a local account and includes the username, UID, GID, home directory, and default shell. An attacker reads this to enumerate every account on the system, identify service accounts, find accounts with login shells that should not have them, and build a target list for credential attacks.

MITRE ATT&CK: T1087.001 (Account Discovery: Local Accounts)

Command 6 — All Local Groups
bash
cat /etc/group > /tmp/enumeration/06_local_groups.txt

<img width="1237" height="673" alt="Screenshot 2026-10-23 105421" src="https://github.com/user-attachments/assets/396efc73-9e67-484b-a9d8-03298ad98be4" />


This shows every group on the system and which users belong to each one. An attacker uses this to find accounts in privileged groups like sudo, adm, or docker, which can be used as escalation paths without needing to crack a root password directly.

MITRE ATT&CK: T1069.001 (Permission Groups Discovery: Local Groups)

Command 7 — Users in the Sudo Group
bash
getent group sudo > /tmp/enumeration/07_sudo_group.txt

<img width="962" height="92" alt="Screenshot 2026-10-23 105456" src="https://github.com/user-attachments/assets/f21aa7b2-94ab-4a8d-b95c-4abb94ff6770" />


This returns the sudo group entry and lists every user who is a member. An attacker focuses on this output because any account in the sudo group is a high-value target — compromising one of those accounts effectively means compromising the entire host.

MITRE ATT&CK: T1069.001 (Permission Groups Discovery: Local Groups)

Command 8 — Network Configuration
bash
{ ip a; ip route; cat /etc/resolv.conf; } > /tmp/enumeration/08_network_config.txt

<img width="1187" height="410" alt="Screenshot 2026-10-23 105533" src="https://github.com/user-attachments/assets/2f5fc76d-e934-46c8-890d-ad8ee116f2ba" />


This captures the full network picture: interface addresses, subnet masks, the default gateway, and configured DNS servers. An attacker uses this to understand what network segments the host can reach, identify the gateway for outbound connectivity, and figure out internal naming infrastructure for further lateral movement.

MITRE ATT&CK: T1016 (System Network Configuration Discovery)

Command 9 — Firewall Policies
bash
sudo iptables -L -n -v > /tmp/enumeration/09_firewall.txt

Required sudo elevation.

<img width="1219" height="259" alt="Screenshot 2026-10-23 105638" src="https://github.com/user-attachments/assets/cdddaa15-b8f3-418b-b7e9-24bb0a1274db" />


The output shows the INPUT, FORWARD, and OUTPUT chains along with any rules filtering traffic. All three chains show a default ACCEPT policy with no rules in place, meaning there is no host-based firewall blocking inbound or outbound connections. An attacker uses this to confirm they can freely exfiltrate data or establish reverse shells without being blocked locally.

MITRE ATT&CK: T1518.001 (Software Discovery: Security Software Discovery)

Command 10 — ARP Table
bash
ip neigh > /tmp/enumeration/10_arp_table.txt

<img width="905" height="121" alt="Screenshot 2026-10-23 105709" src="https://github.com/user-attachments/assets/e8f421cd-2ea3-4840-a9d2-ab93f4d8bbc2" />


The ARP table shows IP-to-MAC address mappings for hosts the system has recently communicated with. An attacker uses this to discover other live hosts on the same local subnet without sending any additional network traffic, which helps map the environment for lateral movement targets.

MITRE ATT&CK: T1016 (System Network Configuration Discovery)

Command 11 — SMB Sessions
bash
sudo smbstatus > /tmp/enumeration/11_smb_sessions.txt

Required sudo elevation.

<img width="1283" height="293" alt="Screenshot 2026-10-23 105754" src="https://github.com/user-attachments/assets/000615db-093b-419c-991a-6339fdd254f7" />


The output shows Samba is installed and running but no active SMB sessions or connected shares are present. An attacker checks this to find any active file share connections that could be hijacked or used to move files laterally across the network. The absence of sessions here means Samba is available but not currently in use.

MITRE ATT&CK: T1049 (System Network Connections Discovery)

Command 12 — System Information
bash
uname -a > /tmp/enumeration/12_system_info.txt

<img width="997" height="83" alt="Screenshot 2026-10-23 105817" src="https://github.com/user-attachments/assets/d94f0a45-07a0-4590-9a8d-f8dd4d79b02e" />


This returns the kernel name, hostname, kernel version, build date, architecture, and operating system. An attacker uses this to identify the exact kernel version and look up known public exploits, and to confirm the architecture for selecting the right exploit payloads or compiled binaries.

MITRE ATT&CK: T1082 (System Information Discovery)

Command 13 — Sudo Privileges
bash
sudo -l > /tmp/enumeration/13_sudo_privileges.txt

<img width="1060" height="226" alt="Screenshot 2026-10-23 110944" src="https://github.com/user-attachments/assets/e000d9a2-bce7-402d-8ce5-e61036c7573d" />


This lists every sudo rule that applies to the current user, including any NOPASSWD entries that allow privilege escalation without a password. In this case the output showed (ALL : ALL) ALL, meaning champuser can run any command as any user on the system. An attacker finding this immediately has a trivial path to full root access.

MITRE ATT&CK: T1033 (System Owner/User Discovery), T1548.003 (Abuse Elevation Control Mechanism: Sudo and Sudo Caching)

Command 14 — Logged-In Users and Sessions
bash
w > /tmp/enumeration/14_logged_in_users.txt

<img width="1313" height="122" alt="Screenshot 2026-10-23 111317" src="https://github.com/user-attachments/assets/d79b0a5b-7134-4d6c-b496-1dd60d48d897" />


The w command shows who is currently logged into the system, what terminal they are on, where they logged in from, how long they have been idle, and what command they are currently running. An attacker uses this to understand who else is active on the host and avoid detection by staying quiet when administrators are present.

MITRE ATT&CK: T1033 (System Owner/User Discovery)

Command 15 — Shell Command History
bash
cat ~/.zsh_history > /tmp/enumeration/15_shell_history.txt

<img width="1148" height="685" alt="Screenshot 2026-10-23 112150" src="https://github.com/user-attachments/assets/a4d6b396-b771-4843-bbe7-4bbe1a99c971" />


Command history reveals what the user has been doing on the system — previous commands, file paths, credentials that may have been passed on the command line, and tools that have been used. An attacker reads this to find passwords, internal hostnames, and scripts that might reveal sensitive infrastructure details. Kali uses zsh by default so the history lives in .zsh_history rather than .bash_history.

MITRE ATT&CK: T1552.003 (Unsecured Credentials: Bash History)

Command 16 — Environment Variables
bash
env > /tmp/enumeration/16_env_variables.txt

<img width="1343" height="621" alt="Screenshot 2026-10-23 111957" src="https://github.com/user-attachments/assets/eb8a6179-6efd-4e5e-a6af-2498bce0466c" />


Environment variables can expose credentials, API keys, configuration paths, and the current user’s shell and home directory. An attacker checks these for secrets that developers or administrators may have set in the environment rather than in config files, as well as paths that could be abused for privilege escalation.

MITRE ATT&CK: T1552.007 (Unsecured Credentials: Container API)

Command 17 — SUID and SGID Binaries
bash
find / -perm -4000 -o -perm -2000 2>/dev/null > /tmp/enumeration/17_suid_sgid.txt

<img width="1016" height="644" alt="Screenshot 2026-10-23 112443" src="https://github.com/user-attachments/assets/d37bf3a8-9ded-4c0f-ad49-1987c6ea7768" />


SUID and SGID binaries run with the permissions of their owner rather than the user executing them. An attacker looks for any non-standard or misconfigured binaries in this list that can be abused to execute code as root, which is one of the most common local privilege escalation techniques on Linux.

MITRE ATT&CK: T1548.001 (Abuse Elevation Control Mechanism: Setuid and Setgid)

Command 18 — File Capabilities
bash
getcap -r / 2>/dev/null > /tmp/enumeration/18_file_capabilities.txt

<img width="1180" height="195" alt="Screenshot 2026-10-23 112539" src="https://github.com/user-attachments/assets/75e2049b-8b5f-448c-828b-c112849651e1" />


Linux capabilities allow specific elevated privileges to be granted to binaries without giving them full SUID root. An attacker looks for binaries with capabilities like cap_setuid or cap_net_raw that can be abused to escalate privileges or perform restricted network operations without needing a root shell.

MITRE ATT&CK: T1548.001 (Abuse Elevation Control Mechanism: Setuid and Setgid)

Command 19 — Scheduled Tasks
bash
cat /etc/crontab && ls /etc/cron.d/ && systemctl list-timers --all > /tmp/enumeration/19_scheduled_tasks.txt

<img width="1135" height="493" alt="Screenshot 2026-10-23 112649" src="https://github.com/user-attachments/assets/1fe6dad2-f50f-4759-bed3-113ae5315092" />
<img width="1328" height="316" alt="Screenshot 2026-10-23 112706" src="https://github.com/user-attachments/assets/09e81ca3-f20b-41f5-b74a-4f13a1af27a1" />


Cron jobs and systemd timers run commands automatically on a schedule, often as root. An attacker looks for jobs that reference world-writable scripts or directories, missing binaries, or wildcard arguments that can be hijacked to execute arbitrary code on the next scheduled run.

MITRE ATT&CK: T1053.003 (Scheduled Task/Job: Cron)

Command 20 — Security Tools and EDR Agents
bash
ps aux | grep -E 'falco|crowdstrike|sentinel|cylance|carbon|splunk|osquery|wazuh|aide' > /tmp/enumeration/20_security_tools.txt

<img width="1228" height="226" alt="Screenshot 2026-10-23 112856" src="https://github.com/user-attachments/assets/62de0b8c-5f2d-4790-9ed3-d5ea0e2d8372" />


This searches running processes for known security tools, EDR agents, and monitoring software. An attacker uses this to understand what defenses are in place before proceeding further, and to decide whether to operate more carefully or attempt to disable any detection tools that are running.

MITRE ATT&CK: T1518.001 (Software Discovery: Security Software Discovery)

Command 21 — Installed Software Package Inventory
bash
dpkg -l > /tmp/enumeration/21_installed_packages.txt

<img width="1425" height="775" alt="Screenshot 2026-10-24 105618" src="https://github.com/user-attachments/assets/43a1825f-9805-427e-afb3-a86df993a318" />


This lists every package installed on the system along with its version number and a short description. An attacker uses this to identify outdated software with known CVEs, find offensive tools already installed on the host, and understand what the system is used for based on what is installed.

MITRE ATT&CK: T1518 (Software Discovery)

Command 22 — Kernel Version and Build Information
bash
uname -r && cat /proc/version > /tmp/enumeration/22_kernel_version.txt

<img width="1398" height="245" alt="Screenshot 2026-10-24 105659" src="https://github.com/user-attachments/assets/b93fe3c7-a880-4edd-aa38-7929afd4b4c2" />


This reveals the exact kernel version and build string. An attacker uses this to search for known kernel exploits specific to that version, particularly local privilege escalation vulnerabilities that can take a standard user account to root without needing any credentials.

MITRE ATT&CK: T1082 (System Information Discovery)

Command 23 — Mounted Filesystems and Disk Space
bash
df -h && mount > /tmp/enumeration/23_mounted_filesystems.txt

<img width="1388" height="737" alt="Screenshot 2026-10-24 105741" src="https://github.com/user-attachments/assets/3e34ef48-d498-4229-b05f-fee7f00afeec" />


This shows all mounted filesystems, their sizes, usage, and mount options. An attacker uses this to find NFS mounts from other hosts, identify filesystems mounted with insecure options like nosuid or noexec being absent, and locate large storage volumes that may contain valuable data worth exfiltrating.

MITRE ATT&CK: T1082 (System Information Discovery)

Command 24 — SSH Keys and Configuration
bash
find / -name "authorized_keys" -o -name "id_rsa" -o -name "id_rsa.pub" 2>/dev/null > /tmp/enumeration/24_ssh_keys.txt && cat /etc/ssh/sshd_config >> /tmp/enumeration/24_ssh_keys.txt

<img width="1349" height="760" alt="Screenshot 2026-10-24 110312" src="https://github.com/user-attachments/assets/01eb5148-fafa-4867-affa-16a6eb2432e9" />


This searches the filesystem for SSH private keys and authorized_keys files, then appends the SSH server configuration. No SSH keys were found on this host. The sshd_config was captured as a second append command since the initial find produced no results. An attacker finding private keys can use them to authenticate to other systems without a password, while the server config reveals whether root login is permitted or password authentication is enabled.

MITRE ATT&CK: T1552.004 (Unsecured Credentials: Private Keys)

Command 25 — Password Hash Store
bash
ls -la /etc/shadow > /tmp/enumeration/25_password_hashes.txt

<img width="1054" height="122" alt="Screenshot 2026-10-24 110427" src="https://github.com/user-attachments/assets/0a528ca4-e8ca-41ee-9e48-1939d74e0dfd" />


The output shows /etc/shadow is owned by root and readable only by root and the shadow group, with permissions of -rw-r-----. As a standard user, champuser cannot read the actual password hashes. An attacker notes this and would need to escalate privileges first before attempting to extract and crack the hashes offline.

MITRE ATT&CK: T1003.008 (OS Credential Dumping: /etc/passwd and /etc/shadow)

Command 26 — Authentication Events and Failed Logins
bash
sudo journalctl -u ssh --since "1 week ago" | grep -i "failed\|invalid" | tail -20 > /tmp/enumeration/26_auth_events.txt

<img width="1166" height="168" alt="Screenshot 2026-10-24 110612" src="https://github.com/user-attachments/assets/4a139ef8-6616-4e57-89b5-204d7cf15f26" />


This queries the systemd journal for failed SSH authentication events from the past week. Kali uses journald rather than traditional log files so /var/log/auth.log does not exist on this system. The empty output indicates no failed SSH login attempts were recorded in the past week, which tells an attacker that SSH brute force activity has not been occurring against this host.

MITRE ATT&CK: T1110 (Brute Force)

Command 27 — Running Containers and Docker Socket
bash
docker ps 2>/dev/null > /tmp/enumeration/27_containers.txt && ls -la /var/run/docker.sock 2>/dev/null >> /tmp/enumeration/27_containers.txt

<img width="1399" height="121" alt="Screenshot 2026-10-24 110714" src="https://github.com/user-attachments/assets/497a78ce-e698-45a7-bbbf-09228a4178f2" />


This checks for running containers and the presence of the Docker socket. The empty output confirms Docker is not running and the socket does not exist on this host. An attacker checks this because access to the Docker socket is equivalent to root access — it can be used to mount the host filesystem inside a container and escape any restrictions on the current account.

MITRE ATT&CK: T1611 (Escape to Host)

Command 28 — SELinux and AppArmor Status
bash
sestatus 2>/dev/null > /tmp/enumeration/28_selinux_apparmor.txt && apparmor_status 2>/dev/null >> /tmp/enumeration/28_selinux_apparmor.txt

<img width="1227" height="197" alt="Screenshot 2026-10-24 111026" src="https://github.com/user-attachments/assets/7c1bdaf8-adfa-4f20-beea-6a30eaaec708" />


This checks whether SELinux or AppArmor mandatory access control frameworks are active. The output showed that SELinux is not installed and AppArmor prompted for installation, confirming neither MAC framework is enforcing any policies on this host. An attacker finding no MAC enforcement can move, read, and write files without the additional restrictions these systems impose.

MITRE ATT&CK: T1518.001 (Software Discovery: Security Software Discovery)

Command 29 — Exported NFS Shares
bash
showmount -e localhost 2>/dev/null > /tmp/enumeration/29_nfs_shares.txt

<img width="851" height="179" alt="Screenshot 2026-10-24 111351" src="https://github.com/user-attachments/assets/c15c35c4-fd7f-4259-a655-5b7c3c802efe" />


This queries the local NFS server for any exported shares. The empty output confirms no NFS shares are configured on this host. An attacker checks for NFS exports because shares configured with no_root_squash allow a remote root user to access files as root, and world-readable exports may expose sensitive data to anyone on the network.

MITRE ATT&CK: T1135 (Network Share Discovery)

Command 30 — Hostname and Domain Membership
bash
hostname -f > /tmp/enumeration/30_hostname.txt && cat /etc/hosts >> /tmp/enumeration/30_hostname.txt

<img width="954" height="271" alt="Screenshot 2026-10-24 111837" src="https://github.com/user-attachments/assets/3c3c560a-8ee4-4b9e-bd7a-97a2975e8e92" />

The hostname is kali. The FQDN lookup failed due to a DNS resolution issue on this host, which was consistent throughout the lab session. The /etc/hosts file was captured to show static name mappings. An attacker uses this to understand the host’s identity within the network, determine whether it is domain-joined, and identify other hosts referenced in the local hosts file.

MITRE ATT&CK: T1082 (System Information Discovery)

Command 31 — World-Writable Files and Directories
bash
find /tmp /var/tmp /usr/share -perm -0002 -type f 2>/dev/null > /tmp/enumeration/31_world_writable.txt

<img width="956" height="147" alt="Screenshot 2026-10-24 111925" src="https://github.com/user-attachments/assets/40630a1c-5ecc-45f2-9cab-9909ac3f8ce9" />

This searches common staging directories for files that any user can write to. The empty output means no world-writable files were found in those locations. An attacker looks for these because a world-writable script or binary that runs as root or another privileged user is a straightforward privilege escalation path.

MITRE ATT&CK: T1222.002 (File and Directory Permissions Modification: Linux and Mac File and Directory Permissions Modification)

Command 32 — Files Opened by Running Processes
bash
sudo lsof -nP 2>/dev/null | grep deleted > /tmp/enumeration/32_open_files.txt


<img width="1309" height="715" alt="Screenshot 2026-10-24 112007" src="https://github.com/user-attachments/assets/6e29fdc6-2752-4d95-bd15-02f5e16d7b4d" />

This lists files that are currently open by running processes but have been deleted from the filesystem. An attacker uses this to find sensitive files that were deleted but are still being read by a process, recover file descriptors from memory, and identify temporary files that may contain credentials or configuration data that the owner thought was gone.

MITRE ATT&CK: T1083 (File and Directory Discovery)

Additional Research — 5 Additional LOLBin Commands


Additional Command 1 — Block Device Listing
bash
lsblk

<img width="376" height="145" alt="Screenshot 2026-10-24 115939" src="https://github.com/user-attachments/assets/80f90ce5-d4ca-44c0-9d17-47edb871e8e9" />

Lists all block devices including disks, partitions, and their mount points in a tree format. An attacker uses this to identify additional storage devices that may not be mounted, find USB drives or external media that could contain sensitive data, and map out the full storage layout of the target system without needing root access.

MITRE ATT&CK: T1082 (System Information Discovery)

Additional Command 2 — Login History
bash
last

<img width="658" height="101" alt="Screenshot 2026-10-24 115943" src="https://github.com/user-attachments/assets/1d665f50-296a-4b81-b525-79d87adcec83" />

Shows a full history of user logins, logouts, reboots, and the source IP of remote sessions pulled from /var/log/wtmp. An attacker uses this to understand usage patterns, identify other accounts that regularly access the system, find remote IP addresses of administrators to target, and determine when the system is least likely to have active users.

MITRE ATT&CK: T1033 (System Owner/User Discovery)

Additional Command 3 — Routing Table
bash
netstat -rn

<img width="719" height="117" alt="Screenshot 2026-10-24 115949" src="https://github.com/user-attachments/assets/085789b0-984c-4eeb-911e-20a5bf86da11" />

Displays the kernel routing table showing all network routes, gateways, and interfaces. An attacker uses this to map internal network subnets reachable from the host, identify pivot points for lateral movement, and find routes to otherwise isolated network segments that may not be visible from outside the host.

MITRE ATT&CK: T1016 (System Network Configuration Discovery)

Additional Command 4 — Kernel ARP Table via /proc
bash
cat /proc/net/arp

<img width="731" height="114" alt="Screenshot 2026-10-24 115958" src="https://github.com/user-attachments/assets/81218fa8-cae1-47bc-9e1a-b83df4c242fd" />

Reads the ARP cache directly from the kernel’s proc filesystem without invoking any external binary. An attacker uses this as a stealthier alternative to ip neigh or arp since it reads a virtual file rather than spawning a process, making it harder to detect in environments that monitor process execution for suspicious commands.

MITRE ATT&CK: T1016 (System Network Configuration Discovery)

Additional Command 5 — Scripts and Config Files in Home Directories
bash
find /home -name "*.sh" -o -name "*.py" -o -name "*.conf" 2>/dev/null

<img width="819" height="186" alt="Screenshot 2026-10-24 120020" src="https://github.com/user-attachments/assets/e7a4719f-d9a2-4d69-9402-b9d077edd393" />

Searches all home directories for shell scripts, Python scripts, and configuration files. An attacker uses this to find automation scripts that may contain hardcoded credentials, configuration files with API keys or database passwords, and custom scripts that reveal internal infrastructure details or provide a path to privilege escalation.

MITRE ATT&CK: T1552.001 (Unsecured Credentials: Credentials in Files)