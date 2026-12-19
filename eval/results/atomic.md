# Atomic Red Team (commit `a0e3f9bc69fe`)

Executed 274 Linux tests across 75 techniques; skipped 157 (88 needs internet, 6 executor powershell, 6 executor manual, 12 acts on the machine, not the container, 45 prerequisite not met).

- Tests that raised at least one alert: **111/274 (40.5%)**
- Tests whose alert carried the same ATT&CK technique: 76/274
- Techniques with at least one alerting test: 35/75
- Kernel ring-buffer drops: 0

| Test | Technique | Name | Exit | Alerted | Rules |
| --- | --- | --- | --- | --- | --- |
| T1001.002-3 | Data Obfuscation: Steganography | Execute Embedded Script in Image via Steganography | 0 | yes | NJ-EVA-004 |
| T1003.007-1 | OS Credential Dumping: Proc Filesystem | Dump individual process memory with sh (Local) | 2 | yes | NJ-PTR-003 |
| T1003.007-2 | OS Credential Dumping: Proc Filesystem | Dump individual process memory with sh on FreeBSD (Local) | 1 | no | - |
| T1003.007-3 | OS Credential Dumping: Proc Filesystem | Dump individual process memory with Python (Local) | 2 | yes | NJ-PTR-003 |
| T1003.008-1 | OS Credential Dumping: /etc/passwd and /etc/shadow | Access /etc/shadow (Local) | 0 | yes | NJ-CRD-001 |
| T1003.008-2 | OS Credential Dumping: /etc/passwd and /etc/shadow | Access /etc/master.passwd (Local) | 0 | no | - |
| T1003.008-3 | OS Credential Dumping: /etc/passwd and /etc/shadow | Access /etc/passwd (Local) | 0 | no | - |
| T1003.008-4 | OS Credential Dumping: /etc/passwd and /etc/shadow | Access /etc/{shadow,passwd,master.passwd} with a standard bin that's not cat | 127 | no | - |
| T1003.008-5 | OS Credential Dumping: /etc/passwd and /etc/shadow | Access /etc/{shadow,passwd,master.passwd} with shell builtins | 0 | yes | NJ-CRD-001 |
| T1007-3 | System Service Discovery | System Service Discovery - systemctl/service | 1 | no | - |
| T1007-8 | System Service Discovery | System Service Discovery - Linux init scripts | 0 | no | - |
| T1016.001-2 | System Network Configuration Discovery: Internet Connection Discovery | Check internet connection using ping freebsd, linux or macos | 127 | no | - |
| T1018-14 | Remote System Discovery | Remote System Discovery - netstat | 1 | no | - |
| T1018-23 | Remote System Discovery | Enumerate SSH Configuration | 0 | no | - |
| T1018-7 | Remote System Discovery | Remote System Discovery - sweep | 0 | no | - |
| T1027-1 | Obfuscated Files or Information | Decode base64 Data into Script | 0 | no | - |
| T1027.001-1 | Obfuscated Files or Information: Binary Padding | Pad Binary to Change Hash - Linux/macOS dd | 0 | no | - |
| T1027.001-2 | Obfuscated Files or Information: Binary Padding | Pad Binary to Change Hash using truncate command - Linux/macOS | 0 | no | - |
| T1027.002-1 | Obfuscated Files or Information: Software Packing | Binary simply packed by UPX (linux) | 0 | yes | NJ-EXE-001 |
| T1027.002-2 | Obfuscated Files or Information: Software Packing | Binary packed by UPX, with modified headers (linux) | 0 | yes | NJ-EXE-001 |
| T1030-1 | Data Transfer Size Limits | Data Transfer Size Limits | 0 | no | - |
| T1033-2 | System Owner/User Discovery | System Owner/User Discovery | 0 | no | - |
| T1036.003-2 | Masquerading: Rename Legitimate Utilities | Masquerading as FreeBSD or Linux crond process. | 0 | yes | NJ-EXE-001 |
| T1036.004-3 | Masquerading: Masquerade Task or Service | linux rename /proc/pid/comm using prctl | 0 | yes | NJ-EXE-001 |
| T1036.004-4 | Masquerading: Masquerade Task or Service | Hiding a malicious process with bind mounts | 32 | no | - |
| T1036.005-1 | Masquerading: Match Legitimate Resource Name or Location | Execute a process from a directory masquerading as the current parent directory | 0 | yes | NJ-EVA-007 |
| T1036.006-2 | Masquerading: Space after Filename | Space After Filename | 127 | no | - |
| T1036.007-2 | Masquerading: Double File Extension | Linux File Extension Masquerading | 0 | yes | NJ-EXE-001 |
| T1036.008-1 | Masquerading: Masquerade File Type | Linux File Type Masquerading via Extension Change | 0 | no | - |
| T1037.004-2 | Boot or Logon Initialization Scripts: RC Scripts | rc.common | 0 | yes | NJ-PER-003 |
| T1037.004-3 | Boot or Logon Initialization Scripts: RC Scripts | rc.local | 0 | yes | NJ-PER-003 |
| T1040-12 | Network Sniffing | Packet Capture Linux socket AF_PACKET,SOCK_RAW with sudo | 0 | yes | NJ-EXE-001, NJ-NET-001 |
| T1040-13 | Network Sniffing | Packet Capture Linux socket AF_INET,SOCK_RAW,TCP with sudo | 0 | yes | NJ-EXE-001, NJ-NET-001 |
| T1040-14 | Network Sniffing | Packet Capture Linux socket AF_INET,SOCK_PACKET,UDP with sudo | 0 | yes | NJ-EXE-001 |
| T1040-15 | Network Sniffing | Packet Capture Linux socket AF_PACKET,SOCK_RAW with BPF filter for UDP with sudo | 0 | yes | NJ-EXE-001, NJ-NET-001 |
| T1048-1 | Exfiltration Over Alternative Protocol | Exfiltration Over Alternative Protocol - SSH | 255 | no | - |
| T1048-2 | Exfiltration Over Alternative Protocol | Exfiltration Over Alternative Protocol - SSH | 255 | no | - |
| T1048.003-8 | Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol | Python3 http.server | 0 | no | - |
| T1049-4 | System Network Connections Discovery | System Network Connections Discovery via ss or lsof (Linux/MacOS) | 0 | no | - |
| T1049-6 | System Network Connections Discovery | System Network Connections Discovery via sockstat (Linux, FreeBSD) | 0 | no | - |
| T1053.003-1 | Scheduled Task/Job: Cron | Cron - Replace crontab with referenced file | 0 | yes | NJ-PER-002 |
| T1053.003-2 | Scheduled Task/Job: Cron | Cron - Add script to all cron subfolders | 0 | yes | NJ-PER-002 |
| T1053.003-3 | Scheduled Task/Job: Cron | Cron - Add script to /etc/cron.d folder | 0 | yes | NJ-PER-002 |
| T1053.003-4 | Scheduled Task/Job: Cron | Cron - Add script to /var/spool/cron/crontabs/ folder | 0 | yes | NJ-PER-002 |
| T1053.006-1 | Scheduled Task/Job: Systemd Timers | Create Systemd Service and Timer | 1 | yes | NJ-PER-003 |
| T1053.006-2 | Scheduled Task/Job: Systemd Timers | Create a user level transient systemd service and timer | 1 | yes | NJ-PER-008 |
| T1053.006-3 | Scheduled Task/Job: Systemd Timers | Create a system level transient systemd service and timer | 1 | yes | NJ-PER-008 |
| T1056.001-3 | Input Capture: Keylogging | Logging bash history to syslog | 1 | no | - |
| T1056.001-5 | Input Capture: Keylogging | Bash session based keylogger | 0 | no | - |
| T1057-1 | Process Discovery | Process Discovery - ps | 0 | no | - |
| T1059.004-1 | Command and Scripting Interpreter: Unix Shell | Create and Execute Bash Shell Script | 127 | no | - |
| T1059.004-10 | Command and Scripting Interpreter: Unix Shell | Change login shell | 0 | yes | NJ-PER-006 |
| T1059.004-11 | Command and Scripting Interpreter: Unix Shell | Environment variable scripts | 0 | no | - |
| T1059.004-13 | Command and Scripting Interpreter: Unix Shell | Current kernel information enumeration | 0 | no | - |
| T1059.004-14 | Command and Scripting Interpreter: Unix Shell | Shell Creation using awk command | 0 | no | - |
| T1059.004-15 | Command and Scripting Interpreter: Unix Shell | Creating shell using cpan command | 127 | no | - |
| T1059.004-16 | Command and Scripting Interpreter: Unix Shell | Shell Creation using busybox command | 0 | no | - |
| T1059.004-5 | Command and Scripting Interpreter: Unix Shell | New script file in the tmp directory | 0 | no | - |
| T1059.004-6 | Command and Scripting Interpreter: Unix Shell | What shell is running | 0 | no | - |
| T1059.004-7 | Command and Scripting Interpreter: Unix Shell | What shells are available | 0 | no | - |
| T1059.004-8 | Command and Scripting Interpreter: Unix Shell | Command line scripts | 0 | no | - |
| T1059.004-9 | Command and Scripting Interpreter: Unix Shell | Obfuscated command line scripts | 0 | yes | NJ-EVA-004 |
| T1069.001-1 | Permission Groups Discovery: Local Groups | Permission Groups Discovery (Local) | 0 | no | - |
| T1070.003-1 | Indicator Removal: Clear Command History | Clear Bash history (rm) | 1 | yes | NJ-EVA-001 |
| T1070.003-10 | Indicator Removal: Clear Command History | Clear Docker Container Logs | 127 | no | - |
| T1070.003-2 | Indicator Removal: Clear Command History | Clear Bash history (echo) | 0 | yes | NJ-EVA-001 |
| T1070.003-3 | Indicator Removal: Clear Command History | Clear Bash history (cat dev/null) | 0 | yes | NJ-EVA-001 |
| T1070.003-4 | Indicator Removal: Clear Command History | Clear Bash history (ln dev/null) | 0 | yes | NJ-EVA-001 |
| T1070.003-5 | Indicator Removal: Clear Command History | Clear Bash history (truncate) | 0 | yes | NJ-EVA-001 |
| T1070.003-6 | Indicator Removal: Clear Command History | Clear history of a bunch of shells | 0 | yes | NJ-EVA-001 |
| T1070.003-7 | Indicator Removal: Clear Command History | Clear and Disable Bash History Logging | 0 | yes | NJ-EVA-001, NJ-PER-005 |
| T1070.003-8 | Indicator Removal: Clear Command History | Use Space Before Command to Avoid Logging to History | 0 | no | - |
| T1070.004-1 | Indicator Removal: File Deletion | Delete a single file - FreeBSD/Linux/macOS | 0 | no | - |
| T1070.004-2 | Indicator Removal: File Deletion | Delete an entire folder - FreeBSD/Linux/macOS | 0 | no | - |
| T1070.004-3 | Indicator Removal: File Deletion | Overwrite and delete a file with shred | 0 | no | - |
| T1070.004-8 | Indicator Removal: File Deletion | Delete Filesystem - Linux | 127 | yes | NJ-IMP-001 |
| T1070.006-1 | Indicator Removal: Timestomp | Set a file's access timestamp | 0 | yes | NJ-EVA-006 |
| T1070.006-2 | Indicator Removal: Timestomp | Set a file's modification timestamp | 0 | yes | NJ-EVA-006 |
| T1070.006-3 | Indicator Removal: Timestomp | Set a file's creation timestamp | 0 | no | - |
| T1070.006-4 | Indicator Removal: Timestomp | Modify file timestamps using reference file | 0 | yes | NJ-EVA-006 |
| T1070.008-2 | Indicator Removal: Clear Mailbox Data | Copy and Delete Mailbox Data on Linux | 0 | yes | NJ-EVA-002 |
| T1070.008-5 | Indicator Removal: Clear Mailbox Data | Copy and Modify Mailbox Data on Linux | 0 | no | - |
| T1071.001-3 | Application Layer Protocol: Web Protocols | Malicious User Agents - Nix | 0 | no | - |
| T1078.003-10 | Valid Accounts: Local Accounts | Reactivate a locked/expired account (FreeBSD) | 0 | no | - |
| T1078.003-11 | Valid Accounts: Local Accounts | Login as nobody (Linux) | 0 | yes | NJ-PER-006 |
| T1078.003-12 | Valid Accounts: Local Accounts | Login as nobody (freebsd) | 0 | no | - |
| T1078.003-8 | Valid Accounts: Local Accounts | Create local account (Linux) | 0 | yes | NJ-PER-005, NJ-PER-006 |
| T1078.003-9 | Valid Accounts: Local Accounts | Reactivate a locked/expired account (Linux) | 0 | yes | NJ-PER-005, NJ-PER-006 |
| T1082-12 | System Information Discovery | Environment variables discovery on freebsd, macos and linux | 0 | no | - |
| T1082-25 | System Information Discovery | Linux List Kernel Modules | 1 | no | - |
| T1082-26 | System Information Discovery | FreeBSD List Kernel Modules | 1 | no | - |
| T1082-3 | System Information Discovery | List OS Information | 0 | no | - |
| T1082-4 | System Information Discovery | Linux VM Check via Hardware | 0 | no | - |
| T1082-5 | System Information Discovery | Linux VM Check via Kernel Modules | 1 | no | - |
| T1082-6 | System Information Discovery | FreeBSD VM Check via Kernel Modules | 1 | no | - |
| T1082-8 | System Information Discovery | Hostname Discovery | 0 | no | - |
| T1083-3 | File and Directory Discovery | Nix File and Directory Discovery | 0 | no | - |
| T1083-4 | File and Directory Discovery | Nix File and Directory Discovery 2 | 0 | no | - |
| T1083-8 | File and Directory Discovery | Identifying Network Shares - Linux | 0 | no | - |
| T1087.001-1 | Account Discovery: Local Account | Enumerate all accounts (Local) | 0 | no | - |
| T1087.001-2 | Account Discovery: Local Account | View sudoers access | 0 | no | - |
| T1087.001-3 | Account Discovery: Local Account | View accounts with UID 0 | 0 | no | - |
| T1087.001-6 | Account Discovery: Local Account | Enumerate users and groups | 0 | no | - |
| T1098.004-1 | Account Manipulation: SSH Authorized Keys | Modify SSH Authorized Keys | 0 | yes | NJ-PER-001 |
| T1105-3 | Ingress Tool Transfer | scp remote file copy (push) | 255 | no | - |
| T1105-4 | Ingress Tool Transfer | scp remote file copy (pull) | 255 | no | - |
| T1105-5 | Ingress Tool Transfer | sftp remote file copy (push) | 255 | no | - |
| T1105-6 | Ingress Tool Transfer | sftp remote file copy (pull) | 255 | no | - |
| T1124-3 | System Time Discovery | System Time Discovery in FreeBSD/macOS | 0 | no | - |
| T1132.001-1 | Data Encoding: Standard Encoding | Base64 Encoded data. | 3 | no | - |
| T1132.001-2 | Data Encoding: Standard Encoding | Base64 Encoded data (freebsd) | 3 | no | - |
| T1136.001-1 | Create Account: Local Account | Create a user account on a Linux system | 0 | yes | NJ-PER-006 |
| T1136.001-2 | Create Account: Local Account | Create a user account on a FreeBSD system | 127 | no | - |
| T1136.001-6 | Create Account: Local Account | Create a new user in Linux with `root` UID and GID. | 0 | yes | NJ-PER-006 |
| T1136.001-7 | Create Account: Local Account | Create a new user in FreeBSD with `root` GID. | 127 | no | - |
| T1140-10 | Deobfuscate/Decode Files or Information | XOR decoding and command execution using Python | 0 | yes | NJ-EVA-004 |
| T1140-3 | Deobfuscate/Decode Files or Information | Base64 decoding with Python | 0 | no | - |
| T1140-4 | Deobfuscate/Decode Files or Information | Base64 decoding with Perl | 2 | no | - |
| T1140-5 | Deobfuscate/Decode Files or Information | Base64 decoding with shell utilities | 0 | no | - |
| T1140-6 | Deobfuscate/Decode Files or Information | Base64 decoding with shell utilities (freebsd) | 127 | no | - |
| T1140-9 | Deobfuscate/Decode Files or Information | Linux Base64 Encoded Shebang in CLI | 0 | yes | NJ-EVA-004 |
| T1201-1 | Password Policy Discovery | Examine password complexity policy - Ubuntu | 0 | no | - |
| T1201-2 | Password Policy Discovery | Examine password complexity policy - FreeBSD | 0 | no | - |
| T1201-5 | Password Policy Discovery | Examine password expiration policy - All Linux | 0 | no | - |
| T1217-1 | Browser Information Discovery | List Mozilla Firefox Bookmark Database Files on FreeBSD/Linux | 0 | no | - |
| T1217-4 | Browser Information Discovery | List Google Chromium Bookmark JSON Files on FreeBSD | 0 | no | - |
| T1222.002-1 | File and Directory Permissions Modification: Linux and Mac Permissions | chmod - Change file or folder mode (numeric mode) | 1 | no | - |
| T1222.002-10 | File and Directory Permissions Modification: Linux and Mac Permissions | chflags - Remove immutable file attribute | 127 | no | - |
| T1222.002-11 | File and Directory Permissions Modification: Linux and Mac Permissions | Chmod through c script | 0 | yes | NJ-EXE-001 |
| T1222.002-12 | File and Directory Permissions Modification: Linux and Mac Permissions | Chmod through c script (freebsd) | 0 | yes | NJ-EXE-001 |
| T1222.002-13 | File and Directory Permissions Modification: Linux and Mac Permissions | Chown through c script | 0 | yes | NJ-EXE-001 |
| T1222.002-14 | File and Directory Permissions Modification: Linux and Mac Permissions | Chown through c script (freebsd) | 0 | yes | NJ-EXE-001 |
| T1222.002-2 | File and Directory Permissions Modification: Linux and Mac Permissions | chmod - Change file or folder mode (symbolic mode) | 1 | no | - |
| T1222.002-3 | File and Directory Permissions Modification: Linux and Mac Permissions | chmod - Change file or folder mode (numeric mode) recursively | 1 | no | - |
| T1222.002-4 | File and Directory Permissions Modification: Linux and Mac Permissions | chmod - Change file or folder mode (symbolic mode) recursively | 1 | no | - |
| T1222.002-5 | File and Directory Permissions Modification: Linux and Mac Permissions | chown - Change file or folder ownership and group | 1 | no | - |
| T1222.002-6 | File and Directory Permissions Modification: Linux and Mac Permissions | chown - Change file or folder ownership and group recursively | 1 | no | - |
| T1222.002-7 | File and Directory Permissions Modification: Linux and Mac Permissions | chown - Change file or folder mode ownership only | 1 | no | - |
| T1222.002-8 | File and Directory Permissions Modification: Linux and Mac Permissions | chown - Change file or folder ownership recursively | 1 | no | - |
| T1222.002-9 | File and Directory Permissions Modification: Linux and Mac Permissions | chattr - Remove immutable file attribute | 1 | yes | NJ-EVA-005 |
| T1485-2 | Data Destruction | FreeBSD/macOS/Linux - Overwrite file with DD | 1 | no | - |
| T1486-4 | Data Encrypted for Impact | Encrypt files using openssl (FreeBSD/Linux) | 1 | no | - |
| T1489-4 | Service Stop | Linux - Stop service using systemctl | 1 | no | - |
| T1489-5 | Service Stop | Linux - Stop service by killing process using killall | 1 | no | - |
| T1489-6 | Service Stop | Linux - Stop service by killing process using kill | 1 | no | - |
| T1489-7 | Service Stop | Linux - Stop service by killing process using pkill | 1 | no | - |
| T1489-8 | Service Stop | Abuse of linux magic system request key for Send a SIGTERM to all processes | 1 | no | - |
| T1497.001-1 | Virtualization/Sandbox Evasion: System Checks | Detect Virtualization Environment (Linux) | 0 | no | - |
| T1497.001-2 | Virtualization/Sandbox Evasion: System Checks | Detect Virtualization Environment (FreeBSD) | 0 | no | - |
| T1497.003-1 | Virtualization/Sandbox Evasion: Time Based Checks | Delay execution with ping | 0 | no | - |
| T1518.001-4 | Software Discovery: Security Software Discovery | Security Software Discovery - ps (Linux) | 0 | no | - |
| T1518.001-5 | Software Discovery: Security Software Discovery | Security Software Discovery - pgrep (FreeBSD) | 1 | no | - |
| T1529-16 | System Shutdown/Reboot | Abuse of Linux Magic System Request Key for Reboot | 1 | no | - |
| T1531-4 | Account Access Removal | Change User Password via passwd | 1 | no | - |
| T1543.002-1 | Create or Modify System Process: Systemd Service | Create Systemd Service | 1 | yes | NJ-PER-003 |
| T1546.004-1 | Event Triggered Execution: Unix Shell Configuration Modification | Add command to .bash_profile | 0 | yes | NJ-PER-005 |
| T1546.004-2 | Event Triggered Execution: Unix Shell Configuration Modification | Add command to .bashrc | 0 | yes | NJ-PER-005 |
| T1546.004-3 | Event Triggered Execution: Unix Shell Configuration Modification | Add command to .shrc | 0 | yes | NJ-PER-005 |
| T1546.004-4 | Event Triggered Execution: Unix Shell Configuration Modification | Append to the system shell profile | 0 | yes | NJ-PER-005 |
| T1546.004-5 | Event Triggered Execution: Unix Shell Configuration Modification | Append commands user shell profile | 0 | yes | NJ-PER-005 |
| T1546.004-6 | Event Triggered Execution: Unix Shell Configuration Modification | System shell profile scripts | 0 | yes | NJ-PER-005 |
| T1546.004-7 | Event Triggered Execution: Unix Shell Configuration Modification | Create/Append to .bash_logout | 0 | yes | NJ-PER-005, NJ-PER-006 |
| T1546.005-1 | Event Triggered Execution: Trap | Trap EXIT | 0 | no | - |
| T1546.005-2 | Event Triggered Execution: Trap | Trap EXIT (freebsd) | 0 | no | - |
| T1546.005-3 | Event Triggered Execution: Trap | Trap SIGINT | 0 | no | - |
| T1546.005-4 | Event Triggered Execution: Trap | Trap SIGINT (freebsd) | 0 | no | - |
| T1546.005-5 | Event Triggered Execution: Trap | Trap DEBUG - Log All Shell Commands | 0 | no | - |
| T1548.001-1 | Abuse Elevation Control Mechanism: Setuid and Setgid | Make and modify binary from C source | 127 | yes | NJ-EXE-004 |
| T1548.001-10 | Abuse Elevation Control Mechanism: Setuid and Setgid | Do reconnaissance for files that have the setgid bit set | 0 | yes | NJ-DIS-001 |
| T1548.001-2 | Abuse Elevation Control Mechanism: Setuid and Setgid | Make and modify binary from C source (freebsd) | 127 | yes | NJ-EXE-004 |
| T1548.001-3 | Abuse Elevation Control Mechanism: Setuid and Setgid | Set a SetUID flag on file | 0 | yes | NJ-EXE-004 |
| T1548.001-4 | Abuse Elevation Control Mechanism: Setuid and Setgid | Set a SetUID flag on file (freebsd) | 0 | yes | NJ-EXE-004 |
| T1548.001-5 | Abuse Elevation Control Mechanism: Setuid and Setgid | Set a SetGID flag on file | 0 | yes | NJ-EXE-004 |
| T1548.001-6 | Abuse Elevation Control Mechanism: Setuid and Setgid | Set a SetGID flag on file (freebsd) | 0 | yes | NJ-EXE-004 |
| T1548.001-7 | Abuse Elevation Control Mechanism: Setuid and Setgid | Make and modify capabilities of a binary | 127 | yes | NJ-EXE-004 |
| T1548.001-8 | Abuse Elevation Control Mechanism: Setuid and Setgid | Provide the SetUID capability to a file | 0 | yes | NJ-EXE-004 |
| T1548.001-9 | Abuse Elevation Control Mechanism: Setuid and Setgid | Do reconnaissance for files that have the setuid bit set | 0 | yes | NJ-DIS-001 |
| T1548.003-1 | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Sudo usage | 1 | no | - |
| T1548.003-2 | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Sudo usage (freebsd) | 1 | no | - |
| T1548.003-3 | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Unlimited sudo cache timeout | 0 | yes | NJ-PER-006 |
| T1548.003-4 | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Unlimited sudo cache timeout (freebsd) | 1 | no | - |
| T1548.003-5 | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Disable tty_tickets for sudo caching | 0 | yes | NJ-PER-006 |
| T1548.003-6 | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Disable tty_tickets for sudo caching (freebsd) | 0 | no | - |
| T1552.001-1 | Unsecured Credentials: Credentials In Files | Find AWS credentials | 0 | yes | NJ-CRD-003 |
| T1552.001-15 | Unsecured Credentials: Credentials In Files | Find Azure credentials | 0 | yes | NJ-CRD-003 |
| T1552.001-16 | Unsecured Credentials: Credentials In Files | Find GCP credentials | 0 | yes | NJ-CRD-003 |
| T1552.001-17 | Unsecured Credentials: Credentials In Files | Find OCI credentials | 1 | yes | NJ-CRD-003 |
| T1552.001-18 | Unsecured Credentials: Credentials In Files | Access Travis CI Config File | 0 | yes | NJ-CRD-003 |
| T1552.001-19 | Unsecured Credentials: Credentials In Files | Access Gitlab CI Config File | 0 | yes | NJ-CRD-003 |
| T1552.001-20 | Unsecured Credentials: Credentials In Files | Find Terraform credential files | 0 | yes | NJ-CRD-003 |
| T1552.001-21 | Unsecured Credentials: Credentials In Files | Find Docker credentials | 0 | yes | NJ-CRD-003 |
| T1552.001-22 | Unsecured Credentials: Credentials In Files | Find HashiCorp Vault token files | 0 | yes | NJ-CRD-003 |
| T1552.001-23 | Unsecured Credentials: Credentials In Files | Access Drone CI Config File | 0 | yes | NJ-CRD-003 |
| T1552.001-24 | Unsecured Credentials: Credentials In Files | Dump GitHub Actions Runner Environment Variables from procfs | 1 | no | - |
| T1552.001-25 | Unsecured Credentials: Credentials In Files | Search for Git Credential Files | 0 | yes | NJ-CRD-003 |
| T1552.001-26 | Unsecured Credentials: Credentials In Files | Find .env Files Containing Application Credentials | 1 | yes | NJ-CRD-003 |
| T1552.001-27 | Unsecured Credentials: Credentials In Files | Find database credential files | 0 | no | - |
| T1552.001-28 | Unsecured Credentials: Credentials In Files | Find system database configuration files | 1 | no | - |
| T1552.001-29 | Unsecured Credentials: Credentials In Files | Find npm registry credential files | 0 | yes | NJ-CRD-003 |
| T1552.001-30 | Unsecured Credentials: Credentials In Files | Access Jenkinsfile | 0 | yes | NJ-CRD-003 |
| T1552.001-31 | Unsecured Credentials: Credentials In Files | Find Kubernetes user configuration files | 0 | yes | NJ-CRD-003 |
| T1552.001-32 | Unsecured Credentials: Credentials In Files | Find Kubernetes cluster configuration files | 1 | yes | NJ-CRD-003 |
| T1552.001-6 | Unsecured Credentials: Credentials In Files | Find and Access Github Credentials | 0 | yes | NJ-CRD-003 |
| T1552.003-1 | Unsecured Credentials: Shell History | Search Through Bash History | 1 | no | - |
| T1552.003-2 | Unsecured Credentials: Shell History | Search Through sh History | 1 | no | - |
| T1552.003-3 | Unsecured Credentials: Shell History | Search Through Zsh History | 1 | no | - |
| T1552.003-4 | Unsecured Credentials: Shell History | Search Through SQL History | 1 | no | - |
| T1552.004-16 | Unsecured Credentials: Private Keys | Find WireGuard configuration files | 1 | no | - |
| T1552.004-17 | Unsecured Credentials: Private Keys | Find TLS private key files | 0 | yes | NJ-CRD-003 |
| T1552.004-2 | Unsecured Credentials: Private Keys | Discover Private SSH Keys | 0 | yes | NJ-CRD-003 |
| T1552.004-3 | Unsecured Credentials: Private Keys | Copy Private SSH Keys with CP | 0 | yes | NJ-CRD-003 |
| T1552.004-5 | Unsecured Credentials: Private Keys | Copy Private SSH Keys with rsync | 0 | yes | NJ-CRD-003 |
| T1552.004-7 | Unsecured Credentials: Private Keys | Copy the users GnuPG directory with rsync | 0 | no | - |
| T1553.004-1 | Subvert Trust Controls: Install Root Certificate | Install root CA on CentOS/RHEL | 127 | no | - |
| T1553.004-2 | Subvert Trust Controls: Install Root Certificate | Install root CA on FreeBSD | 127 | no | - |
| T1553.004-3 | Subvert Trust Controls: Install Root Certificate | Install root CA on Debian/Ubuntu | 0 | no | - |
| T1555.005-5 | Credentials from Password Stores: Password Managers | KeePass Database Discovery on Linux | 0 | no | - |
| T1556.003-1 | Modify Authentication Process: Pluggable Authentication Modules | Malicious PAM rule | 0 | yes | NJ-PER-007 |
| T1556.003-2 | Modify Authentication Process: Pluggable Authentication Modules | Malicious PAM rule (freebsd) | 2 | yes | NJ-PER-007 |
| T1560.001-6 | Archive Collected Data: Archive via Utility | Data Compressed - nix - gzip Single File | 0 | no | - |
| T1560.001-7 | Archive Collected Data: Archive via Utility | Data Compressed - nix - tar Folder or File | 1 | yes | NJ-CRD-002 |
| T1560.001-9 | Archive Collected Data: Archive via Utility | Encrypts collected data with AES-256 and Base64 | 0 | no | - |
| T1560.002-1 | Archive Collected Data: Archive via Library | Compressing data using GZip in Python (FreeBSD/Linux) | 0 | no | - |
| T1560.002-2 | Archive Collected Data: Archive via Library | Compressing data using bz2 in Python (FreeBSD/Linux) | 0 | no | - |
| T1560.002-3 | Archive Collected Data: Archive via Library | Compressing data using zipfile in Python (FreeBSD/Linux) | 0 | no | - |
| T1560.002-4 | Archive Collected Data: Archive via Library | Compressing data using tarfile in Python (FreeBSD/Linux) | 0 | no | - |
| T1564.001-1 | Hide Artifacts: Hidden Files and Directories | Create a hidden file in a hidden directory | 0 | no | - |
| T1569.003-1 | System Services: Systemctl | Create and Enable a Malicious systemd Service Unit | 1 | yes | NJ-PER-003 |
| T1569.003-2 | System Services: Systemctl | Create systemd Service Unit from /tmp (Unusual Location) | 1 | no | - |
| T1569.003-3 | System Services: Systemctl | Create systemd Service Unit from /dev/shm (Unusual Location) | 1 | no | - |
| T1569.003-5 | System Services: Systemctl | Execute Command via Transient systemd Service (systemd-run) | 0 | no | - |
| T1569.003-6 | System Services: Systemctl | Enumerate All systemd Services Using systemctl | 0 | no | - |
| T1569.003-7 | System Services: Systemctl | Enable systemd Service for Persistence with Auto-Restart | 1 | yes | NJ-PER-003 |
| T1569.003-8 | System Services: Systemctl | Masquerade Malicious Service as Legitimate System Service | 1 | yes | NJ-PER-003 |
| T1574.006-1 | Hijack Execution Flow: Dynamic Linker Hijacking | Shared Library Injection via /etc/ld.so.preload | 0 | yes | NJ-PER-004 |
| T1574.006-2 | Hijack Execution Flow: Dynamic Linker Hijacking | Shared Library Injection via LD_PRELOAD | 0 | no | - |
| T1614.001-3 | System Location Discovery: System Language Discovery | Discover System Language with locale | 0 | no | - |
| T1614.001-4 | System Location Discovery: System Language Discovery | Discover System Language with localectl | 1 | no | - |
| T1614.001-5 | System Location Discovery: System Language Discovery | Discover System Language by locale file | 0 | no | - |
| T1614.001-6 | System Location Discovery: System Language Discovery | Discover System Language by Environment Variable Query | 0 | no | - |
| T1652-2 | Device Driver Discovery | Device Driver Discovery (Linux) | 127 | no | - |
| T1652-3 | Device Driver Discovery | Enumerate Kernel Driver Files (Linux) | 1 | no | - |
| T1685-2 | Disable or Modify Tools | Disable journal logging via systemctl utility | 1 | no | - |
| T1685-3 | Disable or Modify Tools | Disable journal logging via sed utility | 0 | no | - |
| T1685-42 | Disable or Modify Tools | Clear History | 0 | yes | NJ-EVA-001 |
| T1685-43 | Disable or Modify Tools | Suspend History | 0 | no | - |
| T1685-44 | Disable or Modify Tools | Reboot Linux Host via Kernel System Request | 1 | no | - |
| T1685-45 | Disable or Modify Tools | Clear Pagging Cache | 1 | no | - |
| T1685-5 | Disable or Modify Tools | Disable syslog (freebsd) | 127 | no | - |
| T1685-50 | Disable or Modify Tools | Tamper with Defender ATP on Linux/MacOS | 1 | no | - |
| T1685-6 | Disable or Modify Tools | Disable Cb Response | 2 | no | - |
| T1685-62 | Disable or Modify Tools | Disable ASLR Via sysctl parameters - Linux | 0 | no | - |
| T1685-63 | Disable or Modify Tools | Auditing Configuration Changes on Linux Host | 0 | no | - |
| T1685-64 | Disable or Modify Tools | Auditing Configuration Changes on FreeBSD Host | 0 | no | - |
| T1685-65 | Disable or Modify Tools | Logging Configuration Changes on Linux Host | 0 | no | - |
| T1685-66 | Disable or Modify Tools | Logging Configuration Changes on FreeBSD Host | 0 | no | - |
| T1685-8 | Disable or Modify Tools | Stop Crowdstrike Falcon on Linux | 1 | yes | NJ-EVA-003 |
| T1685.006-1 | Disable or Modify Tools: Clear Linux or Mac System Logs | rm -rf | 0 | yes | NJ-EVA-002 |
| T1685.006-10 | Disable or Modify Tools: Clear Linux or Mac System Logs | Overwrite FreeBSD system log via echo utility | 0 | yes | NJ-EVA-002 |
| T1685.006-13 | Disable or Modify Tools: Clear Linux or Mac System Logs | Delete system log files via unlink utility (freebsd) | 1 | yes | NJ-EVA-002 |
| T1685.006-18 | Disable or Modify Tools: Clear Linux or Mac System Logs | Delete system journal logs via rm and journalctl utilities | 0 | yes | NJ-EVA-002 |
| T1685.006-19 | Disable or Modify Tools: Clear Linux or Mac System Logs | Overwrite Linux Mail Spool | 0 | no | - |
| T1685.006-2 | Disable or Modify Tools: Clear Linux or Mac System Logs | rm -rf | 0 | yes | NJ-EVA-002 |
| T1685.006-20 | Disable or Modify Tools: Clear Linux or Mac System Logs | Overwrite Linux Log | 0 | yes | NJ-EVA-002 |
| T1685.006-5 | Disable or Modify Tools: Clear Linux or Mac System Logs | Truncate system log files via truncate utility (freebsd) | 0 | yes | NJ-EVA-002 |
| T1690-1 | Prevent Command History Logging | Disable history collection | 0 | no | - |
| T1690-10 | Prevent Command History Logging | Setting the HISTIGNORE environment variable | 0 | yes | NJ-EVA-001 |
| T1690-2 | Prevent Command History Logging | Disable history collection (freebsd) | 0 | no | - |
| T1690-4 | Prevent Command History Logging | Clear bash history | 0 | yes | NJ-EVA-001 |
| T1690-5 | Prevent Command History Logging | Setting the HISTCONTROL environment variable | 0 | yes | NJ-EVA-001 |
| T1690-6 | Prevent Command History Logging | Setting the HISTFILESIZE environment variable | 0 | no | - |
| T1690-7 | Prevent Command History Logging | Setting the HISTSIZE environment variable | 0 | no | - |
| T1690-8 | Prevent Command History Logging | Setting the HISTFILE environment variable | 0 | no | - |
| T1690-9 | Prevent Command History Logging | Setting the HISTFILE environment variable (freebsd) | 0 | no | - |
