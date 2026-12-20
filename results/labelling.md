# Labelling method (window level)

Security-Datasets recordings are recordings of one attack technique on a small lab domain; events are **not**
labelled. We derive labels per process and then per window. Sigma output is never used for labelling.

## 1. Attack processes (set M)
A process is identified by its Sysmon `ProcessGuid` within one recording file.

Seeds (ground truth from the recording's own metadata, `simulation.adversary_view` = the attacker's console):
- **S1 - C2 agent table** (Empire): rows `Name La IP Machine Username Process PID Delay LastSeen` are parsed. A row is used
  only if its machine is a host in the recording, its LastSeen date is within one day of the recording start (avoids PID
  reuse from older agents), and the process with that PID on that host has the listed process name. PID -> ProcessGuid uses
  every (GUID, PID) pair present in the raw events (Process/Source/Target/Parent fields), because many 2020-09 events lack
  `ProcessId`.
- **S2 - explicit PID mentions**: `PID: nnnn` / `PID nnnn` in the console text (PurpleSharp, herpaderping, over-pass-the-hash).
- **S3 - operator command lines**: a Sysmon process-creation event is a seed if its image name appears in the console text
  as a word and at least 60% of its argument tokens (length >= 3) appear in the console text.

- **S4 - manual seeds and implant images** (`src/manual_seeds.yaml`, every entry with its reason): for recordings where
  S1-S3 found nothing, the attacker process was identified by hand from the adversary view and the list of non-background
  processes (Covenant Grunt implant, Metasploit payload, Dumpert, MoveWMI, the WMI consumer host / remote PowerShell host
  that ran the attacker command, Task Manager used over RDP, and the only PowerShell process on the host when the view
  shows the attack ran in a PowerShell session/agent). In addition the implant binaries `grunthttp.exe`,
  `grunthttp2.exe` and `payload.exe` are seeds **in every recording** where they run: before this rule they were
  silently labelled benign in 14 recordings whose other seeds came from S1-S3.

Propagation (until no change): every child of a process in M (`ParentProcessGuid`), and every target of a
`CreateRemoteThread` (Sysmon 8) whose source is in M, is added to M. Process access (Sysmon 10) does **not** propagate
(otherwise LSASS would become malicious).

Result: 277 processes in M; by reason: {'child_of_malicious': 110, 'S3_cmdline': 70, 'S4_manual': 41, 'S1_agent_table': 40, 'S4_implant_image': 10, 'S2_pid_mention': 4, 'remote_thread_target': 2}.

## 2. Windows
Window = one process P in one recording: all events whose actor is P (PowerShell 4103/4104 and Security events are
attached to P through their process id -> ProcessGuid; for 4688 the actor is the creating process) + the process-creation events of P's direct children.
**Label = 1 if P is in M or P spawned a process in M** (i.e. the window contains part of the attack process chain).
Otherwise 0.

## 3. Exclusions
Recordings in which no process could be put in M (no agent table, the implant is not in the logs, or the attack ran
remotely without a matching process creation) are excluded from evaluation, because their attack activity would
otherwise be counted as benign. Excluded recording files (3):

| rec | title |
|---|---|
| SDWIN-200609225055_0 | MSF Record Mic |
| SDWIN-201219075059_0 | Remote Scheduled Task Modification |
| SDWIN-210427020247_0 | Export ADFS Database Configuration Remotely |

## 4. Benign data - honest note
There is no separate benign dataset. Benign windows are the background processes (svchost, services, WMI, Office
updates, search indexer, ...) recorded on the same hosts during the same short attack recordings. This is scarce and
narrow benign data: almost no benign interactive admin activity is present. Detectors that learn "user-launched shell
= attack" are rewarded by this data and would produce more false positives in a real environment.

## 6. Second dataset (Splunk attack_data, Atomic Red Team) - labelling
There is no attacker console in these recordings: the Atomic Red Team (ART) tests were started remotely by Ansible over
WinRM (`WinrsHost` -> `cmd` -> `powershell -EncodedCommand <exec_wrapper>`), and the test command arrives on stdin.
The same stage-04 code is used with two differences:
- **S3 text** = the commands of the public ART test definitions of the recording's technique(s) (executor command +
  cleanup command, `#{args}` replaced by their defaults, prefixed with the launcher Invoke-AtomicTest uses:
  `cmd.exe /c` or `powershell.exe -Command`). Techniques that were later removed from the ART repository are taken
  from the last version before their deletion.
- **S5 ART artifacts**: a process whose image or command line references the ART folder / repository
  (`AtomicRedTeam`, `atomic-red-team`, `ExternalPayloads`), that carries the AtomicTestHarnesses payload marker
  `Write-Host <UUID>` (also inside a base64 `-EncodedCommand`), or that is the Caldera `sandcat` agent.
Propagation, window labels and the exclusion of groups without any malicious window are the same as for OTRF.
The Ansible runner processes themselves are orchestration and are not seeds (their child that ran the test is labelled
malicious through the window rule "P spawned a process in M").

Manual check (by reading command lines): 45 of 45 random S3 seeds and 30 of 30 random S5 seeds were genuine test
actions. Honest caveat: the S5 patterns were designed after reading benign-labelled windows that fired high-severity
Sigma rules (S5 itself does not use Sigma). Many remaining test runs are variants that neither the published commands
nor the ART markers catch (renamed binaries such as `notrundll32.exe`, manual runs from Explorer / PowerShell ISE,
Raccine / AdvancedRun / CHM tests); no further label rules were added from that list, because they were found through
Sigma hits. **Residual noise, estimated without rules:** a random sample of 100 benign-labelled Splunk windows was
classified by hand (`splunk_benign_sample_manual.csv`): splunk_forwarder 41, windows_background 33, remote_admin_automation 23, ambiguous 2, missed_attack 1. So roughly 1-3 % of benign Splunk windows are
missed attack processes; this lowers the measured precision of every detector, rule-based ones most.
Benign Splunk activity includes legitimate remote administration (Ansible over WinRM, AWS SSM agent) that many Sigma
rules flag - realistic benign activity that the OTRF data lacks. Recordings kept: 50; with at least one malicious window: 48;
malicious processes by reason: {'child_of_malicious': 390, 'S3_cmdline': 325, 'S5_art_path': 196, 'S5_ath_marker': 125, 'S5_caldera_agent': 48}. One recording (T1018, an ART loop that pings a
whole subnet) contributes a large share of the malicious windows.

| rec | n_windows | n_mal | n_mal_self | seed_sources |
|---|---|---|---|---|
| SPL-T1018-windows_sysmon | 2097 | 276 | 272 | S3_cmdline;S5_art_path |
| SPL-T1059.001-windows_sysmon | 538 | 132 | 126 | S3_cmdline;S5_art_path;S5_ath_marker |
| SPL-T1218.005-windows_sysmon | 341 | 93 | 52 | S3_cmdline;S5_art_path;S5_ath_marker |
| SPL-T1218.001-windows_sysmon | 149 | 48 | 33 | S3_cmdline;S5_art_path;S5_ath_marker |
| SPL-T1562.001-windows_sysmon | 359 | 47 | 41 | S3_cmdline;S5_caldera_agent |
| SPL-T1003.001-windows_sysmon | 490 | 42 | 34 | S3_cmdline;S5_art_path;S5_caldera_agent |
| SPL-T1218.007-windows_sysmon | 68 | 32 | 30 | S5_art_path |
| SPL-T1036.003-windows_sysmon | 444 | 30 | 25 | S3_cmdline;S5_art_path;S5_caldera_agent |
| SPL-T1562.004-windows_sysmon | 1033 | 30 | 25 | S3_cmdline;S5_art_path;S5_caldera_agent |
| SPL-T1218.010-windows_sysmon | 150 | 29 | 27 | S3_cmdline;S5_art_path |
| SPL-T1548.002-windows_sysmon | 428 | 28 | 25 | S3_cmdline;S5_caldera_agent |
| SPL-T1218.011-windows_sysmon | 792 | 25 | 21 | S3_cmdline;S5_art_path;S5_caldera_agent |
| SPL-T1588.002-windows_sysmon | 125 | 25 | 23 | S3_cmdline;S5_art_path |
| SPL-T1543.003-windows_sysmon | 397 | 24 | 18 | S3_cmdline;S5_art_path;S5_caldera_agent |
| SPL-T1105-windows_sysmon | 105 | 23 | 21 | S3_cmdline;S5_art_path |
| SPL-T1047-windows_sysmon | 406 | 23 | 19 | S3_cmdline;S5_caldera_agent |
| SPL-T1112-windows_sysmon | 406 | 21 | 18 | S3_cmdline;S5_caldera_agent |
| SPL-T1033-windows_sysmon | 420 | 21 | 18 | S3_cmdline;S5_caldera_agent |
| SPL-T1053.005-windows_sysmon | 399 | 21 | 17 | S3_cmdline;S5_caldera_agent |
| SPL-T1136.001-windows_sysmon | 401 | 19 | 16 | S3_cmdline;S5_caldera_agent |
| SPL-T1003.003-windows_sysmon | 401 | 17 | 14 | S3_cmdline;S5_caldera_agent |
| SPL-T1547.001-windows_sysmon | 393 | 16 | 12 | S3_cmdline;S5_art_path;S5_caldera_agent |
| SPL-T1569.002-windows_sysmon | 423 | 16 | 11 | S3_cmdline;S5_caldera_agent |
| SPL-T1531-sysmon | 287 | 15 | 13 | S3_cmdline |
| SPL-T1003.002-windows_sysmon | 400 | 15 | 10 | S3_cmdline;S5_caldera_agent |
| SPL-T1127-windows_sysmon | 846 | 14 | 11 | S5_art_path;S5_caldera_agent |
| SPL-T1220-windows_sysmon | 134 | 14 | 13 | S3_cmdline;S5_art_path |
| SPL-T1546.012-windows_sysmon | 410 | 14 | 12 | S3_cmdline |
| SPL-T1574.009-windows_sysmon | 399 | 13 | 9 | S3_cmdline;S5_art_path;S5_caldera_agent |
| SPL-T1218.009-windows_sysmon | 199 | 13 | 10 | S3_cmdline;S5_art_path |
| SPL-T1070.005-windows_sysmon | 405 | 13 | 10 | S3_cmdline;S5_caldera_agent |
| SPL-T1546.011-windows_sysmon | 392 | 13 | 8 | S3_cmdline;S5_art_path;S5_caldera_agent |
| SPL-T1222.001-windows_sysmon | 440 | 12 | 7 | S3_cmdline;S5_caldera_agent |
| SPL-T1547.010-windows_sysmon | 397 | 12 | 7 | S3_cmdline;S5_art_path;S5_caldera_agent |
| SPL-T1562.001-windows_sysmon_raccine | 294 | 11 | 9 | S3_cmdline |
| SPL-T1482-windows_sysmon | 56 | 11 | 10 | S3_cmdline;S5_art_path |
| SPL-T1070-windows_sysmon | 389 | 11 | 7 | S3_cmdline;S5_caldera_agent |
| SPL-T1082-windows_sysmon | 406 | 11 | 9 | S3_cmdline;S5_caldera_agent |
| SPL-T1218.002-windows_sysmon | 208 | 9 | 8 | S3_cmdline;S5_art_path |
| SPL-T1027-windows_sysmon | 393 | 9 | 6 | S3_cmdline;S5_caldera_agent |
| SPL-T1070.001-windows_sysmon | 391 | 6 | 4 | S3_cmdline;S5_caldera_agent |
| SPL-T1140-windows_sysmon | 78 | 6 | 4 | S3_cmdline |
| SPL-T1558.003-windows_sysmon | 640 | 6 | 4 | S5_caldera_agent |
| SPL-T1547.010-sysmon | 153 | 6 | 4 | S3_cmdline;S5_art_path |
| SPL-T1546.008-windows_sysmon | 144 | 6 | 4 | S3_cmdline |
| SPL-T1546.003-windows_sysmon | 515 | 5 | 3 | S5_caldera_agent |
| SPL-T1485-windows_sysmon | 416 | 3 | 2 | S5_caldera_agent |
| SPL-T1553.004-windows_sysmon | 399 | 3 | 2 | S5_caldera_agent |
| SPL-T1550.002-windows_sysmon | 46 | 0 | 0 | nan |
| SPL-T1558.003-windows_sysmon_setspn | 36 | 0 | 0 | nan |


## 5. Per-recording label counts
| rec | title | n_windows | n_mal | n_mal_self | seed_sources |
|---|---|---|---|---|---|
| SDWIN-220630130349_0 | Disabling Windows Event Logging via Audit Policy Modification | 47 | 14 | 13 | S3_cmdline;S4_implant_image |
| SDWIN-200904032946_0 | Invoke BypassUAC FodHelper | 71 | 9 | 9 | S1_agent_table |
| SDWIN-210314014019_0 | Exchange ProxyLogon SSRF RCE Vuln POC | 57 | 9 | 7 | S3_cmdline |
| SDWIN-220705170038_0 | Modifying Security Event Log File Path via Modification of Log Configuration | 103 | 8 | 6 | S3_cmdline;S4_implant_image |
| SDWIN-201022013121_0 | Control Panel Execution | 29 | 7 | 6 | S3_cmdline |
| SDWIN-200922042230_0 | Empire Powerdump Extract Hashes | 26 | 7 | 7 | S1_agent_table |
| SDWIN-201021204544_0 | Service Modification Fax | 18 | 6 | 4 | S3_cmdline |
| SDWIN-200914080546_0 | Empire Remote WMIC Add User | 101 | 6 | 5 | S1_agent_table;S3_cmdline |
| SDWIN-190518184306_0 | Empire Elevated WMI Eventing | 392 | 6 | 5 | S1_agent_table |
| SDWIN-190403133337_0 | IKEEXT Remote Service DLL Hijack | 59 | 6 | 5 | S1_agent_table;S2_pid_mention;S3_cmdline |
| SDWIN-220708104300_1 | Stopping Event Log Service after Stopping Depending Services | 74 | 5 | 4 | S4_implant_image;S4_manual |
| SDWIN-201022035214_0 | Mshta HTML Application (HTA) Execution | 31 | 5 | 5 | S4_manual |
| SDWIN-201019033054_0 | Psexec Reg LSA Secrets Dump | 16 | 5 | 3 | S3_cmdline |
| SDWIN-200921001437_0 | Empire Invoke WMI | 48 | 5 | 4 | S1_agent_table |
| SDWIN-201012183248_0 | Covenant Wuauclt CreateRemoteThread Execution | 48 | 5 | 5 | S3_cmdline;S4_implant_image |
| SDWIN-201022002145_0 | HH Execution of Local Compiled HTML Payload | 26 | 5 | 4 | S3_cmdline |
| SDWIN-201023031210_0 | PurpleSharp PE Injection CreateRemoteThread | 24 | 5 | 4 | S2_pid_mention;S3_cmdline |
| SDWIN-220703123711_0 | Disabling Process Command Line Logging via Registry Modification | 35 | 5 | 4 | S3_cmdline;S4_implant_image;S4_manual |
| SDWIN-220803205800_5 | Stopping Event Logging via Creation of MiniNt Registry Key | 83 | 5 | 4 | S4_implant_image;S4_manual |
| SDWIN-220708104215_2 | Stopping Event Log Service via Modification of Start Up Type | 42 | 5 | 4 | S3_cmdline;S4_implant_image;S4_manual |
| SDWIN-220708104300_0 | Stopping Event Log Service after Stopping Depending Services | 43 | 5 | 4 | S4_implant_image;S4_manual |
| SDWIN-220803205800_4 | Stopping Event Logging via Creation of MiniNt Registry Key | 48 | 5 | 4 | S3_cmdline;S4_implant_image;S4_manual |
| SDWIN-201022025808_0 | Mshta VBScript Execute PowerShell | 18 | 4 | 3 | S3_cmdline |
| SDWIN-201029001615_0 | Python HTTP Server | 22 | 4 | 3 | S3_cmdline |
| SDWIN-201026235835_0 | Process Herpaderping Mimikatz | 16 | 4 | 3 | S2_pid_mention;S3_cmdline |
| SDWIN-200921230246_0 | Rubeus Elevated ASKTGT CreateNetOnly | 59 | 4 | 3 | S3_cmdline |
| SDWIN-200918145959_0 | DCOM RegisterXLL | 49 | 4 | 4 | S3_cmdline;S4_implant_image |
| SDWIN-200917174542_0 | DCOM ExecuteExcel4macro | 105 | 4 | 4 | S3_cmdline;S4_implant_image |
| SDWIN-201023020513_0 | Register-CimProvider Execute Dll | 26 | 4 | 3 | S3_cmdline |
| SDWIN-200721232741_0 | Empire Regsvr32 Execution | 50 | 4 | 3 | S1_agent_table;S3_cmdline |
| SDWIN-200724174200_0 | Covenant Remote WMI Eventing ActiveScriptEventConsumers | 66 | 4 | 2 | S4_manual |
| SDWIN-200805034820_0 | Covenant SC.exe Utility Query | 33 | 4 | 4 | S3_cmdline;S4_implant_image |
| SDWIN-201009173318_0 | Covenant Remote WMI Wbemcomn DLL Hijacking | 68 | 4 | 4 | S3_cmdline;S4_implant_image |
| SDWIN-200916232559_0 | Mimikatz Netlogon Unauthenticated NetrServerAuthenticate2 | 34 | 4 | 4 | S3_cmdline;S4_implant_image |
| SDWIN-190319131123_0 | Empire Over-Pass-The-Hash | 42 | 4 | 4 | S1_agent_table;S2_pid_mention |
| SDWIN-190518182022_0 | Empire VBS Execution | 41 | 4 | 3 | S1_agent_table |
| SDWIN-190518210652_0 | Empire Invoke PsExec | 58 | 4 | 3 | S1_agent_table |
| SDWIN-191027223020_0 | Covenant ShellCmd InstallUtil | 37 | 4 | 4 | S3_cmdline;S4_implant_image |
| SDWIN-190518211456_0 | Empire Invoke PSRemoting | 42 | 4 | 3 | S1_agent_table |
| SDWIN-190518210125_0 | Empire Invoke SMBExec | 44 | 4 | 3 | S1_agent_table |
| SDWIN-200806035621_0 | Covenant SharpWMI Exec | 55 | 4 | 3 | S4_implant_image;S4_manual |
| SDWIN-190518213907_0 | Empire Invoke Execute MSBuild | 52 | 3 | 2 | S1_agent_table |
| SDWIN-190518211052_0 | Empire Invoke DCOM ShellWindows | 166 | 3 | 2 | S1_agent_table |
| SDWIN-191027055035_0 | RDP TaskManager LSASS Dump | 77 | 3 | 2 | S4_manual |
| SDWIN-190319020147_0 | Empire Net Local Administrators Group | 19 | 3 | 3 | S1_agent_table;S3_cmdline |
| SDWIN-230718150800_0 | Dumping NTDS.dit from Volume Shadow Copy | 52 | 3 | 2 | S3_cmdline |
| SDWIN-230720004300_0 | Dumping NTDS.dit using NinjaCopy | 50 | 3 | 2 | S4_manual |
| SDWIN-201017061100_0 | WMIC Remote XSL Jscript Execution | 28 | 3 | 2 | S3_cmdline |
| SDWIN-200921175806_0 | Empire Elevated Scheduled Tasks | 344 | 3 | 3 | S1_agent_table |
| SDWIN-201219070027_0 | Remote Scheduled Task Creation | 52 | 3 | 2 | S3_cmdline |
| SDWIN-201022022144_0 | Mshta Javascript GetObject Sct | 26 | 3 | 2 | S3_cmdline |
| SDWIN-201019232515_0 | Mavinject Process DLL Injection | 18 | 3 | 2 | S3_cmdline |
| SDWIN-201021001911_0 | Netsh Open FW Proxy Ports | 25 | 3 | 2 | S3_cmdline |
| SDWIN-200806115603_0 | Covenant PowerShell Remoting Command | 68 | 3 | 2 | S4_implant_image;S4_manual |
| SDWIN-190319021158_0 | Empire Net Domain Users | 20 | 3 | 3 | S1_agent_table;S3_cmdline |
| SDWIN-190319020729_0 | Empire Net Local Users | 33 | 3 | 3 | S1_agent_table;S3_cmdline |
| SDWIN-190518201207_0 | Empire Shell Net Domain Admins | 35 | 3 | 3 | S1_agent_table;S3_cmdline |
| SDWIN-200807103913_0 | Empire Mimikatz Lsadump LSA Patch | 54 | 2 | 2 | S4_manual |
| SDWIN-220708104300_3 | Stopping Event Log Service after Stopping Depending Services | 55 | 2 | 1 | S4_implant_image;S4_manual |
| SDWIN-220803205800_0 | Stopping Event Logging via Creation of MiniNt Registry Key | 48 | 2 | 1 | S4_implant_image;S4_manual |
| SDWIN-201022015432_0 | CMSTP Proxy Execution | 24 | 2 | 1 | S3_cmdline |
| SDWIN-190518202151_0 | Empire Mimikatz LogonPasswords | 44 | 2 | 2 | S1_agent_table |
| SDWIN-190518230752_0 | Empire Mimikatz Extract Kerberos Keys | 61 | 2 | 2 | S1_agent_table |
| SDWIN-190518221344_0 | Empire Invoke DLLInjection | 71 | 2 | 2 | S1_agent_table |
| SDWIN-190301174830_0 | Empire DCSync | 31 | 2 | 2 | S1_agent_table |
| SDWIN-190518200432_0 | Empire PSInject | 44 | 2 | 2 | S1_agent_table |
| SDWIN-190319145126_0 | Rubeus Userland ASKTGT PTT | 37 | 2 | 2 | S1_agent_table;S3_cmdline |
| SDWIN-190625133822_0 | Empire Reg Dump SAM Hive | 18 | 2 | 2 | S1_agent_table;S3_cmdline |
| SDWIN-190518235535_0 | Empire Mimikatz Backup Keys | 31 | 2 | 2 | S1_agent_table |
| SDWIN-190319024742_0 | Empire Userland Scheduled Tasks | 31 | 2 | 2 | S1_agent_table |
| SDWIN-201018195009_0 | Lsass Memory Dump via Comsvcs.dll | 13 | 2 | 1 | S3_cmdline |
| SDWIN-201021232814_0 | Internet Explorer Version Discovery | 9 | 2 | 1 | S3_cmdline |
| SDWIN-201022042947_0 | PurpleSharp Active Directory Playbook I | 93 | 2 | 1 | S2_pid_mention;S3_cmdline |
| SDWIN-201019224718_0 | Logon Scripts via UserInitMprLogonScript | 16 | 2 | 1 | S3_cmdline |
| SDWIN-201019002900_0 | SAM Copy via Esentutl VSS | 21 | 2 | 1 | S3_cmdline |
| SDWIN-201018225619_0 | Lsass Memory Dump via Syscalls | 8 | 2 | 1 | S4_manual |
| SDWIN-190625103712_0 | Empire Mimikatz SAM Extract Hashes | 30 | 2 | 2 | S1_agent_table |
| SDWIN-220803205800_3 | Stopping Event Logging via Creation of MiniNt Registry Key | 54 | 2 | 1 | S4_implant_image;S4_manual |
| SDWIN-220803205800_2 | Stopping Event Logging via Creation of MiniNt Registry Key | 46 | 2 | 1 | S4_implant_image;S4_manual |
| SDWIN-220708104300_2 | Stopping Event Log Service after Stopping Depending Services | 86 | 2 | 1 | S4_implant_image;S4_manual |
| SDWIN-220708104215_0 | Stopping Event Log Service via Modification of Start Up Type | 42 | 2 | 1 | S4_implant_image;S4_manual |
| SDWIN-201102163918_0 | Seatbelt Group User Discovery | 20 | 2 | 1 | S3_cmdline |
| SDWIN-201029202324_0 | SharpView PCRE.NET | 9 | 2 | 1 | S3_cmdline |
| SDWIN-220703123711_1 | Disabling Process Command Line Logging via Registry Modification | 41 | 2 | 1 | S4_implant_image;S4_manual |
| SDWIN-220708104215_1 | Stopping Event Log Service via Modification of Start Up Type | 36 | 2 | 1 | S4_implant_image;S4_manual |
| SDWIN-220803205800_1 | Stopping Event Logging via Creation of MiniNt Registry Key | 37 | 2 | 1 | S4_implant_image;S4_manual |
| SDWIN-230718151900_0 | Dumping NTDS.dit using NTDSutil | 57 | 2 | 1 | S3_cmdline |
| SDWIN-201023023651_0 | Bitsadmin Download Malicious File | 20 | 2 | 1 | S3_cmdline |
| SDWIN-200722001847_0 | Empire Elevated Registry Run Keys | 25 | 1 | 1 | S1_agent_table |
| SDWIN-190519005224_0 | Empire Remote Get Session | 35 | 1 | 1 | S4_manual |
| SDWIN-190319023812_0 | Empire Userland Registry Run Keys | 251 | 1 | 1 | S1_agent_table |
| SDWIN-190301125905_0 | Empire Powerview Add-DomainObjectAcl | 55 | 1 | 1 | S1_agent_table |
| SDWIN-190518224039_0 | Empire Find Local Admin Access | 41 | 1 | 1 | S1_agent_table |
| SDWIN-191225045202_0 | Empire Invoke InternalMonologue | 31 | 1 | 1 | S4_manual |
| SDWIN-200806130039_0 | Covenant GetDomainGroup Domain Admins | 24 | 1 | 1 | S4_implant_image;S4_manual |
| SDWIN-200806022635_0 | Covenant SharpSC Create | 64 | 1 | 1 | S4_implant_image;S4_manual |
| SDWIN-200806031938_0 | Covenant SharpSC Stop Service | 59 | 1 | 1 | S4_implant_image;S4_manual |
| SDWIN-200806015757_1 | Covenant Remote File Copy | 27 | 1 | 1 | S4_implant_image;S4_manual |
| SDWIN-200806015757_0 | Covenant Remote File Copy | 27 | 1 | 1 | S4_implant_image;S4_manual |
| SDWIN-200806012009_0 | Covenant SharpSC Query | 35 | 1 | 1 | S4_implant_image;S4_manual |
| SDWIN-200806030120_0 | Covenant SharpSC Start | 51 | 1 | 1 | S4_implant_image;S4_manual |
| SDWIN-201028191914_0 | Windows Vault Web Credentials | 8 | 1 | 1 | S4_manual |
| SDWIN-200805020926_0 | Covenant DCSync | 35 | 1 | 1 | S4_implant_image;S4_manual |
| SDWIN-201020013208_0 | UI Prompt For Credentials Function | 12 | 1 | 1 | S4_manual |
| SDWIN-201009183000_0 | Covenant Remote DCOM Iertutil DLL Hijacking | 222 | 1 | 1 | S4_implant_image |
| SDWIN-201102041306_0 | PowerShell HTTP Listener | 7 | 1 | 1 | S4_manual |
| SDWIN-200609225055_0 | MSF Record Mic | 84 | 0 | 0 | nan |
| SDWIN-201219075059_0 | Remote Scheduled Task Modification | 64 | 0 | 0 | nan |
| SDWIN-210427020247_0 | Export ADFS Database Configuration Remotely | 18 | 0 | 0 | nan |
