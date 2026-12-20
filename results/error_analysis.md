# Error analysis (P1 split by recording, split seed 42, LightGBM for B and D1)

Evaluation windows: 5547 (342 malicious, 5205 benign).

## 1. Confusion counts
| system   |   TP |   FP |   FN |
|:---------|-----:|-----:|-----:|
| A        |  188 |  111 |  154 |
| B        |  291 |   47 |   51 |
| D1       |  309 |   60 |   33 |

## 2. Which detector catches which attack window (malicious windows only; 1 = detected)
|   A |   B |   D1 |   n_malicious_windows |
|----:|----:|-----:|----------------------:|
|   0 |   0 |    0 |                    14 |
|   0 |   0 |    1 |                     4 |
|   0 |   1 |    0 |                     4 |
|   0 |   1 |    1 |                   132 |
|   1 |   0 |    0 |                    13 |
|   1 |   0 |    1 |                    20 |
|   1 |   1 |    0 |                     2 |
|   1 |   1 |    1 |                   153 |

Benign windows (1 = false alarm):
|   A |   B |   D1 |   n_benign_windows |
|----:|----:|-----:|-------------------:|
|   0 |   0 |    0 |               5059 |
|   0 |   0 |    1 |                  2 |
|   0 |   1 |    0 |                  9 |
|   0 |   1 |    1 |                 24 |
|   1 |   0 |    0 |                 77 |
|   1 |   0 |    1 |                 20 |
|   1 |   1 |    1 |                 14 |

## 3.A False positives of A by process image (top 12 of 111)
| img                     |   n_FP |
|:------------------------|-------:|
| cmd.exe                 |     14 |
| svchost.exe             |     11 |
| lsass.exe               |      8 |
| system                  |      7 |
| wmiprvse.exe            |      7 |
| collectguestlogs.exe    |      7 |
| runtimebroker.exe       |      4 |
| services.exe            |      4 |
| powershell.exe          |      4 |
| netsh.exe               |      3 |
| networkwatcheragent.exe |      3 |
| cscript.exe             |      3 |

## 3.B False positives of B by process image (top 12 of 47)
| img                 |   n_FP |
|:--------------------|-------:|
| conhost.exe         |     10 |
| powershell.exe      |      5 |
| explorer.exe        |      3 |
| cmd.exe             |      3 |
| wsmprovhost.exe     |      3 |
| iexplore.exe        |      2 |
| cvtres.exe          |      2 |
| csc.exe             |      2 |
| onedrivesetup.exe   |      2 |
| devicecensus.exe    |      1 |
| filesyncconfig.exe  |      1 |
| musnotification.exe |      1 |

## 3.D1 False positives of D1 by process image (top 12 of 60)
| img                |   n_FP |
|:-------------------|-------:|
| conhost.exe        |     11 |
| svchost.exe        |      5 |
| cmd.exe            |      4 |
| powershell.exe     |      4 |
| explorer.exe       |      3 |
| monitoringhost.exe |      3 |
| cscript.exe        |      3 |
| wsmprovhost.exe    |      3 |
| iexplore.exe       |      2 |
| csc.exe            |      2 |
| cvtres.exe         |      2 |
| teams.exe          |      2 |

## 4.A False negatives of A (154)
By tactic:
| tactics                     |   n_FN |
|:----------------------------|-------:|
| TA0005                      |     67 |
| TA0008                      |     21 |
| TA0006                      |     17 |
| TA0002;TA0008               |     15 |
| TA0007                      |      7 |
| TA0004;TA0005               |      5 |
| TA0003;TA0004;TA0005        |      4 |
| TA0002                      |      4 |
| TA0003;TA0004               |      3 |
| TA0004                      |      3 |
| TA0005;TA0008               |      3 |
| TA0002;TA0005               |      1 |
| TA0003                      |      1 |
| TA0002;TA0003               |      1 |
| TA0002;TA0003;TA0004;TA0008 |      1 |
| TA0006;TA0009               |      1 |

By process image:
| img            |   n_FN |
|:---------------|-------:|
| conhost.exe    |     39 |
| explorer.exe   |     17 |
| powershell.exe |     15 |
| grunthttp.exe  |     14 |
| cmd.exe        |     13 |
| whoami.exe     |     13 |
| payload.exe    |      9 |
| calc.exe       |      7 |
| sc.exe         |      5 |
| cvtres.exe     |      3 |
| reg.exe        |      2 |
| net1.exe       |      2 |

By labelling reason:
| why                  |   n_FN |
|:---------------------|-------:|
| child_of_malicious   |     78 |
| S4_manual            |     23 |
| child_spawned        |     22 |
| S3_cmdline           |     15 |
| S4_implant_image     |      7 |
| S1_agent_table       |      6 |
| S2_pid_mention       |      2 |
| remote_thread_target |      1 |

## 4.B False negatives of B (51)
By tactic:
| tactics              |   n_FN |
|:---------------------|-------:|
| TA0002;TA0008        |      9 |
| TA0006               |      9 |
| TA0002;TA0003        |      8 |
| TA0005               |      6 |
| TA0003;TA0004        |      5 |
| TA0008               |      5 |
| TA0002               |      2 |
| TA0002;TA0005        |      2 |
| TA0003;TA0004;TA0005 |      2 |
| TA0007               |      2 |
| TA0003               |      1 |

By process image:
| img            |   n_FN |
|:---------------|-------:|
| cmd.exe        |      8 |
| conhost.exe    |      7 |
| powershell.exe |      6 |
| grunthttp.exe  |      3 |
| cvtres.exe     |      3 |
| svchost.exe    |      3 |
| services.exe   |      2 |
| whoami.exe     |      2 |
| wmiprvse.exe   |      2 |
| rundll32.exe   |      2 |
|                |      1 |
| explorer.exe   |      1 |

By labelling reason:
| why                |   n_FN |
|:-------------------|-------:|
| child_of_malicious |     20 |
| child_spawned      |     13 |
| S4_manual          |      9 |
| S3_cmdline         |      6 |
| S1_agent_table     |      2 |
| S2_pid_mention     |      1 |

## 4.D1 False negatives of D1 (33)
By tactic:
| tactics                     |   n_FN |
|:----------------------------|-------:|
| TA0006                      |      9 |
| TA0002;TA0008               |      7 |
| TA0008                      |      4 |
| TA0002;TA0003               |      3 |
| TA0005                      |      2 |
| TA0003;TA0004               |      2 |
| TA0002                      |      1 |
| TA0002;TA0003;TA0004;TA0008 |      1 |
| TA0002;TA0005               |      1 |
| TA0003;TA0004;TA0005        |      1 |
| TA0004                      |      1 |
| TA0006;TA0009               |      1 |

By process image:
| img            |   n_FN |
|:---------------|-------:|
| powershell.exe |      5 |
| cmd.exe        |      4 |
| csc.exe        |      3 |
| conhost.exe    |      3 |
| cvtres.exe     |      3 |
| grunthttp.exe  |      2 |
| svchost.exe    |      2 |
| wmiprvse.exe   |      2 |
| whoami.exe     |      2 |
| fodhelper.exe  |      1 |
|                |      1 |
| explorer.exe   |      1 |

By labelling reason:
| why                |   n_FN |
|:-------------------|-------:|
| child_of_malicious |     15 |
| child_spawned      |      9 |
| S4_manual          |      8 |
| S1_agent_table     |      1 |

## 5. Noisiest Sigma rules (most benign windows hit)
| rule                                 | title                                                       | level         |   mal |   ben |   precision |
|:-------------------------------------|:------------------------------------------------------------|:--------------|------:|------:|------------:|
| 178e615d-e666-498b-9630-9ed363038101 | Elevated System Shell Spawned From Uncommon Parent Location | medium        |     0 |    18 |       0     |
| 60936b49-fca0-4f32-993d-7415edcf9a5d | New Application in AppCompat                                | informational |     0 |    15 |       0     |
| a24e5861-c6ca-4fde-a93c-ba9256feddf0 | Uncommon Process Access Rights For Target Image             | low           |    11 |    14 |       0.44  |
| ac7102b4-9e1e-4802-9b4f-17c5524c015c | New PowerShell Instance Created                             | informational |    27 |    12 |       0.692 |
| 3037d961-21e9-4732-b27a-637bcc7bf539 | Suspicious High IntegrityLevel Conhost Legacy Option        | informational |    60 |    12 |       0.833 |
| 734f8d9b-42b8-41b2-bcf5-abaf49d5a3c8 | Remote PowerShell Session Host Process (WinRM)              | medium        |     4 |    10 |       0.286 |
| 2617e7ed-adb7-40ba-b0f3-8f9945fe6c09 | Suspicious SYSTEM User Process Creation                     | high          |     6 |     9 |       0.4   |
| ad1f4bb9-8dfb-4765-adb6-2a7cfb6c0f94 | Suspicious WSMAN Provider Image Loads                       | medium        |    12 |     9 |       0.571 |
| 64e8e417-c19a-475a-8d19-98ea705394cc | Alternate PowerShell Hosts - PowerShell Module              | medium        |     1 |     8 |       0.111 |
| 12ba6a38-adb3-4d6b-91ba-a7fb248e3199 | Password Policy Enumerated                                  | medium        |     0 |     7 |       0     |
| 1027d292-dd87-4a1a-8701-2abe04d7783c | PSScriptPolicyTest Creation By Uncommon Process             | medium        |    10 |     7 |       0.588 |
| d3c3861d-c504-4c77-ba55-224ba82d0118 | New Network Trace Capture Started Via Netsh.EXE             | medium        |     0 |     6 |       0     |
| 5cc2cda8-f261-4d88-a2de-e9e193c86716 | Suspicious Processes Spawned by WinRM                       | high          |     2 |     6 |       0.25  |
| 5ef9853e-4d0e-4a70-846f-a9ca37d876da | Potential Credential Dumping Activity Via LSASS             | medium        |     5 |     6 |       0.455 |
| 4a1b6da0-d94f-4fc3-98fc-2d9cb9e5ee76 | Potentially Suspicious AccessMask Requested From LSASS      | medium        |     7 |     6 |       0.538 |

Rules that fired: 207; rules that fired ONLY on malicious windows: 136; ONLY on benign windows: 39.

## 6a. Rule false alarms that the hybrid suppresses (77)
| title                             | img                         | par                     | cmd                                                                                        | rules                                                                                                                                                                                                                                                                                                        |
|:----------------------------------|:----------------------------|:------------------------|:-------------------------------------------------------------------------------------------|:-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Empire Userland Registry Run Keys | wmiprvse.exe                | svchost.exe             | C:\windows\system32\wbem\wmiprvse.exe -Embedding                                           | PowerShell Core DLL Loaded By Non PowerShell Process; PSScriptPolicyTest Creation By Uncommon Process; Alternate PowerShell Hosts - PowerShell Module; New PowerShell Instance Created; Suspicious WSMAN Provider Image Loads; Uncommon Connection to Active Directory Web Services; Password Policy Discove |
| Empire Userland Registry Run Keys | wininit.exe                 | smss.exe                | wininit.exe                                                                                | Potential Credential Dumping Activity Via LSASS                                                                                                                                                                                                                                                              |
| Empire Userland Registry Run Keys | svchost.exe                 | services.exe            | C:\windows\system32\svchost.exe -k netsvcs -p -s UserManager                               | External Remote RDP Logon from Public IP                                                                                                                                                                                                                                                                     |
| Empire Userland Registry Run Keys | networkwatcheragent.exe     | services.exe            | "C:\Packages\Plugins\Microsoft.Azure.NetworkWatcher.NetworkWatcherAgentWindows\1.4.1587.1\ | New Network Trace Capture Started Via Netsh.EXE                                                                                                                                                                                                                                                              |
| Empire Userland Registry Run Keys | csrss.exe                   | smss.exe                | %%SystemRoot%%\system32\csrss.exe ObjectDirectory=\Windows SharedSection=1024,20480,768 Wi | Potential Credential Dumping Activity Via LSASS                                                                                                                                                                                                                                                              |
| Empire Userland Registry Run Keys | remotefxvgpudisablement.exe | svchost.exe             | C:\windows\System32\RemoteFXvGPUDisablement.exe Disable                                    | Alternate PowerShell Hosts - PowerShell Module                                                                                                                                                                                                                                                               |
| Empire Userland Registry Run Keys | netsh.exe                   | networkwatcheragent.exe | C:\windows\system32\netsh.exe trace start capture=yes traceFile="C:\windows\TEMP\5BDDA535- | New Network Trace Capture Started Via Netsh.EXE                                                                                                                                                                                                                                                              |
| Empire Over-Pass-The-Hash         | svchost.exe                 | services.exe            | C:\windows\system32\svchost.exe -k netsvcs -p -s seclogon                                  | Successful Overpass the Hash Attempt; Pass the Hash Activity 2; Outgoing Logon with New Credentials                                                                                                                                                                                                          |
| IKEEXT Remote Service DLL Hijack  | system                      |                         |                                                                                            | Creation Of Non-Existent System DLL                                                                                                                                                                                                                                                                          |
| Empire Elevated WMI Eventing      | lsass.exe                   |                         |                                                                                            | Password Policy Enumerated                                                                                                                                                                                                                                                                                   |
| Empire Elevated WMI Eventing      | collectguestlogs.exe        | waappagent.exe          | "CollectGuestLogs.exe" -Mode:ga -FileName:C:\WindowsAzure\CollectGuestLogsTemp\5bd8d21f-ae | Elevated System Shell Spawned From Uncommon Parent Location; Potentially Suspicious AccessMask Requested From LSASS                                                                                                                                                                                          |
| Empire Elevated WMI Eventing      | cmd.exe                     | collectguestlogs.exe    | "cmd"                                                                                      | Elevated System Shell Spawned From Uncommon Parent Location                                                                                                                                                                                                                                                  |

## 6b. Attacks no rule (>= medium) flags but the hybrid catches (136)
| title                            | img            | par            | cmd                                                     | rules                                                |
|:---------------------------------|:---------------|:---------------|:--------------------------------------------------------|:-----------------------------------------------------|
| Empire DCSync                    | powershell.exe |                |                                                         | Local Accounts Discovery                             |
| Empire DCSync                    | whoami.exe     | powershell.exe | "C:\windows\system32\whoami.exe" /user                  | Local Accounts Discovery                             |
| Empire Net Local Users           | powershell.exe |                |                                                         | Local Accounts Discovery                             |
| Empire Net Local Users           | net.exe        | powershell.exe | "C:\windows\system32\net.exe" user                      | Local Accounts Discovery                             |
| Empire Net Local Users           | net1.exe       | net.exe        | C:\windows\system32\net1 user                           | Local Accounts Discovery                             |
| Empire Net Domain Users          | powershell.exe |                |                                                         |                                                      |
| Empire Net Domain Users          | net.exe        | powershell.exe | "C:\windows\system32\net.exe" user /domain              |                                                      |
| Empire Net Domain Users          | net1.exe       | net.exe        | C:\windows\system32\net1 user /domain                   |                                                      |
| Empire Over-Pass-The-Hash        | whoami.exe     | powershell.exe | "C:\windows\system32\whoami.exe" /user                  | Local Accounts Discovery                             |
| Empire Over-Pass-The-Hash        | cmd.exe        | powershell.exe | cmd.exe                                                 | Suspicious High IntegrityLevel Conhost Legacy Option |
| Empire Over-Pass-The-Hash        | conhost.exe    | cmd.exe        | \??\C:\windows\system32\conhost.exe 0xffffffff -ForceV1 | Suspicious High IntegrityLevel Conhost Legacy Option |
| IKEEXT Remote Service DLL Hijack | sc.exe         | powershell.exe | "C:\windows\system32\sc.exe" \\WORKSTATION6 stop IKEEXT | Stop Windows Service Via Sc.EXE                      |

## 6c. Attacks the rules catch but the hybrid misses (15)
| title                                                     | img             | par            | cmd                                                                                        | rules                                                                                                                                                                                                                                                                                                        |
|:----------------------------------------------------------|:----------------|:---------------|:-------------------------------------------------------------------------------------------|:-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Covenant ShellCmd InstallUtil                             | cmd.exe         | grunthttp.exe  | "cmd.exe" /c C:\Windows\Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe /logfile= /Lo | HackTool - Covenant PowerShell Launcher; Suspicious Execution of InstallUtil Without Log                                                                                                                                                                                                                     |
| Empire Invoke InternalMonologue                           | powershell.exe  |                |                                                                                            | Suspicious Svchost Process Access; NetNTLM Downgrade Attack - Registry                                                                                                                                                                                                                                       |
| Covenant Remote WMI Eventing ActiveScriptEventConsumers   | svchost.exe     |                |                                                                                            | WMI Persistence - Script Event Consumer                                                                                                                                                                                                                                                                      |
| Covenant Remote WMI Eventing ActiveScriptEventConsumers   | scrcons.exe     | svchost.exe    | C:\windows\system32\wbem\scrcons.exe -Embedding                                            | WMI Event Consumer Created Named Pipe; WMI ActiveScriptEventConsumers Activity Via Scrcons.EXE DLL Load; WMI Persistence - Script Event Consumer                                                                                                                                                             |
| Covenant SharpWMI Exec                                    | wmiprvse.exe    | svchost.exe    | C:\windows\system32\wbem\wmiprvse.exe -secured -Embedding                                  | HackTool - Covenant PowerShell Launcher; WmiPrvSE Spawned A Process                                                                                                                                                                                                                                          |
| Covenant PowerShell Remoting Command                      | svchost.exe     |                |                                                                                            | Remote PowerShell Session Host Process (WinRM)                                                                                                                                                                                                                                                               |
| Covenant PowerShell Remoting Command                      | wsmprovhost.exe | svchost.exe    | C:\windows\system32\wsmprovhost.exe -Embedding                                             | Suspicious Svchost Process Access; Potentially Suspicious AccessMask Requested From LSASS; Remote PowerShell Session Host Process (WinRM); LSASS Access From Non System Account; Remote LSASS Process Access Through Windows Remote Management; New PowerShell Instance Created; Suspicious WSMAN Provider I |
| Empire Remote WMIC Add User                               | wmiprvse.exe    | svchost.exe    | C:\windows\system32\wbem\wmiprvse.exe -secured -Embedding                                  | New User Created Via Net.EXE; WmiPrvSE Spawned A Process                                                                                                                                                                                                                                                     |
| Mimikatz Netlogon Unauthenticated NetrServerAuthenticate2 | cmd.exe         | grunthttp.exe  | "cmd.exe" /c C:\Users\pgustavo\Downloads\mimikatz_trunk\x64\mimikatz.exe "lsadump::zerolog | Operator Bloopers Cobalt Strike Modules; HackTool - Mimikatz Execution                                                                                                                                                                                                                                       |
| Empire Powerdump Extract Hashes                           | csc.exe         | powershell.exe | "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /noconfig /fullpaths @"C:\Users\ | Dynamic .NET Compilation Via Csc.EXE                                                                                                                                                                                                                                                                         |
| Empire Powerdump Extract Hashes                           | csc.exe         | powershell.exe | "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /noconfig /fullpaths @"C:\Users\ | Dynamic .NET Compilation Via Csc.EXE                                                                                                                                                                                                                                                                         |
| Empire Powerdump Extract Hashes                           | csc.exe         | powershell.exe | "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /noconfig /fullpaths @"C:\Users\ | Dynamic .NET Compilation Via Csc.EXE                                                                                                                                                                                                                                                                         |
