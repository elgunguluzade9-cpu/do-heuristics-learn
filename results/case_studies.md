# Worked examples: what drove the hybrid D1-LightGBM decision

Contributions are tree-SHAP values (log-odds) of a D1-LightGBM retrained without the case's recording group; positive = pushes towards 'malicious'. Out-of-fold scores are from stage 05 (P1, split seed 42).


## C1 malicious: B misses, D1 catches
- recording `SDWIN-201021204544_0` (Service Modification Fax), techniques T1543.003; label = 1 (child_spawned)
- process `C:\Windows\System32\services.exe` <- parent ``
- command line: ``
- out-of-fold scores: B-LightGBM 0.022, D1-LightGBM 0.977; fixed-severity rules alert: yes (sum of levels 10.0)
- Sigma rules fired: PowerShell as a Service in Registry (high); Suspicious PowerShell Parent Process (high); Abused Debug Privilege by Arbitrary Parent Processes (high); Non Interactive PowerShell Process Spawned (low)
- retrained-model score for this window: 0.942; base value -8.37

| feature | value | contribution |
|---|---|---|
| S_n_rules | 4 | +3.629 |
| S_sum_level | 10 | +2.006 |
| F_childcmd_max_ent | 4.78 | +1.475 |
| F_childcmd_max_len | 98 | +1.011 |
| N_img_svchost.exe | 0 | +0.750 |
| F_n_security | 6 | +0.655 |
| F_pa_full_access | 1 | +0.561 |
| S_max_level | 3 | +0.530 |
| N_img_services.exe | 1 | -0.519 |
| F_duration_s | 5.76e+04 | +0.411 |

Sum of all rule-feature contributions: +6.426; event/name features: +4.727.

## C1 malicious: B misses, D1 catches
- recording `SDWIN-201019033054_0` (Psexec Reg LSA Secrets Dump), techniques T1003.004; label = 1 (S3_cmdline)
- process `C:\Windows\System32\reg.exe` <- parent `C:\Windows\PSEXESVC.exe`
- command line: `"reg" save HKLM\security\policy\secrets C:\Users\wardog\AppData\Local\Temp\secrets`
- out-of-fold scores: B-LightGBM 0.002, D1-LightGBM 0.905; fixed-severity rules alert: yes (sum of levels 6.0)
- Sigma rules fired: PsExec Service Child Process Execution as LOCAL SYSTEM (high); Dumping of Sensitive Hives Via Reg.EXE (high)
- retrained-model score for this window: 0.939; base value -8.55

| feature | value | contribution |
|---|---|---|
| S_n_rules | 2 | +4.386 |
| S_sum_level | 6 | +2.337 |
| F_n_security | 3 | +0.862 |
| F_duration_s | 0.09 | +0.853 |
| F_n_image_load | 9 | +0.850 |
| N_img_svchost.exe | 0 | +0.758 |
| F_user_system | 1 | -0.644 |
| F_cmd_upper | 0.122 | +0.479 |
| F_n_events | 16 | +0.472 |
| F_childcmd_max_len | 55 | +0.428 |

Sum of all rule-feature contributions: +6.954; event/name features: +4.327.

## C2 benign: fixed rules alert, D1 does not
- recording `SDWIN-190319023812_0` (Empire Userland Registry Run Keys), techniques T1547.001; label = 0 (benign)
- process `C:\windows\system32\wbem\wmiprvse.exe` <- parent `C:\Windows\System32\svchost.exe`
- command line: `C:\windows\system32\wbem\wmiprvse.exe -Embedding`
- out-of-fold scores: B-LightGBM 0.118, D1-LightGBM 0.272; fixed-severity rules alert: yes (sum of levels 11.5)
- Sigma rules fired: PowerShell Core DLL Loaded By Non PowerShell Process (medium); PSScriptPolicyTest Creation By Uncommon Process (medium); Alternate PowerShell Hosts - PowerShell Module (medium); New PowerShell Instance Created (informational); Suspicious WSMAN Provider Image Loads (medium); Uncommon Connection to Active Directory Web Services (medium); Password Policy Discovery With Get-AdDefaultDomainPasswordPolicy (low)
- retrained-model score for this window: 0.066; base value -8.28

| feature | value | contribution |
|---|---|---|
| S_n_rules | 7 | +3.664 |
| S_sum_level | 11.5 | +2.445 |
| N_par_svchost.exe | 1 | -1.278 |
| F_n_security | 1.88e+03 | +0.796 |
| F_reg_hku | 893 | -0.601 |
| F_n_file_event | 10 | -0.570 |
| F_n_ps_module | 169 | +0.531 |
| F_duration_s | 116 | -0.420 |
| F_cmd_upper | 0.0417 | +0.417 |
| F_reg_distinct_keys | 117 | -0.371 |

Sum of all rule-feature contributions: +6.507; event/name features: -0.881.

## C2 benign: fixed rules alert, D1 does not
- recording `SDWIN-190518221344_0` (Empire Invoke DLLInjection), techniques T1055.001; label = 0 (benign)
- process `C:\windows\system32\wbem\wmiprvse.exe` <- parent `C:\Windows\System32\svchost.exe`
- command line: `C:\windows\system32\wbem\wmiprvse.exe -Embedding`
- out-of-fold scores: B-LightGBM 0.122, D1-LightGBM 0.292; fixed-severity rules alert: yes (sum of levels 11.5)
- Sigma rules fired: PowerShell Core DLL Loaded By Non PowerShell Process (medium); PSScriptPolicyTest Creation By Uncommon Process (medium); Alternate PowerShell Hosts - PowerShell Module (medium); New PowerShell Instance Created (informational); Suspicious WSMAN Provider Image Loads (medium); Uncommon Connection to Active Directory Web Services (medium); Password Policy Discovery With Get-AdDefaultDomainPasswordPolicy (low)
- retrained-model score for this window: 0.048; base value -8.38

| feature | value | contribution |
|---|---|---|
| S_n_rules | 7 | +4.165 |
| S_sum_level | 11.5 | +2.049 |
| N_par_svchost.exe | 1 | -1.246 |
| F_n_ps_module | 415 | +0.984 |
| F_n_security | 2.95e+03 | +0.670 |
| F_reg_distinct_keys | 117 | -0.503 |
| N_img_svchost.exe | 0 | +0.465 |
| F_n_file_event | 10 | -0.457 |
| T_T1059.001 | 4 | +0.443 |
| F_duration_s | 98.2 | -0.409 |

Sum of all rule-feature contributions: +6.620; event/name features: -1.224.

## C3 D1 most confident false alarm
- recording `SDWIN-201022015432_0` (CMSTP Proxy Execution), techniques T1218.003; label = 0 (benign)
- process `C:\Windows\System32\cmd.exe` <- parent `C:\Windows\System32\dllhost.exe`
- command line: `c:\windows\system32\cmd.exe`
- out-of-fold scores: B-LightGBM 1.000, D1-LightGBM 1.000; fixed-severity rules alert: yes (sum of levels 9.5)
- Sigma rules fired: Suspicious High IntegrityLevel Conhost Legacy Option (informational); UAC Bypass via ICMLuaUtil (high); CMSTP UAC Bypass via COM Object Access (high); Unusual Parent Process For Cmd.EXE (medium); Local Accounts Discovery (low)
- retrained-model score for this window: 1.000; base value -8.45

| feature | value | contribution |
|---|---|---|
| S_n_rules | 5 | +2.473 |
| F_integrity_high | 1 | +2.213 |
| S_sum_level | 9.5 | +1.831 |
| N_img_cmd.exe | 1 | +1.239 |
| F_duration_s | 1.44e+04 | +1.220 |
| N_img_svchost.exe | 0 | +1.091 |
| F_n_image_load | 16 | +0.925 |
| F_childcmd_max_ent | 4.44 | +0.743 |
| F_n_security | 6 | +0.684 |
| F_childcmd_max_len | 55 | +0.661 |

Sum of all rule-feature contributions: +5.280; event/name features: +11.875.

## C4 D1 most confident miss
- recording `SDWIN-190403133337_0` (IKEEXT Remote Service DLL Hijack), techniques T1574.001; label = 1 (child_spawned)
- process `C:\Windows\System32\services.exe` <- parent ``
- command line: ``
- out-of-fold scores: B-LightGBM 0.001, D1-LightGBM 0.000; fixed-severity rules alert: no (sum of levels 0.0)
- Sigma rules fired: none
- retrained-model score for this window: 0.000; base value -8.50

| feature | value | contribution |
|---|---|---|
| F_childcmd_max_ent | 4.51 | +1.361 |
| F_childcmd_max_len | 55 | +1.060 |
| F_n_events | 30 | -0.755 |
| N_img_svchost.exe | 0 | +0.746 |
| N_img_services.exe | 1 | -0.622 |
| F_img_distinct | 0 | -0.429 |
| F_pa_full_access | 1 | +0.407 |
| F_duration_s | 112 | -0.390 |
| S_n_rules | 0 | -0.374 |
| F_n_image_load | 0 | -0.365 |

Sum of all rule-feature contributions: -0.526; event/name features: +0.633.
