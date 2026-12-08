# Query Index

Built by `build.py` from the definitions in `src/`. Edit those, not this file.

**160 queries** across 15 categories.

| Category | Queries |
|---|---|
| [Initial Access](#initial-access) | 10 |
| [Execution](#execution) | 14 |
| [Persistence](#persistence) | 14 |
| [Privilege Escalation](#privilege-escalation) | 8 |
| [Defense Evasion](#defense-evasion) | 14 |
| [Credential Access](#credential-access) | 13 |
| [Discovery](#discovery) | 10 |
| [Lateral Movement](#lateral-movement) | 10 |
| [Collection](#collection) | 8 |
| [Command and Control](#command-and-control) | 10 |
| [Exfiltration](#exfiltration) | 8 |
| [Impact](#impact) | 8 |
| [Identity and Cloud (Entra ID / M365)](#identity-and-cloud-entra-id-m365) | 16 |
| [Email Threats](#email-threats) | 7 |
| [Triage and IR Utilities](#triage-and-ir-utilities) | 10 |

## Initial Access

| ID | Title | MITRE | Platform | Tables |
|---|---|---|---|---|
| [IA-001](queries/01-initial-access/IA-001-risky-attachment-types-delivered-to-inboxes.kql) | Risky attachment types delivered to inboxes | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | Defender XDR | EmailAttachmentInfo, EmailEvents |
| [IA-002](queries/01-initial-access/IA-002-users-clicking-through-safe-links-warnings.kql) | Users clicking through Safe Links warnings | [T1566.002](https://attack.mitre.org/techniques/T1566/002/), [T1204.001](https://attack.mitre.org/techniques/T1204/001/) | Defender XDR | UrlClickEvents, EmailEvents |
| [IA-003](queries/01-initial-access/IA-003-clicks-on-links-in-emails-later-removed-by-zap.kql) | Clicks on links in emails later removed by ZAP | [T1566.002](https://attack.mitre.org/techniques/T1566/002/), [T1204.001](https://attack.mitre.org/techniques/T1204/001/) | Defender XDR | UrlClickEvents, EmailPostDeliveryEvents |
| [IA-004](queries/01-initial-access/IA-004-executables-downloaded-from-the-web-and-run-within-an-hour.kql) | Executables downloaded from the web and run within an hour | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1105](https://attack.mitre.org/techniques/T1105/) | Defender XDR | DeviceFileEvents, DeviceProcessEvents |
| [IA-005](queries/01-initial-access/IA-005-execution-from-mounted-iso-img-or-vhd-containers.kql) | Execution from mounted ISO, IMG or VHD containers | [T1553.005](https://attack.mitre.org/techniques/T1553/005/), [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | Defender XDR | DeviceProcessEvents, DeviceFileEvents |
| [IA-006](queries/01-initial-access/IA-006-internet-facing-management-ports-accepting-connections.kql) | Internet-facing management ports accepting connections | [T1133](https://attack.mitre.org/techniques/T1133/), [T1190](https://attack.mitre.org/techniques/T1190/) | Defender XDR | DeviceNetworkEvents |
| [IA-007](queries/01-initial-access/IA-007-successful-device-logons-from-public-ip-addresses.kql) | Successful device logons from public IP addresses | [T1078](https://attack.mitre.org/techniques/T1078/), [T1133](https://attack.mitre.org/techniques/T1133/) | Defender XDR | DeviceLogonEvents |
| [IA-008](queries/01-initial-access/IA-008-web-server-processes-spawning-shells-web-shell-activity.kql) | Web server processes spawning shells (web shell activity) | [T1190](https://attack.mitre.org/techniques/T1190/), [T1505.003](https://attack.mitre.org/techniques/T1505/003/) | Defender XDR | DeviceProcessEvents |
| [IA-009](queries/01-initial-access/IA-009-delivered-inbound-mail-failing-dmarc-or-composite-auth.kql) | Delivered inbound mail failing DMARC or composite auth | [T1566](https://attack.mitre.org/techniques/T1566/), [T1656](https://attack.mitre.org/techniques/T1656/) | Defender XDR | EmailEvents |
| [IA-010](queries/01-initial-access/IA-010-first-time-sender-domains-mailing-many-users.kql) | First-time sender domains mailing many users | [T1566](https://attack.mitre.org/techniques/T1566/), [T1598](https://attack.mitre.org/techniques/T1598/) | Defender XDR | EmailEvents |

## Execution

| ID | Title | MITRE | Platform | Tables |
|---|---|---|---|---|
| [EXE-001](queries/02-execution/EXE-001-encoded-powershell-commands-with-decoded-payload.kql) | Encoded PowerShell commands with decoded payload | [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1027](https://attack.mitre.org/techniques/T1027/) | Defender XDR | DeviceProcessEvents |
| [EXE-002](queries/02-execution/EXE-002-powershell-download-cradles.kql) | PowerShell download cradles | [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1105](https://attack.mitre.org/techniques/T1105/) | Defender XDR | DeviceProcessEvents, DeviceEvents |
| [EXE-003](queries/02-execution/EXE-003-office-applications-spawning-suspicious-child-processes.kql) | Office applications spawning suspicious child processes | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1566.001](https://attack.mitre.org/techniques/T1566/001/), [T1059](https://attack.mitre.org/techniques/T1059/) | Defender XDR | DeviceProcessEvents |
| [EXE-004](queries/02-execution/EXE-004-mshta-execution-with-remote-or-inline-script.kql) | MSHTA execution with remote or inline script | [T1218.005](https://attack.mitre.org/techniques/T1218/005/) | Defender XDR | DeviceProcessEvents |
| [EXE-005](queries/02-execution/EXE-005-suspicious-rundll32-usage.kql) | Suspicious rundll32 usage | [T1218.011](https://attack.mitre.org/techniques/T1218/011/) | Defender XDR | DeviceProcessEvents |
| [EXE-006](queries/02-execution/EXE-006-regsvr32-scriptlet-and-remote-com-execution-squiblydoo.kql) | Regsvr32 scriptlet and remote COM execution (Squiblydoo) | [T1218.010](https://attack.mitre.org/techniques/T1218/010/) | Defender XDR | DeviceProcessEvents |
| [EXE-007](queries/02-execution/EXE-007-wmic-process-creation-remote-nodes-and-xsl-execution.kql) | WMIC process creation, remote nodes and XSL execution | [T1047](https://attack.mitre.org/techniques/T1047/), [T1220](https://attack.mitre.org/techniques/T1220/) | Defender XDR | DeviceProcessEvents |
| [EXE-008](queries/02-execution/EXE-008-script-hosts-running-scripts-from-user-writable-or-archive-p.kql) | Script hosts running scripts from user-writable or archive paths | [T1059.005](https://attack.mitre.org/techniques/T1059/005/), [T1059.007](https://attack.mitre.org/techniques/T1059/007/), [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | Defender XDR | DeviceProcessEvents |
| [EXE-009](queries/02-execution/EXE-009-trusted-developer-utilities-used-for-proxy-execution.kql) | Trusted developer utilities used for proxy execution | [T1127.001](https://attack.mitre.org/techniques/T1127/001/), [T1218.004](https://attack.mitre.org/techniques/T1218/004/), [T1218.009](https://attack.mitre.org/techniques/T1218/009/) | Defender XDR | DeviceProcessEvents |
| [EXE-010](queries/02-execution/EXE-010-rare-executables-running-from-user-writable-paths.kql) | Rare executables running from user-writable paths | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1036](https://attack.mitre.org/techniques/T1036/) | Defender XDR | DeviceProcessEvents, FileProfile |
| [EXE-011](queries/02-execution/EXE-011-powershell-launched-with-stacked-evasion-flags.kql) | PowerShell launched with stacked evasion flags | [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1564.003](https://attack.mitre.org/techniques/T1564/003/) | Defender XDR | DeviceProcessEvents |
| [EXE-012](queries/02-execution/EXE-012-lolbins-making-internet-connections.kql) | LOLBins making internet connections | [T1218](https://attack.mitre.org/techniques/T1218/), [T1105](https://attack.mitre.org/techniques/T1105/) | Defender XDR | DeviceNetworkEvents |
| [EXE-013](queries/02-execution/EXE-013-command-line-file-downloaders.kql) | Command-line file downloaders | [T1105](https://attack.mitre.org/techniques/T1105/) | Defender XDR | DeviceProcessEvents |
| [EXE-014](queries/02-execution/EXE-014-browsers-spawning-script-engines-or-shells.kql) | Browsers spawning script engines or shells | [T1189](https://attack.mitre.org/techniques/T1189/), [T1204.001](https://attack.mitre.org/techniques/T1204/001/), [T1027.006](https://attack.mitre.org/techniques/T1027/006/) | Defender XDR | DeviceProcessEvents |

## Persistence

| ID | Title | MITRE | Platform | Tables |
|---|---|---|---|---|
| [PER-001](queries/03-persistence/PER-001-run-and-runonce-registry-autostarts.kql) | Run and RunOnce registry autostarts | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Defender XDR | DeviceRegistryEvents |
| [PER-002](queries/03-persistence/PER-002-scheduled-tasks-created-with-suspicious-actions.kql) | Scheduled tasks created with suspicious actions | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Defender XDR | DeviceEvents |
| [PER-003](queries/03-persistence/PER-003-schtasks-exe-creating-tasks-with-risky-payloads-system-conte.kql) | schtasks.exe creating tasks with risky payloads, SYSTEM context or remote targets | [T1053.005](https://attack.mitre.org/techniques/T1053/005/), [T1021](https://attack.mitre.org/techniques/T1021/) | Defender XDR | DeviceProcessEvents |
| [PER-004](queries/03-persistence/PER-004-service-imagepath-set-to-suspicious-binaries-or-commands.kql) | Service ImagePath set to suspicious binaries or commands | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | Defender XDR | DeviceRegistryEvents |
| [PER-005](queries/03-persistence/PER-005-services-created-or-reconfigured-from-the-command-line.kql) | Services created or reconfigured from the command line | [T1543.003](https://attack.mitre.org/techniques/T1543/003/) | Defender XDR | DeviceProcessEvents |
| [PER-006](queries/03-persistence/PER-006-wmi-event-subscription-persistence.kql) | WMI event subscription persistence | [T1546.003](https://attack.mitre.org/techniques/T1546/003/) | Defender XDR | DeviceEvents, DeviceProcessEvents |
| [PER-007](queries/03-persistence/PER-007-files-dropped-into-startup-folders.kql) | Files dropped into Startup folders | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Defender XDR | DeviceFileEvents |
| [PER-008](queries/03-persistence/PER-008-local-accounts-created-or-added-to-privileged-local-groups.kql) | Local accounts created or added to privileged local groups | [T1136.001](https://attack.mitre.org/techniques/T1136/001/), [T1098](https://attack.mitre.org/techniques/T1098/) | Defender XDR | DeviceEvents, DeviceProcessEvents |
| [PER-009](queries/03-persistence/PER-009-ifeo-debugger-silentprocessexit-and-accessibility-feature-hi.kql) | IFEO debugger, SilentProcessExit and accessibility feature hijacks | [T1546.012](https://attack.mitre.org/techniques/T1546/012/), [T1546.008](https://attack.mitre.org/techniques/T1546/008/) | Defender XDR | DeviceRegistryEvents, DeviceFileEvents |
| [PER-010](queries/03-persistence/PER-010-sensitive-autostart-and-boot-registry-locations.kql) | Sensitive autostart and boot registry locations | [T1547.004](https://attack.mitre.org/techniques/T1547/004/), [T1547.005](https://attack.mitre.org/techniques/T1547/005/), [T1546.010](https://attack.mitre.org/techniques/T1546/010/), [T1547.010](https://attack.mitre.org/techniques/T1547/010/), [T1547.003](https://attack.mitre.org/techniques/T1547/003/), [T1546.007](https://attack.mitre.org/techniques/T1546/007/) | Defender XDR | DeviceRegistryEvents |
| [PER-011](queries/03-persistence/PER-011-office-startup-folders-templates-and-office-test-key.kql) | Office startup folders, templates and Office test key | [T1137.001](https://attack.mitre.org/techniques/T1137/001/), [T1137.002](https://attack.mitre.org/techniques/T1137/002/), [T1137.006](https://attack.mitre.org/techniques/T1137/006/) | Defender XDR | DeviceFileEvents, DeviceRegistryEvents |
| [PER-012](queries/03-persistence/PER-012-com-hijacking-in-the-user-hive.kql) | COM hijacking in the user hive | [T1546.015](https://attack.mitre.org/techniques/T1546/015/) | Defender XDR | DeviceRegistryEvents |
| [PER-013](queries/03-persistence/PER-013-bits-job-persistence-and-abuse.kql) | BITS job persistence and abuse | [T1197](https://attack.mitre.org/techniques/T1197/) | Defender XDR | DeviceProcessEvents |
| [PER-014](queries/03-persistence/PER-014-web-shell-files-written-to-web-roots.kql) | Web shell files written to web roots | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) | Defender XDR | DeviceFileEvents |

## Privilege Escalation

| ID | Title | MITRE | Platform | Tables |
|---|---|---|---|---|
| [PRV-001](queries/04-privilege-escalation/PRV-001-uac-bypass-via-registry-handler-hijacks.kql) | UAC bypass via registry handler hijacks | [T1548.002](https://attack.mitre.org/techniques/T1548/002/) | Defender XDR | DeviceRegistryEvents |
| [PRV-002](queries/04-privilege-escalation/PRV-002-auto-elevating-binaries-spawning-unexpected-children.kql) | Auto-elevating binaries spawning unexpected children | [T1548.002](https://attack.mitre.org/techniques/T1548/002/) | Defender XDR | DeviceProcessEvents |
| [PRV-003](queries/04-privilege-escalation/PRV-003-known-vulnerable-or-abused-driver-loads-byovd.kql) | Known vulnerable or abused driver loads (BYOVD) | [T1068](https://attack.mitre.org/techniques/T1068/), [T1014](https://attack.mitre.org/techniques/T1014/), [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | Defender XDR | DeviceEvents, DeviceFileEvents |
| [PRV-004](queries/04-privilege-escalation/PRV-004-system-processes-spawned-by-non-system-parents-token-theft-p.kql) | SYSTEM processes spawned by non-SYSTEM parents (token theft, potato attacks) | [T1134.002](https://attack.mitre.org/techniques/T1134/002/), [T1134.001](https://attack.mitre.org/techniques/T1134/001/) | Defender XDR | DeviceProcessEvents |
| [PRV-005](queries/04-privilege-escalation/PRV-005-sql-server-spawning-command-shells-xp-cmdshell.kql) | SQL Server spawning command shells (xp_cmdshell) | [T1059.003](https://attack.mitre.org/techniques/T1059/003/), [T1505.001](https://attack.mitre.org/techniques/T1505/001/) | Defender XDR | DeviceProcessEvents |
| [PRV-006](queries/04-privilege-escalation/PRV-006-print-spooler-exploitation-printnightmare-style.kql) | Print Spooler exploitation (PrintNightmare-style) | [T1068](https://attack.mitre.org/techniques/T1068/), [T1574](https://attack.mitre.org/techniques/T1574/) | Defender XDR | DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents |
| [PRV-007](queries/04-privilege-escalation/PRV-007-named-pipe-impersonation-getsystem-pattern.kql) | Named pipe impersonation (getsystem pattern) | [T1134.001](https://attack.mitre.org/techniques/T1134/001/) | Defender XDR | DeviceProcessEvents |
| [PRV-008](queries/04-privilege-escalation/PRV-008-accounts-added-to-privileged-active-directory-groups.kql) | Accounts added to privileged Active Directory groups | [T1098](https://attack.mitre.org/techniques/T1098/), [T1078.002](https://attack.mitre.org/techniques/T1078/002/) | Defender XDR (Defender for Identity) | IdentityDirectoryEvents |

## Defense Evasion

| ID | Title | MITRE | Platform | Tables |
|---|---|---|---|---|
| [DEF-001](queries/05-defense-evasion/DEF-001-microsoft-defender-tampering-from-the-command-line.kql) | Microsoft Defender tampering from the command line | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | Defender XDR | DeviceProcessEvents, DeviceEvents |
| [DEF-002](queries/05-defense-evasion/DEF-002-defender-exclusion-and-disable-values-written-to-the-registr.kql) | Defender exclusion and disable values written to the registry | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | Defender XDR | DeviceRegistryEvents |
| [DEF-003](queries/05-defense-evasion/DEF-003-event-log-clearing-and-audit-policy-tampering.kql) | Event log clearing and audit policy tampering | [T1070.001](https://attack.mitre.org/techniques/T1070/001/), [T1562.002](https://attack.mitre.org/techniques/T1562/002/) | Defender XDR | DeviceProcessEvents, DeviceEvents |
| [DEF-004](queries/05-defense-evasion/DEF-004-renamed-system-and-attacker-tool-binaries.kql) | Renamed system and attacker tool binaries | [T1036.003](https://attack.mitre.org/techniques/T1036/003/) | Defender XDR | DeviceProcessEvents |
| [DEF-005](queries/05-defense-evasion/DEF-005-system-process-names-running-from-the-wrong-location-or-miss.kql) | System process names running from the wrong location or misspelled | [T1036.005](https://attack.mitre.org/techniques/T1036/005/) | Defender XDR | DeviceProcessEvents |
| [DEF-006](queries/05-defense-evasion/DEF-006-certutil-encode-decode-and-download-abuse.kql) | Certutil encode, decode and download abuse | [T1140](https://attack.mitre.org/techniques/T1140/), [T1105](https://attack.mitre.org/techniques/T1105/) | Defender XDR | DeviceProcessEvents |
| [DEF-007](queries/05-defense-evasion/DEF-007-host-firewall-disabled-rules-added-or-port-proxies-created.kql) | Host firewall disabled, rules added or port proxies created | [T1562.004](https://attack.mitre.org/techniques/T1562/004/), [T1090.001](https://attack.mitre.org/techniques/T1090/001/) | Defender XDR | DeviceProcessEvents, DeviceRegistryEvents |
| [DEF-008](queries/05-defense-evasion/DEF-008-amsi-bypass-and-powershell-downgrade-attempts.kql) | AMSI bypass and PowerShell downgrade attempts | [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | Defender XDR | DeviceProcessEvents, DeviceRegistryEvents |
| [DEF-009](queries/05-defense-evasion/DEF-009-remote-thread-apc-and-memory-injection-from-suspicious-sourc.kql) | Remote thread, APC and memory injection from suspicious sources | [T1055](https://attack.mitre.org/techniques/T1055/) | Defender XDR | DeviceEvents |
| [DEF-010](queries/05-defense-evasion/DEF-010-self-deleting-execution-patterns.kql) | Self-deleting execution patterns | [T1070.004](https://attack.mitre.org/techniques/T1070/004/) | Defender XDR | DeviceProcessEvents |
| [DEF-011](queries/05-defense-evasion/DEF-011-hiding-files-and-weakening-permissions-with-attrib-and-icacl.kql) | Hiding files and weakening permissions with attrib and icacls | [T1564.001](https://attack.mitre.org/techniques/T1564/001/), [T1222.001](https://attack.mitre.org/techniques/T1222/001/) | Defender XDR | DeviceProcessEvents |
| [DEF-012](queries/05-defense-evasion/DEF-012-security-and-logging-services-stopped-disabled-or-killed.kql) | Security and logging services stopped, disabled or killed | [T1562.001](https://attack.mitre.org/techniques/T1562/001/), [T1489](https://attack.mitre.org/techniques/T1489/) | Defender XDR | DeviceProcessEvents |
| [DEF-013](queries/05-defense-evasion/DEF-013-dll-side-loading-from-user-writable-folders.kql) | DLL side-loading from user-writable folders | [T1574.002](https://attack.mitre.org/techniques/T1574/002/) | Defender XDR | DeviceImageLoadEvents, DeviceFileCertificateInfo |
| [DEF-014](queries/05-defense-evasion/DEF-014-forensic-artifact-destruction.kql) | Forensic artifact destruction | [T1070](https://attack.mitre.org/techniques/T1070/), [T1070.003](https://attack.mitre.org/techniques/T1070/003/) | Defender XDR | DeviceProcessEvents |

## Credential Access

| ID | Title | MITRE | Platform | Tables |
|---|---|---|---|---|
| [CRED-001](queries/06-credential-access/CRED-001-unusual-processes-opening-handles-to-lsass.kql) | Unusual processes opening handles to LSASS | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | Defender XDR | DeviceEvents |
| [CRED-002](queries/06-credential-access/CRED-002-lsass-memory-dumping-techniques.kql) | LSASS memory dumping techniques | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | Defender XDR | DeviceProcessEvents, DeviceFileEvents |
| [CRED-003](queries/06-credential-access/CRED-003-sam-system-and-security-hive-extraction.kql) | SAM, SYSTEM and SECURITY hive extraction | [T1003.002](https://attack.mitre.org/techniques/T1003/002/), [T1003.004](https://attack.mitre.org/techniques/T1003/004/) | Defender XDR | DeviceProcessEvents |
| [CRED-004](queries/06-credential-access/CRED-004-ntds-dit-extraction.kql) | NTDS.dit extraction | [T1003.003](https://attack.mitre.org/techniques/T1003/003/) | Defender XDR | DeviceProcessEvents, DeviceFileEvents |
| [CRED-005](queries/06-credential-access/CRED-005-credential-theft-tooling-by-command-line-or-file-name.kql) | Credential theft tooling by command line or file name | [T1003](https://attack.mitre.org/techniques/T1003/), [T1558](https://attack.mitre.org/techniques/T1558/), [T1555](https://attack.mitre.org/techniques/T1555/) | Defender XDR | DeviceProcessEvents |
| [CRED-006](queries/06-credential-access/CRED-006-kerberoasting-rc4-service-ticket-bursts.kql) | Kerberoasting (RC4 service ticket bursts) | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | Sentinel | SecurityEvent |
| [CRED-007](queries/06-credential-access/CRED-007-as-rep-roasting-pre-auth-disabled-ticket-requests.kql) | AS-REP roasting (pre-auth disabled ticket requests) | [T1558.004](https://attack.mitre.org/techniques/T1558/004/) | Sentinel | SecurityEvent |
| [CRED-008](queries/06-credential-access/CRED-008-dcsync-from-non-domain-controller-accounts.kql) | DCSync from non-domain-controller accounts | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | Sentinel | SecurityEvent |
| [CRED-009](queries/06-credential-access/CRED-009-password-spraying-against-active-directory.kql) | Password spraying against Active Directory | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Defender XDR (Defender for Identity) | IdentityLogonEvents |
| [CRED-010](queries/06-credential-access/CRED-010-password-spraying-against-entra-id.kql) | Password spraying against Entra ID | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Sentinel | SigninLogs |
| [CRED-011](queries/06-credential-access/CRED-011-entra-id-brute-force-followed-by-a-successful-sign-in.kql) | Entra ID brute force followed by a successful sign-in | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Sentinel | SigninLogs |
| [CRED-012](queries/06-credential-access/CRED-012-browser-credential-and-cookie-theft.kql) | Browser credential and cookie theft | [T1555.003](https://attack.mitre.org/techniques/T1555/003/), [T1539](https://attack.mitre.org/techniques/T1539/) | Defender XDR | DeviceEvents, DeviceProcessEvents |
| [CRED-013](queries/06-credential-access/CRED-013-searching-for-credentials-in-files-vaults-and-sysvol.kql) | Searching for credentials in files, vaults and SYSVOL | [T1552.001](https://attack.mitre.org/techniques/T1552/001/), [T1552.006](https://attack.mitre.org/techniques/T1552/006/), [T1555.004](https://attack.mitre.org/techniques/T1555/004/) | Defender XDR | DeviceProcessEvents |

## Discovery

| ID | Title | MITRE | Platform | Tables |
|---|---|---|---|---|
| [DISC-001](queries/07-discovery/DISC-001-privileged-group-enumeration.kql) | Privileged group enumeration | [T1069.002](https://attack.mitre.org/techniques/T1069/002/), [T1069.001](https://attack.mitre.org/techniques/T1069/001/) | Defender XDR | DeviceProcessEvents |
| [DISC-002](queries/07-discovery/DISC-002-domain-trust-and-domain-controller-discovery.kql) | Domain trust and domain controller discovery | [T1482](https://attack.mitre.org/techniques/T1482/), [T1018](https://attack.mitre.org/techniques/T1018/) | Defender XDR | DeviceProcessEvents |
| [DISC-003](queries/07-discovery/DISC-003-bursts-of-host-reconnaissance-commands.kql) | Bursts of host reconnaissance commands | [T1082](https://attack.mitre.org/techniques/T1082/), [T1016](https://attack.mitre.org/techniques/T1016/), [T1033](https://attack.mitre.org/techniques/T1033/), [T1057](https://attack.mitre.org/techniques/T1057/), [T1049](https://attack.mitre.org/techniques/T1049/) | Defender XDR | DeviceProcessEvents |
| [DISC-004](queries/07-discovery/DISC-004-active-directory-reconnaissance-tools.kql) | Active Directory reconnaissance tools | [T1087.002](https://attack.mitre.org/techniques/T1087/002/), [T1069.002](https://attack.mitre.org/techniques/T1069/002/), [T1482](https://attack.mitre.org/techniques/T1482/) | Defender XDR | DeviceProcessEvents |
| [DISC-005](queries/07-discovery/DISC-005-high-value-ldap-queries-from-endpoints.kql) | High-value LDAP queries from endpoints | [T1087.002](https://attack.mitre.org/techniques/T1087/002/), [T1558.003](https://attack.mitre.org/techniques/T1558/003/), [T1558.004](https://attack.mitre.org/techniques/T1558/004/) | Defender XDR | DeviceEvents |
| [DISC-006](queries/07-discovery/DISC-006-internal-network-scanning.kql) | Internal network scanning | [T1046](https://attack.mitre.org/techniques/T1046/) | Defender XDR | DeviceNetworkEvents |
| [DISC-007](queries/07-discovery/DISC-007-network-share-enumeration.kql) | Network share enumeration | [T1135](https://attack.mitre.org/techniques/T1135/) | Defender XDR | DeviceProcessEvents |
| [DISC-008](queries/07-discovery/DISC-008-security-software-discovery.kql) | Security software discovery | [T1518.001](https://attack.mitre.org/techniques/T1518/001/) | Defender XDR | DeviceProcessEvents |
| [DISC-009](queries/07-discovery/DISC-009-samr-enumeration-against-domain-controllers.kql) | SAMR enumeration against domain controllers | [T1087.002](https://attack.mitre.org/techniques/T1087/002/), [T1069.002](https://attack.mitre.org/techniques/T1069/002/) | Defender XDR (Defender for Identity) | IdentityQueryEvents |
| [DISC-010](queries/07-discovery/DISC-010-account-and-privilege-discovery.kql) | Account and privilege discovery | [T1087.001](https://attack.mitre.org/techniques/T1087/001/), [T1087.002](https://attack.mitre.org/techniques/T1087/002/), [T1033](https://attack.mitre.org/techniques/T1033/) | Defender XDR | DeviceProcessEvents |

## Lateral Movement

| ID | Title | MITRE | Platform | Tables |
|---|---|---|---|---|
| [LAT-001](queries/08-lateral-movement/LAT-001-psexec-and-remote-service-execution.kql) | PsExec and remote service execution | [T1569.002](https://attack.mitre.org/techniques/T1569/002/), [T1021.002](https://attack.mitre.org/techniques/T1021/002/) | Defender XDR | DeviceProcessEvents |
| [LAT-002](queries/08-lateral-movement/LAT-002-remote-wmi-execution-including-impacket-wmiexec.kql) | Remote WMI execution (including Impacket wmiexec) | [T1047](https://attack.mitre.org/techniques/T1047/), [T1021](https://attack.mitre.org/techniques/T1021/) | Defender XDR | DeviceProcessEvents |
| [LAT-003](queries/08-lateral-movement/LAT-003-winrm-and-powershell-remoting-sessions.kql) | WinRM and PowerShell remoting sessions | [T1021.006](https://attack.mitre.org/techniques/T1021/006/) | Defender XDR | DeviceProcessEvents |
| [LAT-004](queries/08-lateral-movement/LAT-004-accounts-using-rdp-across-many-hosts.kql) | Accounts using RDP across many hosts | [T1021.001](https://attack.mitre.org/techniques/T1021/001/) | Defender XDR | DeviceLogonEvents |
| [LAT-005](queries/08-lateral-movement/LAT-005-single-account-authenticating-to-many-devices-over-the-netwo.kql) | Single account authenticating to many devices over the network | [T1021.002](https://attack.mitre.org/techniques/T1021/002/), [T1078](https://attack.mitre.org/techniques/T1078/) | Defender XDR | DeviceLogonEvents |
| [LAT-006](queries/08-lateral-movement/LAT-006-remote-execution-via-schtasks-sc-reg-at-and-powershell-remot.kql) | Remote execution via schtasks, sc, reg, at and PowerShell remoting | [T1053.005](https://attack.mitre.org/techniques/T1053/005/), [T1569.002](https://attack.mitre.org/techniques/T1569/002/), [T1021.006](https://attack.mitre.org/techniques/T1021/006/) | Defender XDR | DeviceProcessEvents |
| [LAT-007](queries/08-lateral-movement/LAT-007-executables-and-scripts-written-to-hosts-over-smb.kql) | Executables and scripts written to hosts over SMB | [T1570](https://attack.mitre.org/techniques/T1570/), [T1021.002](https://attack.mitre.org/techniques/T1021/002/) | Defender XDR | DeviceFileEvents |
| [LAT-008](queries/08-lateral-movement/LAT-008-dcom-lateral-movement.kql) | DCOM lateral movement | [T1021.003](https://attack.mitre.org/techniques/T1021/003/) | Defender XDR | DeviceProcessEvents |
| [LAT-009](queries/08-lateral-movement/LAT-009-pass-the-hash-style-logons-logon-type-9-via-seclogo.kql) | Pass-the-hash style logons (logon type 9 via seclogo) | [T1550.002](https://attack.mitre.org/techniques/T1550/002/) | Sentinel | SecurityEvent |
| [LAT-010](queries/08-lateral-movement/LAT-010-rdp-enablement-and-session-hijacking.kql) | RDP enablement and session hijacking | [T1021.001](https://attack.mitre.org/techniques/T1021/001/), [T1563.002](https://attack.mitre.org/techniques/T1563/002/) | Defender XDR | DeviceProcessEvents, DeviceRegistryEvents |

## Collection

| ID | Title | MITRE | Platform | Tables |
|---|---|---|---|---|
| [COL-001](queries/09-collection/COL-001-archive-creation-for-staging-especially-password-protected.kql) | Archive creation for staging, especially password-protected | [T1560.001](https://attack.mitre.org/techniques/T1560/001/), [T1074](https://attack.mitre.org/techniques/T1074/) | Defender XDR | DeviceProcessEvents |
| [COL-002](queries/09-collection/COL-002-unusual-mailitemsaccessed-volume-or-cross-mailbox-access.kql) | Unusual MailItemsAccessed volume or cross-mailbox access | [T1114.002](https://attack.mitre.org/techniques/T1114/002/) | Defender XDR | CloudAppEvents |
| [COL-003](queries/09-collection/COL-003-ediscovery-and-compliance-search-activity.kql) | eDiscovery and compliance search activity | [T1114.002](https://attack.mitre.org/techniques/T1114/002/), [T1213](https://attack.mitre.org/techniques/T1213/) | Defender XDR | CloudAppEvents |
| [COL-004](queries/09-collection/COL-004-mailbox-and-folder-delegation-granted.kql) | Mailbox and folder delegation granted | [T1098.002](https://attack.mitre.org/techniques/T1098/002/), [T1114.002](https://attack.mitre.org/techniques/T1114/002/) | Defender XDR | CloudAppEvents |
| [COL-005](queries/09-collection/COL-005-screen-capture-and-clipboard-access.kql) | Screen capture and clipboard access | [T1113](https://attack.mitre.org/techniques/T1113/), [T1115](https://attack.mitre.org/techniques/T1115/) | Defender XDR | DeviceProcessEvents |
| [COL-006](queries/09-collection/COL-006-local-data-staging-in-temporary-or-public-folders.kql) | Local data staging in temporary or public folders | [T1074.001](https://attack.mitre.org/techniques/T1074/001/) | Defender XDR | DeviceFileEvents |
| [COL-007](queries/09-collection/COL-007-mass-downloads-from-sharepoint-and-onedrive.kql) | Mass downloads from SharePoint and OneDrive | [T1530](https://attack.mitre.org/techniques/T1530/), [T1213.002](https://attack.mitre.org/techniques/T1213/002/) | Defender XDR | CloudAppEvents |
| [COL-008](queries/09-collection/COL-008-mailbox-export-requests.kql) | Mailbox export requests | [T1114.002](https://attack.mitre.org/techniques/T1114/002/) | Defender XDR | CloudAppEvents |

## Command and Control

| ID | Title | MITRE | Platform | Tables |
|---|---|---|---|---|
| [C2-001](queries/10-command-and-control/C2-001-periodic-beaconing-to-public-ips.kql) | Periodic beaconing to public IPs | [T1071.001](https://attack.mitre.org/techniques/T1071/001/), [T1573](https://attack.mitre.org/techniques/T1573/) | Defender XDR | DeviceNetworkEvents |
| [C2-002](queries/10-command-and-control/C2-002-remote-monitoring-and-management-rmm-tools.kql) | Remote monitoring and management (RMM) tools | [T1219](https://attack.mitre.org/techniques/T1219/) | Defender XDR | DeviceProcessEvents, DeviceNetworkEvents |
| [C2-003](queries/10-command-and-control/C2-003-tunneling-and-reverse-proxy-tools.kql) | Tunneling and reverse proxy tools | [T1572](https://attack.mitre.org/techniques/T1572/), [T1090](https://attack.mitre.org/techniques/T1090/) | Defender XDR | DeviceProcessEvents, DeviceNetworkEvents |
| [C2-004](queries/10-command-and-control/C2-004-tor-usage.kql) | Tor usage | [T1090.003](https://attack.mitre.org/techniques/T1090/003/) | Defender XDR | DeviceProcessEvents, DeviceNetworkEvents |
| [C2-005](queries/10-command-and-control/C2-005-named-pipes-used-by-c2-frameworks-and-remote-exec-tools.kql) | Named pipes used by C2 frameworks and remote exec tools | [T1071](https://attack.mitre.org/techniques/T1071/), [T1570](https://attack.mitre.org/techniques/T1570/) | Defender XDR | DeviceEvents |
| [C2-006](queries/10-command-and-control/C2-006-rare-domains-contacted-by-non-browser-processes.kql) | Rare domains contacted by non-browser processes | [T1071.001](https://attack.mitre.org/techniques/T1071/001/), [T1568](https://attack.mitre.org/techniques/T1568/) | Defender XDR | DeviceNetworkEvents |
| [C2-007](queries/10-command-and-control/C2-007-system-binaries-and-script-hosts-on-non-standard-ports.kql) | System binaries and script hosts on non-standard ports | [T1571](https://attack.mitre.org/techniques/T1571/) | Defender XDR | DeviceNetworkEvents |
| [C2-008](queries/10-command-and-control/C2-008-dns-tunneling-and-dga-like-lookups.kql) | DNS tunneling and DGA-like lookups | [T1071.004](https://attack.mitre.org/techniques/T1071/004/), [T1568.002](https://attack.mitre.org/techniques/T1568/002/) | Defender XDR | DeviceEvents |
| [C2-009](queries/10-command-and-control/C2-009-connections-to-dynamic-dns-paste-webhook-and-free-hosting-se.kql) | Connections to dynamic DNS, paste, webhook and free-hosting services | [T1102](https://attack.mitre.org/techniques/T1102/), [T1568](https://attack.mitre.org/techniques/T1568/), [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Defender XDR | DeviceNetworkEvents |
| [C2-010](queries/10-command-and-control/C2-010-direct-to-ip-web-traffic-from-suspicious-processes.kql) | Direct-to-IP web traffic from suspicious processes | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | Defender XDR | DeviceNetworkEvents |

## Exfiltration

| ID | Title | MITRE | Platform | Tables |
|---|---|---|---|---|
| [EXF-001](queries/11-exfiltration/EXF-001-exfiltration-and-sync-tools-rclone-mega-restic-and-others.kql) | Exfiltration and sync tools (rclone, MEGA, restic and others) | [T1567.002](https://attack.mitre.org/techniques/T1567/002/), [T1048](https://attack.mitre.org/techniques/T1048/) | Defender XDR | DeviceProcessEvents |
| [EXF-002](queries/11-exfiltration/EXF-002-non-browser-processes-contacting-file-sharing-and-cloud-stor.kql) | Non-browser processes contacting file-sharing and cloud storage sites | [T1567.002](https://attack.mitre.org/techniques/T1567/002/) | Defender XDR | DeviceNetworkEvents |
| [EXF-003](queries/11-exfiltration/EXF-003-large-outbound-transfers-seen-by-the-firewall.kql) | Large outbound transfers seen by the firewall | [T1048](https://attack.mitre.org/techniques/T1048/), [T1030](https://attack.mitre.org/techniques/T1030/) | Sentinel | CommonSecurityLog |
| [EXF-004](queries/11-exfiltration/EXF-004-mail-forwarding-and-redirect-rules-to-external-addresses.kql) | Mail forwarding and redirect rules to external addresses | [T1114.003](https://attack.mitre.org/techniques/T1114/003/), [T1020](https://attack.mitre.org/techniques/T1020/) | Defender XDR | CloudAppEvents |
| [EXF-005](queries/11-exfiltration/EXF-005-bulk-file-copies-to-usb-drives.kql) | Bulk file copies to USB drives | [T1052.001](https://attack.mitre.org/techniques/T1052/001/) | Defender XDR | DeviceEvents, DeviceFileEvents |
| [EXF-006](queries/11-exfiltration/EXF-006-attachments-emailed-to-personal-webmail-addresses.kql) | Attachments emailed to personal webmail addresses | [T1048.003](https://attack.mitre.org/techniques/T1048/003/), [T1567](https://attack.mitre.org/techniques/T1567/) | Defender XDR | EmailEvents, EmailAttachmentInfo |
| [EXF-007](queries/11-exfiltration/EXF-007-anonymous-and-guest-sharing-links-in-sharepoint-and-onedrive.kql) | Anonymous and guest sharing links in SharePoint and OneDrive | [T1567](https://attack.mitre.org/techniques/T1567/), [T1537](https://attack.mitre.org/techniques/T1537/) | Defender XDR | CloudAppEvents |
| [EXF-008](queries/11-exfiltration/EXF-008-command-line-uploads-with-curl-powershell-certreq-and-bits.kql) | Command-line uploads with curl, PowerShell, certreq and BITS | [T1048](https://attack.mitre.org/techniques/T1048/), [T1567](https://attack.mitre.org/techniques/T1567/) | Defender XDR | DeviceProcessEvents |

## Impact

| ID | Title | MITRE | Platform | Tables |
|---|---|---|---|---|
| [IMP-001](queries/12-impact/IMP-001-volume-shadow-copy-deletion-or-resizing.kql) | Volume shadow copy deletion or resizing | [T1490](https://attack.mitre.org/techniques/T1490/) | Defender XDR | DeviceProcessEvents |
| [IMP-002](queries/12-impact/IMP-002-backup-catalog-deletion-and-recovery-disabled.kql) | Backup catalog deletion and recovery disabled | [T1490](https://attack.mitre.org/techniques/T1490/) | Defender XDR | DeviceProcessEvents |
| [IMP-003](queries/12-impact/IMP-003-mass-file-renames-with-extension-changes-encryption.kql) | Mass file renames with extension changes (encryption) | [T1486](https://attack.mitre.org/techniques/T1486/) | Defender XDR | DeviceFileEvents |
| [IMP-004](queries/12-impact/IMP-004-ransom-note-drops-across-many-folders.kql) | Ransom note drops across many folders | [T1486](https://attack.mitre.org/techniques/T1486/), [T1491](https://attack.mitre.org/techniques/T1491/) | Defender XDR | DeviceFileEvents |
| [IMP-005](queries/12-impact/IMP-005-bulk-stopping-of-backup-database-and-security-services.kql) | Bulk stopping of backup, database and security services | [T1489](https://attack.mitre.org/techniques/T1489/), [T1562.001](https://attack.mitre.org/techniques/T1562/001/) | Defender XDR | DeviceProcessEvents |
| [IMP-006](queries/12-impact/IMP-006-disk-wiping-and-destructive-commands.kql) | Disk wiping and destructive commands | [T1485](https://attack.mitre.org/techniques/T1485/), [T1561](https://attack.mitre.org/techniques/T1561/) | Defender XDR | DeviceProcessEvents |
| [IMP-007](queries/12-impact/IMP-007-bulk-password-changes-disables-or-deletions-in-active-direct.kql) | Bulk password changes, disables or deletions in Active Directory | [T1531](https://attack.mitre.org/techniques/T1531/) | Defender XDR (Defender for Identity) | IdentityDirectoryEvents |
| [IMP-008](queries/12-impact/IMP-008-ransomware-related-alerts-with-evidence.kql) | Ransomware-related alerts with evidence | [T1486](https://attack.mitre.org/techniques/T1486/), [T1490](https://attack.mitre.org/techniques/T1490/) | Defender XDR | AlertInfo, AlertEvidence |

## Identity and Cloud (Entra ID / M365)

| ID | Title | MITRE | Platform | Tables |
|---|---|---|---|---|
| [ID-001](queries/13-identity-cloud/ID-001-mfa-fatigue-push-bombing.kql) | MFA fatigue (push bombing) | [T1621](https://attack.mitre.org/techniques/T1621/) | Sentinel | SigninLogs |
| [ID-002](queries/13-identity-cloud/ID-002-successful-sign-ins-from-a-country-new-to-the-user.kql) | Successful sign-ins from a country new to the user | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Sentinel | SigninLogs |
| [ID-003](queries/13-identity-cloud/ID-003-legacy-authentication-sign-ins.kql) | Legacy authentication sign-ins | [T1078.004](https://attack.mitre.org/techniques/T1078/004/), [T1110](https://attack.mitre.org/techniques/T1110/) | Sentinel | SigninLogs |
| [ID-004](queries/13-identity-cloud/ID-004-device-code-flow-sign-ins.kql) | Device code flow sign-ins | [T1528](https://attack.mitre.org/techniques/T1528/), [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Sentinel | SigninLogs |
| [ID-005](queries/13-identity-cloud/ID-005-directory-role-assignments-privileged-roles-first.kql) | Directory role assignments (privileged roles first) | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) | Sentinel | AuditLogs |
| [ID-006](queries/13-identity-cloud/ID-006-conditional-access-and-named-location-changes.kql) | Conditional Access and named location changes | [T1556.009](https://attack.mitre.org/techniques/T1556/009/), [T1562](https://attack.mitre.org/techniques/T1562/) | Sentinel | AuditLogs |
| [ID-007](queries/13-identity-cloud/ID-007-oauth-consent-grants-with-high-risk-permissions.kql) | OAuth consent grants with high-risk permissions | [T1528](https://attack.mitre.org/techniques/T1528/), [T1098.003](https://attack.mitre.org/techniques/T1098/003/) | Sentinel | AuditLogs |
| [ID-008](queries/13-identity-cloud/ID-008-credentials-added-to-applications-and-service-principals.kql) | Credentials added to applications and service principals | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) | Sentinel | AuditLogs |
| [ID-009](queries/13-identity-cloud/ID-009-successful-risky-sign-ins.kql) | Successful risky sign-ins | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Sentinel | SigninLogs |
| [ID-010](queries/13-identity-cloud/ID-010-mfa-method-registrations-highlighting-users-with-risky-sign.kql) | MFA method registrations, highlighting users with risky sign-ins | [T1098.005](https://attack.mitre.org/techniques/T1098/005/), [T1556.006](https://attack.mitre.org/techniques/T1556/006/) | Sentinel | AuditLogs, SigninLogs |
| [ID-011](queries/13-identity-cloud/ID-011-impossible-travel-between-successful-sign-ins.kql) | Impossible travel between successful sign-ins | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Sentinel | SigninLogs |
| [ID-012](queries/13-identity-cloud/ID-012-suspicious-inbox-rules-deletion-hiding-and-keyword-filters.kql) | Suspicious inbox rules (deletion, hiding and keyword filters) | [T1564.008](https://attack.mitre.org/techniques/T1564/008/) | Defender XDR | CloudAppEvents |
| [ID-013](queries/13-identity-cloud/ID-013-guest-invitations-and-external-users-added.kql) | Guest invitations and external users added | [T1136.003](https://attack.mitre.org/techniques/T1136/003/), [T1098](https://attack.mitre.org/techniques/T1098/) | Sentinel | AuditLogs |
| [ID-014](queries/13-identity-cloud/ID-014-domain-federation-and-authentication-changes.kql) | Domain federation and authentication changes | [T1484.002](https://attack.mitre.org/techniques/T1484/002/) | Sentinel | AuditLogs |
| [ID-015](queries/13-identity-cloud/ID-015-break-glass-account-activity.kql) | Break-glass account activity | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Sentinel | SigninLogs, AuditLogs |
| [ID-016](queries/13-identity-cloud/ID-016-cloud-recon-tooling-and-scripted-clients-signing-in.kql) | Cloud recon tooling and scripted clients signing in | [T1087.004](https://attack.mitre.org/techniques/T1087/004/), [T1069.003](https://attack.mitre.org/techniques/T1069/003/), [T1526](https://attack.mitre.org/techniques/T1526/) | Sentinel | SigninLogs |

## Email Threats

| ID | Title | MITRE | Platform | Tables |
|---|---|---|---|---|
| [EML-001](queries/14-email/EML-001-phish-or-malware-still-sitting-in-mailboxes.kql) | Phish or malware still sitting in mailboxes | [T1566](https://attack.mitre.org/techniques/T1566/) | Defender XDR | EmailEvents, EmailPostDeliveryEvents |
| [EML-002](queries/14-email/EML-002-same-subject-sent-from-many-rotating-senders.kql) | Same subject sent from many rotating senders | [T1566](https://attack.mitre.org/techniques/T1566/) | Defender XDR | EmailEvents |
| [EML-003](queries/14-email/EML-003-qr-code-urls-in-delivered-mail.kql) | QR code URLs in delivered mail | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Defender XDR | EmailUrlInfo, EmailEvents |
| [EML-004](queries/14-email/EML-004-internal-mailboxes-sending-malicious-mail.kql) | Internal mailboxes sending malicious mail | [T1534](https://attack.mitre.org/techniques/T1534/), [T1078](https://attack.mitre.org/techniques/T1078/) | Defender XDR | EmailEvents |
| [EML-005](queries/14-email/EML-005-executive-display-name-impersonation.kql) | Executive display-name impersonation | [T1656](https://attack.mitre.org/techniques/T1656/), [T1566](https://attack.mitre.org/techniques/T1566/) | Defender XDR | EmailEvents |
| [EML-006](queries/14-email/EML-006-email-attachments-later-written-or-executed-on-endpoints.kql) | Email attachments later written or executed on endpoints | [T1204.002](https://attack.mitre.org/techniques/T1204/002/), [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | Defender XDR | EmailAttachmentInfo, DeviceFileEvents, DeviceProcessEvents |
| [EML-007](queries/14-email/EML-007-users-repeatedly-clicking-blocked-urls.kql) | Users repeatedly clicking blocked URLs | [T1204.001](https://attack.mitre.org/techniques/T1204/001/) | Defender XDR | UrlClickEvents |

## Triage and IR Utilities

| ID | Title | MITRE | Platform | Tables |
|---|---|---|---|---|
| [TRI-001](queries/15-triage/TRI-001-ioc-sweep-file-hashes-across-endpoint-and-email-tables.kql) | IOC sweep - file hashes across endpoint and email tables | N/A | Defender XDR | DeviceProcessEvents, DeviceFileEvents, DeviceImageLoadEvents, DeviceEvents, EmailAttachmentInfo |
| [TRI-002](queries/15-triage/TRI-002-ioc-sweep-ip-addresses-and-domains.kql) | IOC sweep - IP addresses and domains | N/A | Defender XDR | DeviceNetworkEvents, DeviceEvents, DeviceLogonEvents, IdentityLogonEvents, CloudAppEvents, EmailUrlInfo, UrlClickEvents |
| [TRI-003](queries/15-triage/TRI-003-device-timeline-across-all-endpoint-tables.kql) | Device timeline across all endpoint tables | N/A | Defender XDR | DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents, DeviceRegistryEvents, DeviceLogonEvents, DeviceImageLoadEvents, DeviceEvents |
| [TRI-004](queries/15-triage/TRI-004-user-activity-timeline-across-endpoint-identity-cloud-and-em.kql) | User activity timeline across endpoint, identity, cloud and email | N/A | Defender XDR | DeviceProcessEvents, DeviceLogonEvents, IdentityLogonEvents, CloudAppEvents, EmailEvents, UrlClickEvents, AlertEvidence |
| [TRI-005](queries/15-triage/TRI-005-process-tree-around-a-process-of-interest.kql) | Process tree around a process of interest | N/A | Defender XDR | DeviceProcessEvents |
| [TRI-006](queries/15-triage/TRI-006-binaries-never-seen-before-on-a-device.kql) | Binaries never seen before on a device | N/A | Defender XDR | DeviceProcessEvents, FileProfile |
| [TRI-007](queries/15-triage/TRI-007-organizational-prevalence-of-a-file-hash.kql) | Organizational prevalence of a file hash | N/A | Defender XDR | DeviceProcessEvents, DeviceFileEvents, DeviceImageLoadEvents |
| [TRI-008](queries/15-triage/TRI-008-all-alerts-and-evidence-for-a-device-or-user.kql) | All alerts and evidence for a device or user | N/A | Defender XDR | AlertInfo, AlertEvidence |
| [TRI-009](queries/15-triage/TRI-009-antivirus-detections-that-were-not-remediated.kql) | Antivirus detections that were not remediated | N/A | Defender XDR | DeviceEvents |
| [TRI-010](queries/15-triage/TRI-010-newly-observed-processes-talking-to-the-internet.kql) | Newly observed processes talking to the internet | N/A | Defender XDR | DeviceNetworkEvents, FileProfile |
