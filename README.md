# Windows Memory Forensics Investigation

A forensic investigation of a compromised Windows memory image using Volatility 3. The analysis reconstructs how a suspicious Word document led to process execution, system reconnaissance, network communication, and executable code in memory.

📄 [View the detailed forensic report](docs/Windows_Memory_Forensics_Analysis.pdf)

## Plan

1. [Overview](#overview)
2. [Methodology](#methodology)
3. [Key Findings](#key-findings)
4. [Attack Timeline](#attack-timeline)
5. [Indicators of Compromise](#indicators-of-compromise)
6. [Repository Content](#repository-content)
7. [Security Notice](#security-notice)
8. [Conclusion](#conclusion)

## Overview

The investigated memory dump came from a Windows system believed to have been compromised after a user opened an email attachment named `invoice.docm`.

| Property | Value |
|---|---|
| Operating system | Windows 7 SP1, build 7601 |
| Architecture | 32-bit x86 |
| Memory capture time | 2019-07-31 13:45:40 UTC |
| Analysis framework | Volatility 3 |
| Analysis environments | Windows and Kali Linux |

## Methodology

The investigation followed these steps:

1. Preserve and hash the original evidence.
2. Identify the operating system.
3. List active and terminated processes.
4. Reconstruct parent-child process relationships.
5. Examine command lines and executable paths.
6. Analyze network connections.
7. Inspect loaded DLLs and suspicious memory regions.
8. Extract and hash recoverable artifacts.
9. Correlate all findings into one timeline.

Main Volatility plugins:

```text
windows.info       windows.pslist      windows.pstree
windows.cmdline    windows.psscan      windows.netscan
windows.dlllist    windows.malfind     windows.filescan
windows.dumpfiles  windows.handles     windows.registry.hivelist
```

## Key Findings

### Execution chain

```text
invoice.docm
└── WINWORD.EXE (PID 3544)
    └── rad5163B.tmp.exe (PID 1416)
        ├── System reconnaissance commands
        └── cscript.exe (PID 2728)
            └── krtYMkVgyjNdd.vbs
                └── rfhyMVOQxfc.exe (PIDs 1292 and 1808)
```

`rad5163B.tmp.exe` executed tools including `net`, `net1`, `reg`, `systeminfo`, `NETSTAT`, `cmd`, and `whoami`. These are legitimate Windows tools, but their parent process, timing, and combined activity made their use suspicious.

### Network activity

Several suspicious processes communicated with the same destination:

```text
172.16.169.164:4444
```

| Process | PID | State |
|---|---:|---|
| `rad5163B.tmp.exe` | 1416 | Established |
| `rfhyMVOQxfc.exe` | 1292 | Closed |
| `rfhyMVOQxfc.exe` | 1808 | Established |
| `bVwHCYX.exe` | 2708 | Closed |

Strings extracted from memory also contained:

```text
tcp://172.16.169.164:4444
```

### Memory evidence

`windows.malfind` identified:

- Private `PAGE_EXECUTE_READWRITE` memory regions
- Shellcode-like 32-bit instructions
- Multiple `MZ` executable headers
- Five suspicious VAD regions in PID 1808
- Eleven suspicious VAD regions in PID 1416

RWX memory and `MZ` headers are not proof of malware by themselves. Their importance comes from their correlation with the suspicious execution chain, temporary file paths, and network activity.

### Recovered artifacts

Cached data associated with the following files was recovered:

- `invoice.docm`
- Word AutoRecovery data
- `rad5163B.tmp.exe`
- `rfhyMVOQxfc.exe`

The two executable artifacts were identified as 32-bit Windows PE files. SHA-256 hashes were calculated, and no recovered artifact was executed.

## Attack Timeline

| Time UTC | Event |
|---|---|
| 12:45:34 | `WINWORD.EXE` opened `invoice.docm` |
| 12:45:47 | `rad5163B.tmp.exe` started from `%TEMP%` |
| 12:51–12:52 | System reconnaissance commands executed |
| 12:53:57 | `cscript.exe` launched the VBS script |
| 12:53:57 | First `rfhyMVOQxfc.exe` instance started |
| 13:38–13:40 | Additional unusual processes and `whoami.exe` executions appeared |
| 13:45:12 | PID 1292 terminated |
| 13:45:17 | PID 1808 started |
| 13:45:40 | Memory image was captured |

`FTK Imager.exe` was visible in memory because it was used during forensic acquisition. It was not treated as attacker activity.

## Indicators of Compromise

| Type | Indicator |
|---|---|
| Document | `invoice.docm` |
| Executable | `rad5163B.tmp.exe` |
| Script | `krtYMkVgyjNdd.vbs` |
| Executable | `rfhyMVOQxfc.exe` |
| Process | `RGoEsDNcZhEnl...` |
| Process | `bVwHCYX.exe` |
| Process | `tior.exe` |
| IP address | `172.16.169.164` |
| TCP port | `4444` |

## Repository Content

```text
windows-memory-forensics/
├── README.md
├── docs/
│   └── Windows_Memory_Forensics_Analysis.pdf
├── Results/
│   └── Sanitized Volatility outputs and hashes
├── Screenshots/
│   └── Investigation figures
└── Notes/
    └── Analysis notes
```

## Security Notice

This repository does **not** contain:

- Memory dumps or disk images
- Recovered executables or scripts
- Malicious document samples
- Personal or sensitive user data
- Passwords or credentials

Potentially dangerous artifacts were stored and examined inside an isolated Kali Linux environment without being executed.

## Conclusion

The investigation identified a strongly supported compromise chain beginning with `invoice.docm`. Process relationships, command lines, network connections, executable memory regions, and recovered artifacts consistently link the Word document to suspicious payload execution and communication with `172.16.169.164:4444`.

The evidence supports compromise but does not establish a specific malware family. Disk analysis is required to confirm file origins, persistence mechanisms, timestamps, and the complete incident timeline.

> This project was completed for educational and defensive cybersecurity purposes.
