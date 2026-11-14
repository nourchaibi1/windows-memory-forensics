# Windows Memory Forensics Investigation

A concise forensic investigation of a compromised Windows 7 memory image using **Volatility 3**. The analysis reconstructs how a suspicious Word document led to process execution, system reconnaissance, network communication, and executable code in memory.

📘 **[Read the complete step-by-step walkthrough](docs/Windows_Memory_Forensics_Walkthrough.md)**

## Plan

1. [Project Overview](#project-overview)
2. [Incident Context](#incident-context)
3. [Investigation Method](#investigation-method)
4. [Key Findings](#key-findings)
5. [Execution Chain](#execution-chain)
6. [Attack Timeline](#attack-timeline)
7. [Indicators of Compromise](#indicators-of-compromise)
8. [Repository Structure](#repository-structure)
9. [Security Notice](#security-notice)
10. [Conclusion](#conclusion)

## Project Overview

| Property | Value |
|---|---|
| Operating system | Windows 7 SP1, build 7601 |
| Architecture | 32-bit x86 |
| Capture time | 2019-07-31 13:45:40 UTC |
| Framework | Volatility 3 |
| Environments | Windows and Kali Linux |

The objective was to identify the initial infection path, suspicious processes, network activity, executable memory, and recoverable artifacts.

## Incident Context

The system was reportedly compromised after a user opened an email attachment named `invoice.docm`. The investigation therefore focused on Microsoft Word, child processes, temporary files, scripts, and related network connections.

## Investigation Method

1. Preserve and hash the evidence.
2. Identify the operating system with `windows.info`.
3. Analyze processes using `pslist`, `pstree`, `cmdline`, and `psscan`.
4. Examine network activity with `netscan`.
5. Inspect loaded modules and memory with `dlllist` and `malfind`.
6. Locate and recover artifacts with `filescan` and `dumpfiles`.
7. Calculate SHA-256 hashes without executing recovered files.
8. Correlate the evidence into one timeline.

## Key Findings

- `WINWORD.EXE` opened the macro-enabled document `invoice.docm`.
- Word launched `rad5163B.tmp.exe` from the user's temporary directory.
- PID 1416 launched reconnaissance tools including `net`, `reg`, `systeminfo`, `NETSTAT`, `cmd`, and `whoami`.
- `cscript.exe` executed `krtYMkVgyjNdd.vbs`, followed by `rfhyMVOQxfc.exe`.
- Multiple suspicious processes communicated with `172.16.169.164:4444`.
- `malfind` detected private RWX memory, shellcode-like instructions, and several `MZ` headers.
- Extracted strings included `tcp://172.16.169.164:4444`.
- Cached Word and executable artifacts were recovered and hashed without execution.

Normal Windows tools, DLLs, RWX memory, and `MZ` headers are not malicious by themselves. Their importance comes from their combined context, timing, parent processes, paths, and network activity.

## Execution Chain

```text
invoice.docm
└── WINWORD.EXE (PID 3544)
    └── rad5163B.tmp.exe (PID 1416)
        ├── Reconnaissance commands
        └── cscript.exe (PID 2728)
            └── krtYMkVgyjNdd.vbs
                └── rfhyMVOQxfc.exe (PIDs 1292 and 1808)
                    └── 172.16.169.164:4444
```

## Attack Timeline

| Time UTC | Event |
|---|---|
| 12:45:34 | `WINWORD.EXE` opened `invoice.docm` |
| 12:45:47 | `rad5163B.tmp.exe` started from `%TEMP%` |
| 12:51–12:52 | System reconnaissance commands ran |
| 12:53:57 | The VBS script and first payload instance started |
| 13:38–13:40 | Additional unusual processes and `whoami.exe` executions appeared |
| 13:45:12 | Payload PID 1292 terminated |
| 13:45:17 | Payload PID 1808 started |
| 13:45:40 | The memory image was captured |

`FTK Imager.exe` was examiner activity associated with evidence acquisition, not attacker activity.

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

## Repository Structure

```text
windows-memory-forensics/
├── README.md
├── docs/
│   └── Windows_Memory_Forensics_Walkthrough.md
├── Results/
│   └── Sanitized outputs and hashes
└── Screenshots/
    └── Investigation evidence
```

## Security Notice

This repository excludes:

- Memory dumps and disk images
- Extracted executables and scripts
- Malicious document samples
- Credentials and personal information
- Other sensitive evidence

Potentially dangerous artifacts were examined inside an isolated Kali Linux environment and were never executed.

## Conclusion

The combined process, command-line, network, memory, and recovered-artifact evidence strongly supports a compromise beginning with `invoice.docm` and leading to communication with `172.16.169.164:4444`.

The investigation does not attribute the activity to a specific malware family. The detailed, editable analysis is available in the [walkthrough](docs/Windows_Memory_Forensics_Walkthrough.md).

> This project was completed for educational and defensive cybersecurity purposes.
