# Windows Memory Forensics Walkthrough

[← Back to the project README](../README.md)

This walkthrough documents a memory-forensics investigation of a Windows 7 SP1 x86 system. The known incident context was the opening of a suspicious email attachment named `invoice.docm`.

> **Scope:** This page focuses on memory analysis. Extracted samples are not included and were never executed.

## Plan

1. [Evidence and environment](#1-evidence-and-environment)
2. [Identify the system](#2-identify-the-system)
3. [Investigate processes](#3-investigate-processes)
4. [Reconstruct command execution](#4-reconstruct-command-execution)
5. [Recover terminated processes](#5-recover-terminated-processes)
6. [Analyze network activity](#6-analyze-network-activity)
7. [Inspect payload capabilities](#7-inspect-payload-capabilities)
8. [Examine suspicious memory](#8-examine-suspicious-memory)
9. [Extract and inspect VAD regions](#9-extract-and-inspect-vad-regions)
10. [Locate and recover artifacts](#10-locate-and-recover-artifacts)
11. [Complete process and Registry checks](#11-complete-process-and-registry-checks)
12. [Timeline and conclusion](#12-timeline-and-conclusion)

## 1. Evidence and environment

### Evidence

| Item | Purpose |
|---|---|
| `0C-002-memdump.mem` | Windows memory image |
| `hash.txt` | Acquisition integrity information |

The memory image was analyzed with **Volatility 3 Framework 2.28.3** on Windows and Kali Linux. The original evidence remained separate from extracted artifacts.

> **Version note:** Volatility 3 2.28.3 accepts `windows.malfind`, but displays a deprecation warning recommending `windows.malware.malfind`. The lab command is retained here for reproducibility.

### Main command format

```bash
python3 volatility3/vol.py -f 0C-002-memdump.mem <plugin>
```

## 2. Identify the system

### Command

```bash
python3 volatility3/vol.py -f 0C-002-memdump.mem windows.info
```

### Result

- Windows 7 Service Pack 1, build 7601
- 32-bit x86 architecture
- PAE enabled
- One processor
- Capture time: `2019-07-31 13:45:40 UTC`

![Volatility windows.info output](../Screenshots/walkthrough/01-windows-info.png)

*Figure 1. `windows.info` identifies the operating system, architecture, and capture time.*

## 3. Investigate processes

### Active process inventory

```bash
python3 volatility3/vol.py -f 0C-002-memdump.mem windows.pslist
```

`pslist` showed `WINWORD.EXE`, the temporary executable `rad5163B.tmp.exe`, `cscript.exe`, and two instances of `rfhyMVOQxfc.exe`.

![pslist showing Word and temporary executable](../Screenshots/walkthrough/02-pslist-word-loader.png)

*Figure 2. Word and the temporary executable appear in the active process list.*

![pslist showing cscript and payloads](../Screenshots/walkthrough/03-pslist-payloads.png)

*Figure 3. `cscript.exe` and both payload instances appear later in the process list.*

| PID | PPID | Process |
|---:|---:|---|
| 3544 | 588 | `WINWORD.EXE` |
| 1416 | 3544 | `rad5163B.tmp.exe` |
| 2728 | 1416 | `cscript.exe` |
| 1292 | 2728 | `rfhyMVOQxfc.exe` |
| 1808 | 2728 | `rfhyMVOQxfc.exe` |

### Parent-child relationships

```bash
python3 volatility3/vol.py -f 0C-002-memdump.mem windows.pstree
```

`pstree` confirms who launched whom and includes command paths.

![pstree execution chain](../Screenshots/walkthrough/04-pstree-execution-chain.png)

*Figure 4. The highlighted hierarchy reconstructs the suspicious execution chain.*

![pstree invoice path](../Screenshots/walkthrough/05-pstree-invoice-path.png)

*Figure 5. The command path identifies `invoice.docm` as the document opened by Word.*

```text
invoice.docm
└── WINWORD.EXE (3544)
    └── rad5163B.tmp.exe (1416)
        └── cscript.exe (2728)
            ├── rfhyMVOQxfc.exe (1292)
            └── rfhyMVOQxfc.exe (1808)
```

## 4. Reconstruct command execution

```bash
python3 volatility3/vol.py -f 0C-002-memdump.mem windows.cmdline
```

Important command paths:

```text
C:\Users\johnoc\Downloads\invoice\invoice.docm
C:\Users\johnoc\AppData\Local\Temp\rad5163B.tmp.exe
C:\Users\johnoc\AppData\Local\Temp\krtYMkVgyjNdd.vbs
C:\Users\johnoc\AppData\Local\Temp\rad41020.tmp\rfhyMVOQxfc.exe
```

![cmdline evidence](../Screenshots/walkthrough/06-cmdline-evidence.png)

*Figure 6. `cmdline` identifies the document, temporary executable, VBS script, and payload path.*

The `.docm` extension indicates a macro-enabled Word document. That fact alone is not proof of malware, but the child-process chain and temporary execution paths make the activity suspicious.

## 5. Recover terminated processes

```bash
python3 volatility3/vol.py -f 0C-002-memdump.mem windows.psscan
```

`psscan` recovered process structures that were no longer active. Selection focused on unusual names, suspicious parents, incident timing, temporary paths, and network evidence.

![psscan random process](../Screenshots/walkthrough/07-psscan-random-process.png)

*Figure 7. A random-looking process with PPID 1416 was recovered from memory.*

![psscan additional processes](../Screenshots/walkthrough/08-psscan-additional-processes.png)

*Figure 8. Additional short-lived processes appeared around 13:38–13:45 UTC.*

| Process | Reason for review |
|---|---|
| `RGoEsDNcZhEnl...` | Random-looking name, PPID 1416, suspicious timing |
| `bVwHCYX.exe` | Random-looking executable started at 13:38:23 |
| `tior.exe` | Started and ended at nearly the same time as other unusual processes |
| `notepad.exe` | Child of PID 1416 and active for about one second |

## 6. Analyze network activity

```bash
python3 volatility3/vol.py -f 0C-002-memdump.mem windows.netscan
```

![netscan suspicious connections](../Screenshots/walkthrough/09-netscan-connections.png)

*Figure 9. Several suspicious processes communicated with the same destination on TCP port 4444.*

| Process | PID | Remote endpoint | State |
|---|---:|---|---|
| `rad5163B.tmp.exe` | 1416 | `172.16.169.164:4444` | Established |
| `rfhyMVOQxfc.exe` | 1292 | `172.16.169.164:4444` | Closed |
| `rfhyMVOQxfc.exe` | 1808 | `172.16.169.164:4444` | Established |
| `bVwHCYX.exe` | 2708 | `172.16.169.164:4444` | Closed |

Port 4444 alone is not proof of malicious activity. Its significance comes from repeated communication by processes already connected to the suspicious execution chain.

## 7. Inspect payload capabilities

```bash
python3 volatility3/vol.py -f 0C-002-memdump.mem windows.dlllist --pid 1808
```

PID 1808 was selected because it was the active payload instance and maintained an established suspicious connection.

![dlllist PID 1808](../Screenshots/walkthrough/10-dlllist-pid-1808.png)

*Figure 10. `dlllist` confirms the payload path and loaded networking, Internet, and cryptographic DLLs.*

Relevant groups included:

- Networking: `WS2_32.dll`, `WSOCK32.dll`, `mswsock.dll`
- Internet: `WININET.dll`, `WINHTTP.dll`, `urlmon.dll`
- Cryptography: `CRYPT32.dll`, `CRYPTBASE.dll`

These DLLs are legitimate Windows components. They indicate available capabilities, not malicious behavior by themselves.

## 8. Examine suspicious memory

```bash
python3 volatility3/vol.py -f 0C-002-memdump.mem windows.malfind --pid 1808
```

![malfind PID 1808](../Screenshots/walkthrough/11-malfind-pid-1808.png)

*Figure 11. `malfind` identifies private RWX regions, shellcode-like bytes, and multiple `MZ` headers.*

`malfind` found five private `PAGE_EXECUTE_READWRITE` regions in PID 1808. The first contained shellcode-like 32-bit instructions. Four other regions began with `4D 5A`, the `MZ` signature used by Windows PE files.

These indicators are heuristic. Their value comes from correlation with the execution chain and the connection to `172.16.169.164:4444`.

## 9. Extract and inspect VAD regions

### Extraction

```bash
mkdir -p ~/DF-Lab/malfind_1808
python3 volatility3/vol.py -f 0C-002-memdump.mem \
  -o ~/DF-Lab/malfind_1808 \
  windows.malfind --pid 1808 --dump
```

![five extracted VAD dumps](../Screenshots/walkthrough/12-vad-extraction.png)

*Figure 12. Five suspicious VAD regions were extracted to Kali local storage.*

The dumps were kept on Kali and never executed.

### Hashing and hexadecimal inspection

```bash
cd ~/DF-Lab/malfind_1808
sha256sum *.dmp | tee hashes_sha256.txt
xxd -l 128 pid.1808.vad.0x20000-0x20fff.dmp
xxd -l 128 pid.1808.vad.0x420000-0x44bfff.dmp
```

![VAD hashes and hex inspection](../Screenshots/walkthrough/13-vad-hashes-hex.png)

*Figure 13. SHA-256 hashes were calculated, and hexadecimal inspection confirmed shellcode-like bytes and an `MZ` header.*

### Strings search

```bash
strings -a -n 5 *.dmp | \
  grep -Ei "http|https|172\.16\.169\.164|4444|cmd\.exe|powershell|cscript"
```

![VAD strings results](../Screenshots/walkthrough/14-vad-strings.png)

*Figure 14. Memory strings include WinHTTP functions and `tcp://172.16.169.164:4444`.*

This independently confirms that the same destination observed by `netscan` was present inside the suspicious process memory.

### Comparison with other PIDs

| PID | Process | Result |
|---:|---|---|
| 1416 | `rad5163B.tmp.exe` | 11 suspicious RWX regions, including shellcode-like code and 8 `MZ` headers |
| 1292 | `rfhyMVOQxfc.exe` | No regions returned, likely because the process had terminated |
| 2708 | `bVwHCYX.exe` | No regions returned, also a terminated process |

## 10. Locate and recover artifacts

### Locate file objects

```bash
python3 volatility3/vol.py -f 0C-002-memdump.mem windows.filescan | \
  grep -Ei "invoice|rad5163B|krtYMkVgyjNdd|rfhyMVOQxfc|RGoEsDNc|bVwHCYX|tior"
```

![filescan results](../Screenshots/walkthrough/15-filescan-results.png)

*Figure 15. `filescan` located the invoice document, an AutoRecovery copy, and both suspicious executables.*

Important offsets included:

| Offset | Artifact |
|---|---|
| `0x7ce10d70`, `0x7d2ccf10` | `invoice.docm` |
| `0x7d122ba8` | Word AutoRecovery artifact |
| `0x7f1526d0` | `rfhyMVOQxfc.exe` |
| `0x7f38fb58` | `rad5163B.tmp.exe` |

### Recover cached content

The direct offset attempt returned no data, but filename filtering recovered five cached artifacts:

```bash
python3 volatility3/vol.py -f 0C-002-memdump.mem \
  -o ~/DF-Lab/extracted_files \
  windows.dumpfiles \
  --filter "invoice|rad5163B|rfhyMVOQxfc" \
  --ignore-case
```

![dumpfiles recovery](../Screenshots/walkthrough/16-dumpfiles-recovery.png)

*Figure 16. Filename filtering recovered cached Word data and both suspicious PE images.*

### Identify and hash artifacts

```bash
cd ~/DF-Lab/extracted_files
file *
sha256sum * | tee hashes_sha256.txt
strings -a -n 5 *
```

![recovered artifact analysis](../Screenshots/walkthrough/17-recovered-artifact-analysis.png)

*Figure 17. Both suspicious executable artifacts were identified as 32-bit Windows PE files and hashed.*

Recovered content included:

- Two cached portions related to `invoice.docm`
- One Word AutoRecovery artifact
- One cached image for `rad5163B.tmp.exe`
- One cached image for `rfhyMVOQxfc.exe`

## 11. Complete process and Registry checks

### Compare process views

```bash
python3 volatility3/vol.py -f 0C-002-memdump.mem windows.psxview
```

![psxview output](../Screenshots/walkthrough/18-psxview.png)

*Figure 18. `psxview` compares multiple methods of detecting processes in memory.*

Differences between columns can indicate terminated, hidden, or partially removed process structures. A mismatch is a lead, not automatic proof of a rootkit.

### Review process handles

```bash
python3 volatility3/vol.py -f 0C-002-memdump.mem windows.handles --pid 1416
python3 volatility3/vol.py -f 0C-002-memdump.mem windows.handles --pid 1808
```

![handles PID 1416](../Screenshots/walkthrough/19-handles-pid-1416.png)

*Figure 19. Handles opened by PID 1416 include files, Registry keys, events, threads, and synchronization objects.*

![handles PID 1808](../Screenshots/walkthrough/20-handles-pid-1808.png)

*Figure 20. Handles opened by PID 1808 provide additional process-context evidence.*

### List and scan Registry hives

```bash
python3 volatility3/vol.py -f 0C-002-memdump.mem windows.registry.hivelist
python3 volatility3/vol.py -f 0C-002-memdump.mem windows.registry.hivescan
```

![registry hivelist](../Screenshots/walkthrough/21-registry-hivelist.png)

*Figure 21. `hivelist` identifies loaded system and user Registry hives.*

![registry hivescan](../Screenshots/walkthrough/22-registry-hivescan.png)

*Figure 22. `hivescan` searches memory for additional Registry hive structures.*

These plugins prepare the next phase: checking persistence locations such as services, `Run`/`RunOnce`, and scheduled tasks.

## 12. Timeline and conclusion

### Consolidated timeline

| Time UTC | Event | Interpretation |
|---|---|---|
| 11:56:34 | `OUTLOOK.EXE` active | Email context, not direct proof of document opening |
| 12:45:34 | `WINWORD.EXE` started | `invoice.docm` opened |
| 12:45:47 | PID 1416 started | Temporary executable launched by Word |
| 12:46:05 | `FTK Imager.exe` started | Examiner acquisition activity |
| 12:51–12:52 | `net`, `reg`, `systeminfo`, `NETSTAT`, `cmd` | Discovery and reconnaissance |
| 12:53:57 | `cscript.exe` and PID 1292 started | VBS and first payload execution |
| 13:38–13:40 | Unusual processes and repeated `whoami.exe` | Additional discovery activity |
| 13:45:12 | PID 1292 ended | First payload instance terminated |
| 13:45:17 | PID 1808 started | Payload relaunched five seconds later |
| 13:45:40 | Memory captured | Active payload captured shortly after launch |

### Main conclusion

The evidence strongly supports this compromise chain:

```text
invoice.docm
→ WINWORD.EXE
→ rad5163B.tmp.exe
→ reconnaissance + VBS execution
→ rfhyMVOQxfc.exe
→ 172.16.169.164:4444
```

Process relationships, command paths, repeated network connections, private RWX memory, shellcode-like instructions, `MZ` headers, extracted strings, and recovered PE artifacts all support the same reconstruction.

The analysis does not identify a specific malware family. Disk analysis is still required to confirm file origins, persistence, timestamps, Event Logs, MFT records, and the complete incident timeline.

## Safety note

This repository must not contain the original memory dump, disk image, extracted executables, VAD dumps, malicious documents, credentials, or personal data. Only sanitized outputs, hashes, screenshots, and analysis should be published.
