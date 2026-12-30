# Windows Forensics Investigation

A screenshot-led investigation of a Windows 7 SP1 x86 compromise using Volatility 3 and disk forensics. The work is documented in two parts.

## Investigation Methodology

The investigation follows the Order of Volatility principle:

- **Part 1 — Memory Forensics:** RAM was analyzed first because it contains volatile evidence, including running processes, active network connections, and in-memory malware artifacts.
- **Part 2 — Disk Forensics:** The disk image was analyzed next to investigate non-volatile evidence, including filesystem metadata, event logs, execution artifacts, and persistence mechanisms.

Correlating both evidence sources helps reconstruct the attack timeline and validate forensic findings.

## Part 1 — Memory Forensics

**Status: complete**

- The process tree links `invoice.docm` to a Temp loader, VBS activity, and `rfhyMVOQxfc.exe`.
- Suspicious processes contacted `172.16.169.164:4444`; memory review found private executable regions and matching network strings.
- Process, command-line, network, and recovered-artifact findings support the timeline. No specific malware family is attributed.

[Open the Part 1 memory walkthrough](docs/Windows_Memory_Forensics_Walkthrough.md)

## Part 2 — Disk Forensics

**Status: in progress**

- The split disk acquisition was integrity-checked; the walkthrough reviews MFT records and Windows Security, System, and PowerShell logs.
- Cross-source findings extend the UTC timeline and preserve the limits of MFT timestamps and Event Log attribution.
- Prefetch, Registry, Autopsy, and malware analysis remain upcoming.

[Open the Part 2 disk walkthrough](docs/Windows_Disk_Forensics_Part2.md)

## Repository safety

Raw disk and memory images, EVTX files, recovered files, malware samples, private case documents, credentials, and personal information are excluded. Only analysis and sanitized screenshots are included.
