# Windows Memory Forensics Lab

## Objective

Investigate a compromised Windows memory image following the opening of an email attachment.

## Current findings

Volatility 3 identified the following suspicious execution chain:
invoice.docm +-- WINWORD.EXE (PID 3544) +-- rad5163B.tmp.exe (PID 1416) +-- cscript.exe (PID 2728) +-- rfhyMVOQxfc.exe (PID 1292) +-- rfhyMVOQxfc.exe (PID 1808)


Additional processes recovered by windows.psscan include:

- RGoEsDNcZhEnl...
- VwHCYX.exe
- 	ior.exe
- 
otepad.exe

These findings remain preliminary until correlated with network, memory-region and disk evidence.

## Completed analysis

- [x] Evidence hashing
- [x] windows.info
- [x] windows.pslist
- [x] windows.pstree
- [x] windows.cmdline
- [x] windows.psscan
- [ ] windows.netscan
- [ ] windows.dlllist
- [ ] windows.malfind
- [ ] Disk analysis
- [ ] Timeline and final report

## Important

The original evidence and potentially malicious extracted files are not included in this repository.
