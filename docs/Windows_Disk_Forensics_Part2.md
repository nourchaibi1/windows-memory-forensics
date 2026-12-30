# Windows Disk Forensics — Part 2

[← Back to Part 1: memory forensics](Windows_Memory_Forensics_Walkthrough.md) · [Project README](../README.md)

Part 2 adds disk evidence to the Part 1 investigation. Raw disk segments, the MFT, EVTX files, and recovered content remain in the private lab; only sanitized screenshots and selected findings are shown here.

## 1. Acquire the disk and identify its partitions

![FTK Imager partition view](../Screenshots/Part2/01-ftk-partitions.png)

*Figure 1. FTK Imager shows a 100 MB System Reserved NTFS partition and a 25,498 MB NTFS system partition.*

![FTK Imager MFT export](../Screenshots/Part2/02-mft-export.png)

*Figure 2. FTK Imager exported one `$MFT` file of 59,506,688 bytes.*

The source was a 25 GiB physical disk acquired as 18 split raw segments. The archive SHA-256 matched before and after extraction; streaming hashes of the ordered segments matched the acquisition sidecar.

| Hash of the composite image | Value |
|---|---|
| SHA-256 | `79590325AE48608334675A7B1D3A4579542FE4A6EDF6F6D680E841ED8EED23C0` |
| MD5 | `5923D26C881894E4686A4327FE1D8270` |
| SHA-1 | `D9B74EB7101CF9864B16A35C7AB8CC6424629F43` |

## 2. Extract and validate the MFT

![Mft2Csv configuration with local path redacted](../Screenshots/Part2/03-mft2csv-config-redacted.png)

*Figure 3. Mft2Csv is set to UTC, pipe delimiter, Unicode output, 1,024-byte records, and nanosecond precision.*

![Mft2Csv completion dialog with output path redacted](../Screenshots/Part2/04-mft2csv-complete-redacted.png)

*Figure 4. Mft2Csv reports that parsing completed and gives the elapsed time.*

![Mft2Csv output files](../Screenshots/Part2/05-mft2csv-output-files.png)

*Figure 5. The output folder contains the parsed MFT, parser log, and auxiliary CSV/SQL files.*

Figures 3–5 are captures of an earlier Mft2Csv run dated 22 November 2026. The findings below use the later read-only validation pass dated 28 December 2026.

The validated `$MFT` SHA-256 is `CCAB831EC570794982CD35B87252A05BFD3949025226006C287DA79EC2B68EB2`. Its CSV has 125 columns and 58,112 distinct records, with no row-shape errors or parser errors; the selected records do not intersect the 54 records mentioned in `$FILE_NAME` decode warnings. The earlier UI capture shows nanosecond precision, while the later parser log reports precision `3`; keep the exported timestamp strings as written and treat the run-setting difference as unresolved.

```powershell
Select-String -Path .\Mft.csv -Pattern 'invoice\.zip|invoice\.docm|invoice\.pdf|rad5163B|krtYMkVgyjNdd|rfhyMVOQxfc'
```

## 3. Correlate invoice and payload files

![Invoice-related MFT records with account names redacted](../Screenshots/Part2/06-invoice-mft-records-redacted.png)

*Figure 6. The MFT search shows invoice ZIP, document, PDF, AutoRecovery, and Recent shortcut records.*

![Temporary loader MFT record with account name redacted](../Screenshots/Part2/07-loader-mft-record-redacted.png)

*Figure 7. `rad5163B.tmp.exe` is an allocated 73,802-byte Temp record timestamped 12:45:47 UTC.*

![VBS MFT record with account name redacted](../Screenshots/Part2/08-vbs-mft-record-redacted.png)

*Figure 8. The allocated VBS record is timestamped just before Part 1’s `cscript.exe` activity.*

![Payload MFT record with account name redacted](../Screenshots/Part2/09-payload-mft-record-redacted.png)

*Figure 9. `rfhyMVOQxfc.exe` is an allocated 73,802-byte record timestamped 13:45:17 UTC.*

| Artifact | MFT record | Size | UTC observation and correlation |
|---|---:|---:|---|
| `invoice.zip` | 57648, 57656 | 130,019 bytes each | Outlook cache and Downloads records; file origin and extraction are unproven. |
| `invoice.docm` | 57659 | 85,487 bytes | FN/SI activity from 12:45:28.9697632 to 12:45:34.9431844 aligns with Part 1 Word activity. |
| `invoice.pdf` | 57660 | 46,190 bytes | Present beside the document; no evidence here that it was opened. |
| `rad5163B.tmp.exe` | 57670 | 73,802 bytes | 12:45:47.4047080; aligns with Part 1 PID 1416. |
| `krtYMkVgyjNdd.vbs` | 53054 | 99,623 bytes | 12:53:56.8484376; Part 1 shows `cscript.exe` at about 12:53:57. |
| `RGoEsDNcZhEnl.exe` | 53046 | 406,016 bytes | 13:38:22.5506241; aligns with a Part 1 recovered process. |
| `bVwHCYX.exe` | 53112 | 73,802 bytes | 13:38:22.9250265; aligns with Part 1 process and network findings. |
| `tior.exe` | 57931 | 91,648 bytes | 13:38:23.1590280; name/time align with a Part 1 recovered process. |
| `rad41020.tmp` (directory) | 53056 | — | 13:45:17.7000138; parent directory of `rfhyMVOQxfc.exe`. |
| `rfhyMVOQxfc.exe` | 53058 | 73,802 bytes | 13:45:17.7000138; aligns with Part 1 PID 1808. |
| `tmpA76F.tmp` (deleted) | 17539 | 87,136 bytes | 13:58:05.6107024, after the 13:45:40 memory capture; attribution is unknown. |

The exact name `invoice.doc` is absent from the parsed CSV; `INVOIC~1.DOC` is the 8.3 alias on the `invoice.docm` record. SI (`$STANDARD_INFORMATION`) and FN (`$FILE_NAME`) timestamps remain separate because they differ. MFT presence and timestamps support correlation, but do not establish execution on their own.

## 4. Review Windows Event Logs

![EVTX files in the Windows Event Logs directory](../Screenshots/Part2/10-event-log-files.png)

*Figure 10. The disk view includes Security, System, PowerShell, and other EVTX files for offline review.*

![Security Event ID 4688 filter with local path redacted](../Screenshots/Part2/11-security-4688-filter-redacted.png)

*Figure 11. Event Viewer is filtered for Security Event ID 4688; no matching process-creation records were found in the reviewed incident window.*

![System Event ID 7045 results with local path redacted](../Screenshots/Part2/12-system-7045-filter-redacted.png)

*Figure 12. The System log contains several Event ID 7045 service-install records around 12:17 UTC.*

![System Event ID 7045 details with account and host redacted](../Screenshots/Part2/13-system-7045-detail-redacted.png)

*Figure 13. The selected record installs ASP.NET State Service from the .NET Framework directory as a demand-start LocalSystem service.*

Five 7045 records between 12:16:55 and 12:17:53 UTC identify .NET Framework services. The selected ASP.NET entry is consistent with framework setup; the service name alone is not evidence of attacker persistence.

![Windows PowerShell Event ID 400 timeline with local path redacted](../Screenshots/Part2/14-powershell-events-redacted.png)

*Figure 14. Two PowerShell Event ID 400 engine-start records appear in the log.*

![PowerShell provider-start Event ID 600 with host redacted](../Screenshots/Part2/15-powershell-provider-redacted.png)

*Figure 15. The selected Event ID 600 records the Certificate provider starting under the later `ConsoleHost` session.*

EVTX XML gives the earlier Event ID 400 host as `MSFConsole` at 13:22:38 UTC (PowerShell 2.0); the later start is `ConsoleHost` at 13:40:11 UTC. Neither event includes a command line or script path, so the host label does not establish what commands ran.

```powershell
Get-WinEvent -FilterHashtable @{ Path = '.\Security.evtx'; Id = 4624, 4688 }
Get-WinEvent -FilterHashtable @{ Path = '.\System.evtx'; Id = 7045 }
Get-WinEvent -FilterHashtable @{ Path = '.\Windows PowerShell.evtx'; Id = 400, 600 }
```

Event Viewer displays local time (UTC+1 in these captures). The timeline below uses the UTC `SystemTime` value from each event’s XML.

| UTC | Source | Observation |
|---|---|---|
| 12:04:29.3999403–12:04:29.4259481 | Security 4624 | Three Type 3 NTLM logons for `ANONYMOUS LOGON`, source `172.16.169.164`, ports 42468, 42470, 42472; no process name or PID. |
| 12:16:55–12:17:53 | System 7045 | Five .NET Framework service registrations, including ASP.NET State Service. |
| 12:44–12:45:34 | MFT + memory | Invoice ZIP/document records align with Word opening `invoice.docm`. |
| 12:45:47–12:53:57 | MFT + memory | Temp loader, reconnaissance commands, VBS timestamp, `cscript.exe`, and first payload PID 1292 align. |
| 13:03:34–13:03:35 | MFT | Recent/Word invoice shortcuts update; a nearby 512-byte Temp record has no established relationship. |
| 13:22:38 | PowerShell 400 | Engine starts with host name `MSFConsole`; command/script fields are empty. |
| 13:38:22–13:40:11 | MFT + memory + PowerShell | Later Temp executable records align with unusual processes and discovery activity; a separate PowerShell start uses `ConsoleHost`. |
| 13:45:12–13:45:40 | MFT + memory | PID 1292 ends, PID 1808 starts five seconds later, and the memory capture follows 23 seconds after that. |
| 13:58:05 | MFT | Deleted Temp record time is later than the memory capture and is not attributed. |

The Security log’s earlier source address is the same `172.16.169.164` later seen as the suspicious payloads’ remote endpoint on TCP port 4444. This supports a cross-source correlation, not proof that the anonymous logons caused the later activity or identify the operator. No Event ID 4688 or PowerShell Operational records were present in the reviewed incident window.

## 5. Scope and next steps

The supplied document contained 18 valid embedded screenshots. Fifteen are included here after redaction; three were left out because they were a context-menu step, an unrelated 4624 account logon, or a duplicate System view. The document did not contain a detail-pane capture of the three anonymous 4624 source-IP events, the results of the 4688 filter, or the 13:22:38 `MSFConsole` Event 400; those findings were checked directly in the EVTX XML.

Prefetch, Registry, Autopsy, and malware analysis are upcoming. No raw disk image, MFT, EVTX file, executable, script, or recovered content is included in this repository.
