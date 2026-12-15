# Threat report: PsExec-style service execution launching a hidden PowerShell stager

**Sample:** `LM_sysmon_psexec_smb_meterpreter.evtx` (EVTX-ATTACK-SAMPLES, Lateral Movement), host `IEWIN7`, recorded 2019-04-30 around 20:26 UTC.
**Telemetry:** Sysmon only (process, network, registry, pipe events).
**Alerts raised by this project's rules:** R001 (three events), R009 (services.exe spawning cmd.exe).

## What happened

| Time (UTC) | Event | What it shows |
|---|---|---|
| 20:26:51 | Sysmon 13 (x2) and 18 by `services.exe` / System | Registry and named-pipe activity from the Service Control Manager, consistent with a new service being installed and started over SMB |
| 20:26:52 | Sysmon 1: `services.exe` -> `cmd.exe /b /c start /b /min powershell.exe -nop -w hidden -noni -c ...` | The service launches a shell that starts PowerShell with no profile, hidden window and no interaction. **R001, R009** |
| 20:26:52 | Sysmon 1: `cmd.exe` -> `powershell.exe` | The inline command picks the 32-bit or 64-bit PowerShell and starts it as a child process. **R001** |
| 20:26:52 | Sysmon 1: `powershell.exe` -> `powershell.exe` with `FromBase64String('H4sI...')` inside a GzipStream | A second PowerShell decompresses and runs a base64 payload in memory (`H4sI` is the gzip header in base64). **R001** |
| 20:26:52 | Sysmon 10 | A process-access event follows the stager starting |
| 20:26:53-54 | Sysmon 3 (network) from System, then from `powershell.exe` | SMB traffic, then an outbound connection made by PowerShell itself, consistent with a callback to a listener |

## Why the detections fire

- **R001** looks for PowerShell combined with encoded or hidden-window flags. All three PowerShell launches in this chain carry `-nop`, `-w hidden`, `-noni` or an in-memory base64 loader.
- **R009** flags `services.exe` directly spawning `cmd.exe` or `powershell.exe`. Real services run their own binaries, so a service whose job is to start a shell is the signature of PsExec-style tools.

## What an analyst should do next

1. Find how the service was created: look for event 7045 / 4697 on `IEWIN7` and the source address of the SMB session (event 4624 logon type 3).
2. Identify the account used, and check for the same account on other hosts around the same time.
3. Isolate the host and capture memory, since the payload ran in memory and may not exist on disk.
4. Look for the destination address of the PowerShell network connection across the fleet.

## How an attacker could evade these rules

- Rename or re-flag PowerShell (for example `-ec` variants, caret or quote insertion in the command line) so string matching misses it; R001 relies on command-line text.
- Run the payload through a service binary of its own instead of `cmd.exe`, so R009's parent-child pattern never appears.
- Use a signed or trusted parent process. Rules based only on process names are weak against living-off-the-land variants.

These gaps are why the project also tests a behavioural model; see `reports/results.md` for how well it complements the rules, and README "Limitations" for why that model is only a triage signal.
