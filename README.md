# Bulwark: Blue Team defense console for the CCDC domain controller

Bulwark runs **on the Windows Server 2022 AD/DNS box during the competition**. It tells you what's wrong, helps you fix it, proves it's fixed with a live system check, and makes sure you're still scoring.

- **Zero dependencies.** Plain Windows PowerShell 5.1 (built into Server 2016–2025). No installs, no Python, no internet and no CDNs. About 220 KB.
- **Local only.** The console binds to `127.0.0.1` with a per-session token. It never opens a port the Red Team can see. (Tested: a connection to the DC's LAN IP is refused.)
- **Scoring-aware.** Every automated fix runs the scoring probes before and after, and **rolls itself back** if anything that was passing starts failing.
- **Evidence-based checklist.** A checklist item only ticks when a live check passes. You can't tick it by hand.
- **Lightweight.** A full 93-check scan takes about 20 s on a 2-vCPU / 2.5 GB DC. The Sentinel EDR pass takes about 6 s per minute.
- **Detects and responds.** Sentinel (a SYSTEM scheduled task) watches event logs and live state every minute. It auto-reverts firewall/Defender tampering, IFEO backdoors, malicious new tasks and scored-DNS tampering.

Everything is based on the *2026 Midwest Invitational CCDC Team Pack* (scored services p.14–15, systems rules p.17, competition play p.19, scoring p.21).

---

## Competition runbook (print this page)

**Before the event:**

1. On the laptop: commit, run `tools\New-BulwarkRelease.ps1` (builds the manifest from the exact `git archive` bytes and re-verifies them), commit `release.json`, then tag that commit (for example `git tag cc-2026; git push --tags`). Write the printed **fingerprint** on this page: ________________.
2. The DC can only download from a location the packet allows: freely available public resources, no USB or private staging. **This repository is private today**, so before the event either make it public or attach the tagged ZIP to a public release, and check with the competition rules that this is approved. Then practice the exact download below on a lab DC.
3. Offline option (lab only, the competition has no removable media): copy the extracted folder into the VM with `tools\Push-BulwarkToLab.ps1`, and stage tools/Testimo with `tools\Stage-ToolsForLab.ps1` / `tools\Stage-TestimoForLab.ps1` (`Install-Testimo.ps1 -OfflinePath` installs the pinned versions from that folder).

**At drop flag (on the 2022 AD console in NETLAB):**

1. Open PowerShell **as Administrator** and download the tagged release, extract it and unblock it (GitHub's ZIP of tag `cc-2026` extracts to a folder named `bulwark-cc-2026`; `Bulwark.cmd` is at the top of that folder):
   ```powershell
   Invoke-WebRequest https://github.com/TateWilson1/bulwark/archive/refs/tags/cc-2026.zip -OutFile $env:TEMP\b.zip -UseBasicParsing
   Expand-Archive $env:TEMP\b.zip C:\ -Force; Get-ChildItem C:\bulwark-cc-2026 -Recurse | Unblock-File
   powershell -ExecutionPolicy Bypass -File C:\bulwark-cc-2026\tools\Test-BulwarkRelease.ps1
   ```
   The last command checks every file against `release.json` **without loading Bulwark** and prints the fingerprint: it must say VERIFIED and match the one written above (`config/profile.json` may show as EDITED once you adapt it). Then double-click `C:\bulwark-cc-2026\Bulwark.cmd` and accept the elevation prompt. The console locks the folder to administrators and re-runs the same check before it loads any engine code; it refuses to start on a mismatch.
   The first screen shows the **host / domain / profile** together. If the host or domain differs from `config\profile.json`, every change is blocked until you fix the profile or press **This is the right DC: accept it**. On a member server (even with RSAT), Bulwark never enables changes.
2. Click **Mark drop flag**. From this moment, any privileged password set earlier counts as an unchanged default.
3. Click **Scan all** (about 15 s). Work the **Priorities** tab from the top.
4. **Phase 0 – Keep scoring** must be all green first: scored DNS records, ports open from any source (no knife-edge), services, WinRM end to end, scoring accounts.
5. **Passwords & admins** tab: create your own admin account (step 1), log in as it, change the built-in Administrator password (step 2), then **lock the admin groups** (step 3) so only your admins (and svc-splunk, if it needs it) stay in Domain Admins and the other admin groups. Change the other default passwords (`ID-DEFAULT-PASSWORDS`); for any account the scorer uses, submit `username,password` on **Quotient → PCR** straight away.
6. Apply the Phase 1 auto-fixes one at a time. After each one, read the result toast:
   - `verified`: fixed and proven
   - `rolled-back`: the scoring guard caught a regression and undid it
7. Run `Harden-Firewall.ps1` (or apply **GPO-BULWARK-DC** and **EDR-SENTINEL** from the console). The firewall is then enforced by Group Policy, so a local "firewall off" no longer sticks, and Sentinel re-enables it within a minute if it is ever off.
8. **Rotate passwords** on the **Passwords** tab and submit the CSV on Quotient PCR for scored accounts.
9. **Save baseline** once Phase 1 is clean. From then on, the *Continuous* drift checks flag every new admin, account, task, service, port, firewall rule, GPO, DNS record and Defender exclusion.
10. Keep the scoreboard website open in a browser. Bulwark does **not** connect to it (the scorer's address rotates and teams often can't reach it from the DC). Bulwark answers one question: is anything **on this DC** stopping the scorer? Green in Bulwark but down on the scoreboard means look outside the DC: the router or firewall, or a changed password not yet on Quotient PCR.
11. When you find the Red Team (or Sentinel raises DCSync / ZeroLogon / pass-the-hash), open **Evict red team**, build the plan, untick anything you want to keep and press **Evict now**: implants killed, sessions closed, persistence removed, accounts the account policy selects by default re-passworded, with scoring probes before and after and a per-action result (done / partial / failed / skipped). The **krbtgt** and **DC machine password** resets are separate recovery actions, off by default: tick them only when you believe the domain keys were stolen.
12. Keep the **Alerts** tab open. Use **Live response** to end sessions, kill processes or block a proven-malicious IP. Every 15–30 minutes, **Scan all** again. Open findings in *Drift & detection* are incident-report material. **Export → Incident report starter** pre-fills one; **Export → HTML report** prints to PDF for injects.

**Do not:**
- restrict scored ports to the scorer's IP (packet rule 9)
- block ICMP (rule 12)
- rename the DC, change its IP, or rename users (rules 6, 7 and 11)
- disable WinRM or DNS
- enable a low account-lockout threshold (the Red Team will lock out your scoring users)

**Weak passwords are tested offline only.** `ID-WEAK-PASSWORDS` never makes a logon attempt (scans, recurring scans and fix verification are passive). It reports the deep scan's offline **Password audit** (DSInternals compares hashes read on this DC with common passwords), including when it ran and whether it completed.

---

## The dashboard (home screen)

There is one app, no modes. It opens on the **Dashboard**, one screen in plain words built so anyone on the team can run it without the person who set it up. Every tool page (Every check, Checklist by phase, Scoring checks, Alerts, Who is on the server, Kick out the Red Team, Passwords & admins, Change log & undo, Group Policy, Deep scans, Testimo, Reports) is in the left menu. Gray means fine; red means someone has to act. The only green is the scoring answer: a check mark when nothing on the DC is stopping the scorer, and faint green bars for passing scoring checks. Each fact appears in one place, and each problem carries its own button.

1. **First-hour setup strip.** The next setup step, its reason and one button that does it; it disappears when every step is done. Steps: start the competition clock, check the whole server, make sure you are scoring, back up DNS, lock the doors, watch the SQL server and Windows 11 too (nothing to do on them: Group Policy sets them up within 90 minutes), make your own admin, change the Administrator password, take admin rights from everyone else, fix everything safe, change everyone's passwords (then paste into Quotient PCR), reset krbtgt twice (kills golden tickets; on the SQL server and Windows 11 run `klist -li 0x3e7 purge` and `klist purge` and restart services that run as a domain account, or wait a few minutes), take a snapshot.
2. **Is anything on this server stopping the scorer?** Answered by checks run on the DC every minute. Bulwark does not connect to the scoreboard: green here while the board shows a service down means the problem is outside the DC (router, firewall, a password not on PCR).
3. **One box per scored service** (DNS, WinRM, Ping, Active Directory): what it does for the scorer, how many of its checks pass, and when broken, why and a Fix button.
4. **Signs of the Red Team.** Judged by what happens, never by address or account (the scorer and the Red Team can share both, and addresses rotate): processes acting like attack tools, remote shells doing more than a scoring check, console/RDP sign-ins by non-team accounts, and Sentinel alerts for real actions in the last hour. Each has the buttons that deal with it: end the session, stop the program, change or disable the account. Things Bulwark fixed by itself are one line.
5. **To fix.** Critical first, then High, then Medium. Details shows whether Bulwark can fix it itself, what it looks like right now and after the fix, why it is bad, the steps by hand when needed, and which tool found it.
6. **Protections line.** Firewall, antivirus, attack watcher, admin groups, deep scan status, and Check everything again.

Alerts caused by Bulwark's own changes are labelled **Made by Bulwark** and kept off the dashboard (still listed on the Alerts page at info level). Account alerts are only labelled that way when Bulwark's own change names that exact account, so a rogue account created at the same moment still alerts (tested).

## Using the console

The console opens on **Start here**, which answers three questions: am I OK, what do I do next, and what's left?

- **Headline** – red *Action needed* (with what's broken), amber *Mostly good*, or green *All clear*. It also shows time since drop flag and when you last scanned.
- **Health tiles** – Scoring, Firewall, Defender, EDR (Sentinel), Alerts and Hardening. Each tile is green, amber or red, says in one sentence what's wrong, and has the button that fixes it (for example *Turn it on safely* or *Lock it*). The same status appears as pills in the header on every page.
- **Do this next** – the top actions in order: unacknowledged high/critical alerts, then broken scoring, then the highest-priority findings. Each has one button.
- **First 15 minutes playbook** – nine steps:
  1. mark the drop flag
  2. scan
  3. confirm scoring
  4. lock the firewall and start the EDR
  5. change passwords
  6. remove backdoors
  7. apply safe fixes
  8. save a baseline
  9. connect the scoreboard

  Steps tick themselves off from live checks, and the current step is highlighted.
- **Fix all safe issues** – applies every failing check whose fix is safe for scoring and undoable, one at a time behind the scoring guard. A log shows *fixed*, *neutralized* or *rolled back* for each.
- **Alert banner** – a red bar across every page when a new critical alert arrives, with the count in the browser tab title and an optional beep (toggle on the Alerts page).
- **Alerts page** – each alert shows *What to do* in plain words, whether Sentinel already handled it, the evidence, and buttons to open the related check, block the source IP, or start an incident report pre-filled from that alert.
- **Finding details** – every item reads *1. What's wrong* (evidence) → *2. Why it matters* → *3. What to do* (one big fix button plus Verify, with manual steps underneath) → *4. Effect on scoring* (*Safe for scoring* / *Could affect scoring – watch the Scoring page after* / *Likely affects scoring*).
- **Status words** – *Fix*, *Review*, *OK*, *Info*, *N/A* instead of pass/fail codes.
- **Regression watch** – every 5 minutes Sentinel re-checks about 30 critical controls (scoring, firewall, Defender, privileged groups, persistence, GPOs, DNS, credential protection). It raises *Fixed control broke again* when something you fixed is undone.

The sidebar groups the rest: **Defend** (Fix list, Checklist), **Watch** (Alerts, Scoring), **Respond** (Live response, Passwords), **Investigate** (Changes & baselines, Group Policy, Testimo) and **Report** (Reports & IR).

## What it checks (110 checks, 14 categories)

| Phase | Focus | Examples |
| --- | --- | --- |
| 0 Keep scoring | The 40% service score | Scored A record exact over UDP and TCP (catches rogue round-robin records); scored ports and ICMP allowed from any source, evaluated against the active firewall profile and the listening process; DNS/WinRM/NTDS/KDC/Netlogon/ADWS running; WinRM listener + authenticated PowerShell round trip + scoring endpoint; scoring accounts enabled, unlocked, unexpired |
| 1 First 15 minutes | Red Team's fastest wins | Default passwords, unexpected privileged-group members, DCSync / AdminSDHolder backdoor ACEs, AS-REP roasting, unconstrained delegation, RBCD, Zerologon enforcement, DSRM backdoor, WDigest, Spooler, SMBv1/signing, non-secure DNS updates, zone transfers, DNS plugin DLL, IFEO / sticky keys, accessibility binaries, malicious tasks / services / Run keys / WMI consumers, LSA packages, Winlogon, GPP passwords, odd listeners, Defender off or with exclusions, firewall off, audit policy, command-line and PowerShell logging, log sizes, AD Recycle Bin |
| 2 First hour | Protocol depth | NTLMv2-only, LDAP signing, anonymous enumeration, LLMNR, RDP NLA, WinRM Basic/unencrypted, PowerShell 2.0, LSA protection, reversible encryption, DES, MachineAccountQuota, Pre-Windows 2000 group, password policy, Kerberoastable admins, SID history, shares |
| 3 Ongoing | Longer-term | krbtgt rotation, LDAPS channel binding, patch age, Sysmon, DNS recursion/forwarders review, WPAD block list |
| Continuous | Detect and respond | Baseline drift (privileged groups, users/computers, persistence, GPO/NETLOGON, DNS, ports/firewall/shares/Defender) and Defender detections since drop flag |

Each check carries severity, phase, **scoring risk of its fix** (none/low/medium/high, with a note), MITRE ATT&CK IDs, an explanation, and guided manual steps. 66 have an automated fix; every fix records undo data except the few marked irreversible (Recycle Bin, krbtgt reset, WMI consumer removal, WinRM re-enable, DNS block list).

Run `.\Invoke-Bulwark.ps1 list` for the full catalog.

## Hidden code-loading hooks (PERSIST-HOOKS)

Ideas taken from BLUESPAWN's persistence hunts. `PERSIST-HOOKS` looks where Run keys, services and tasks do not: cmd.exe `AutoRun` (machine and per user), a Startup folder redirected through `User Shell Folders`, LSA extension DLLs, `Winlogon\Notify` DLLs, per-user COM classes that override a machine-wide class, PowerShell profile scripts, per-user screensavers and BITS jobs with a notification command. Every finding has a **certainty** (STRONG / MODERATE / WEAK: how rarely that place is used legitimately, raised when the file it points at is unsigned, missing or in a user-writable folder) and shows the **file it would run** with its signer. It is review-first (not in Fix all safe); the fix removes registry hooks and moves profile scripts to the Bulwark quarantine folder, all undoable.

## Firewall hardening and anti-tamper

A favorite Red Team move is to turn the firewall off and plant something that keeps turning it off. Bulwark defends in three layers:

1. **Hunt** (`FW-TAMPER-PERSISTENCE`). It searches scheduled tasks, services, Run keys and the Startup folder, WMI consumers, every SYSVOL/GPO script, and firewall policy registry values for `netsh advfirewall ... off`, `Set-NetFirewallProfile -Enabled False`, MpsSvc/BFE tampering and allow-all rules. It decodes `-EncodedCommand` payloads first. The fix disables tasks and services (kept as evidence) and removes Run values and WMI consumers. `FW-SERVICES`, `FW-BROAD-ALLOW` and `FW-LATERAL-RULES` cover a stopped firewall service, allow-all rules and remote-management rule groups.
2. **Enforce** (`GPO-BULWARK-DC`). The firewall state, default-deny inbound, logging and the scored-port allow rules live in a GPO linked to the Domain Controllers OU. Policy overrides local changes. Tested: after `netsh advfirewall set allprofiles state off` the effective firewall stayed **on**.
3. **Revert** (Sentinel watchdog). If the firewall is ever found off, Sentinel ensures the scored-port rules exist, turns it back on, raises a critical alert naming the suspected persistence, and records who did it (firewall event 2003, command line from 4688).

`Harden-Firewall.ps1` runs the whole sequence behind the scoring guard. Use `-WhatIf` to preview it.

**Outbound (egress) control** (`FW-EGRESS-LOLBINS`). Red team C2 (Mythic, Sliver, Cobalt Strike) and download cradles call *out*, and default outbound is Allow. Bulwark adds outbound **block** rules for 28 interpreters and LOLBins (PowerShell, cmd, rundll32, regsvr32, mshta, certutil, bitsadmin, wscript/cscript, curl, msiexec, MSBuild, InstallUtil...) to every address outside the team network. Default outbound stays Allow, so DNS forwarding, Windows Update and Defender updates are untouched, and replies to inbound scoring are never affected. Bulwark's own downloads open the block only while they run. Sentinel re-creates the rules within a minute if they are deleted or the firewall is reset. The team network is `network.internalSubnets` in `profile.json`; if unset, the subnets the DC is attached to plus its internal/public IPs.

**Scope DC-only ports** (`FW-SCOPE-DC-PORTS`, Phase 3, optional). Limits the built-in AD DS, Kerberos, Netlogon, SMB, RPC, WMI and remote-management rules to the team network, so a red team box outside it can't reach SMB/RPC/LDAP (ZeroLogon, DCSync, psexec, pass-the-hash all need them). DNS 53, WinRM 5985 and ICMP are never scoped: they stay open to any source (rules 9 and 12). Set `network.internalSubnets` to include every domain member's subnet first.

## Sentinel EDR

Install it from the **Alerts** tab (or `EDR-SENTINEL`). It runs every minute as SYSTEM from `C:\ProgramData\Bulwark\app`, so it keeps working if the download folder is deleted, and **also at once** when a scored or core service stops, crashes or changes start type, or a firewall rule or profile setting changes (scheduled-task event triggers). On the lab DC that cut recovery from a stopped DNS/WinRM service or an attacker's block rule from 50-60 s to 10-18 s, and none of those attacks cost a scoring round any more. It also **disables any local firewall block rule that stops the scorer** on a scored port or ICMP (kept as evidence, Undo in Changes; rules pushed by a GPO are alerted instead). When an audited persistence key changes, it re-runs the `PERSIST-HOOKS` hunt right away. Detections:

| Source | Detects |
| --- | --- |
| Security 4688 (command lines) | LSASS dumping, NTDS/hive extraction, firewall or Defender disabling, log clearing, account creation and admin-group adds, task/service creation, encoded/hidden PowerShell, download cradles, PsExec/WMI/WinRS lateral movement, AD recon, shadow-copy deletion, sticky-keys setup |
| Security 4720/4728/4732/4756/4724 | New accounts, privileged-group additions, password resets |
| Security 4698/4702, 4697 / System 7045 | New or modified scheduled tasks (malicious ones flagged critical), new services (PsExec flagged) |
| Security 4662 / 4769 / 4768 | DCSync by non-DC accounts, RC4 service tickets (Kerberoasting), AS-REP roasting |
| Security 4625/4771 | Password spray and brute force (8+ failures from one source per minute) |
| Security 4624 | Network or RDP logon from a new source IP |
| Security 5136 | GPO created or modified, GPO links, AdminSDHolder, RBCD, SPN, SID history and key-credential changes |
| Security 1102, System 104, 4719 | Logs cleared, audit policy changed |
| Firewall log 2003/2004/2006… | Firewall turned off (and whether policy kept it on), allow rules added, Bulwark scored rules deleted |
| Defender 1116/1117/5001/5007 | Malware detections, real-time protection off, exclusions added |
| PowerShell 4104 | Offensive tooling, AMSI bypass, download-and-execute, firewall/Defender tampering in script blocks |
| DNS audit 515/516 | Changes to the scored DNS name |
| Security 4742, System 5827-5831 | ZeroLogon: DC machine password reset anonymously, vulnerable Netlogon connections denied or allowed |
| Security 4624 (NTLM) | Privileged account network logon with NTLM from another host (pass-the-hash pattern) |
| Security 4688 (remote shells) | WMI/SMB remote-exec traces on the victim side (`cmd.exe /Q /c ... \127.0.0.1\ADMIN$\__...`, `%COMSPEC% /Q /c echo`) |
| Security 4726, 4616 | User deleted (scoring/protected accounts are restored from the Recycle Bin automatically), system time changed (Kerberos breaks beyond 5 minutes) |
| Live-state watchdogs | Firewall off or service stopped, Defender real-time off, IFEO debugger, new privileged member, new task, new service, scored A record altered, **scored or core service stopped/disabled** (restarted within a minute and the planted killer neutralised), egress rules removed (re-created) |
| Network (no Sysmon needed) | New listening port (critical if the program isn't Microsoft-signed), outbound connection leaving the team network from an unsigned program or a LOLBin |
| `ForwardedEvents` (member servers) | The same rules for the SQL server and Windows 11: their process creation, PowerShell, new local accounts and admins, services, tasks, logons (scored RDP account excluded), spray, Defender, firewall and Sysmon events. Each alert is titled `[CCDC-SQL] ...` and carries `host`. `MEMBER-SILENT` when a member stops sending for 10 minutes. |

Auto-responses default to on for firewall, Defender, IFEO, malicious new tasks, the scored DNS record, scored/core services, egress rules and restoring deleted scoring accounts. Clock correction (`timeTamper`) is off by default: it can't tell a red team change from your own fix, so it only alerts. They default to off for removing privileged-group members, since an inject might add an admin. Change them under `sentinel.autoRespond` in `profile.json`. Every auto-response is journaled with undo data.

**Member servers** (`LOG-MEMBER-FORWARDING`, first-hour step *Watch the SQL server and Windows 11 too*): the members push their security events to this DC with Windows Event Forwarding. That means a source-initiated subscription `Bulwark-Members`, members connecting out to the DC's existing WinRM 5985 with Kerberos, and the GPO *Bulwark - Member Monitoring* applied to Domain Computers only. Sentinel reads them from `ForwardedEvents`. Nothing new listens on the members, no credentials are stored, and only logging changes there. Actions that only make sense on the DC (Recycle Bin restore, clock correction, registry re-hunt) are not run for member events. Why this design, and what is forwarded: [docs/member-monitoring.md](docs/member-monitoring.md).

Signatures are stored base64-encoded in `engine/lib/signatures.json`. Defender's AMSI blocks any script that contains attack-tool names in clear text, including a detector.

## Group Policy audit and hardening GPOs

The **Group Policy** tab reads every GPO straight from SYSVOL: Registry.pol, GptTmpl.inf (user rights, restricted groups, security options, account policy), startup/logon scripts and Group Policy Preferences. It also lists who can edit each GPO. Critical findings include firewall or Defender disabled by policy, scripts and GPP scheduled tasks pushed to machines, SeDebug/SeBackup granted to broad groups, restricted groups adding admins, cpassword, and non-admin GPO editors. A malicious GPO is disabled (not deleted) so you keep the evidence.

Bulwark's own GPOs:
- **Bulwark - DC Hardening**, linked to the Domain Controllers OU (37 settings). Firewall on/default-deny/logging, with the scored DNS/WinRM/ICMP allow rules inside the GPO. Defender real-time protection enforced, with local exclusions ignored. Advanced audit policy (audit.csv), PowerShell and command-line logging, LLMNR off, WDigest off, no LM hashes, anonymous enumeration restricted, SMB1 off with signing required, Spooler disabled, Zerologon enforcement, RDP NLA, larger event logs. Tested: it took the lab's knife-edge WinRM from 19/20 to **20/20** probes.
- **Bulwark - Domain Baseline**, linked to the domain (not enforced, so the DC GPO wins where they differ). Logging, credential protection, NTLMv2 only, PUA blocking and the re-apply setting; it doesn't touch firewall state, ports, services or RDP, so the SQL and workstation scoring is unaffected.
- **Bulwark - Admin Group Lock**, linked (enforced) to the Domain Controllers OU. Restricted Groups with the exact members of Domain Admins, Enterprise Admins, Schema Admins, Administrators, the Operators groups, Group Policy Creator Owners, Key Admins and DnsAdmins. Set it from **Passwords & admins** (see below).

The DC GPO also turns off RDP on the DC (the team uses the console; RDP is scored only on the SQL server, which this GPO doesn't touch), requires NTLMv2 and audits all NTLM logons (event 8004), runs LSASS as a protected process (after one reboot), blocks potentially unwanted apps, requires SMB signing for outgoing connections and writes PowerShell transcripts to `C:\ProgramData\Bulwark\transcripts` (about 2 KB per session). Its link is **Enforced** and first in order, so a GPO the Red Team links closer to the DC can't override it. Its security options are also in the GPO's security template, because the Security extension runs after the Registry one: otherwise the Default Domain Controllers Policy (which sets LDAP signing to "None") would win.

**Re-apply every refresh.** Both Bulwark GPOs set "Process even if the Group Policy objects have not changed" for registry, security (including Restricted Groups) and audit policy. Normally a GPO is only re-applied when the GPO itself changes, so a Red Team edit to a policy value survives. With it, every background refresh (5 minutes on a DC) puts the GPO's own settings back. What that means for you:
- Values the GPO defines are re-applied: firewall profile state and default actions, the scored-port rules, Defender settings, audit policy, the hardening values, privileged group membership. To change one of those, change it in the GPO (or Bulwark), not locally, or it reverts within 5 minutes.
- Anything the GPO doesn't define is left alone: firewall rules you add locally keep working (local rules are merged), other registry values, services, DNS. Tested: a local allow rule and an unrelated registry value both survived the refresh while the planted "firewall policy off", "Defender real-time off" and "process auditing off" were all reverted.
- The same applies to any other GPO, including the Default Domain Controllers Policy. Bulwark's registry fixes on a DC therefore also pin security options into the DC GPO, so a conflicting GPO can't undo them.

Undo removes the GPO and refreshes policy. Values written outside `Policies` keys (WDigest, Spooler start type, SMB1, LmCompatibilityLevel, RunAsPPL) stay until changed.

## Verified tools and Bulwark's own integrity

- **Pinned downloads.** `config/tools.json` lists every third-party tool with its source URL and SHA-256: Sysmon 15.22 from Microsoft, and the sysmon-modular balanced config (MIT, matched against the publisher's SHA256SUMS). `TOOLS-VERIFIED` and `LOG-SYSMON` download, verify and install them. Sysinternals URLs aren't versioned, so if Microsoft updates the zip, the new hash is accepted only when every executable inside has a valid Microsoft signature. Lab: `tools\Stage-ToolsForLab.ps1` pre-loads them into the offline DC.
- **Self-integrity (`BW-INTEGRITY`).** Before publishing, run `tools\New-BulwarkRelease.ps1`. It writes `release.json` (SHA-256 of all files) and prints a **fingerprint**; write it on your printed runbook. The check flags any modified or extra script (a planted `.ps1` in `engine\checks` would run as SYSTEM inside Sentinel) and any folder non-admins can write to. `profile.json` is excluded so you can edit it on the day.
- **Folder lock.** Folders unzipped under `C:\` inherit *Authenticated Users: Modify*, so any domain user could edit scripts the console and Sentinel run as admin/SYSTEM. The console locks its folder to SYSTEM/Administrators at start, and `BW-INTEGRITY`'s fix does the same.

## ASR rules, Sysmon and DNS recovery

- **`AV-ASR-RULES`** – Defender attack surface reduction (built into Server 2022, no extra license).
  - **Block:** LSASS credential theft, WMI-subscription persistence, vulnerable signed drivers, Safe-Mode reboot, script-launched downloads, unsigned USB processes.
  - **Audit only:** PsExec/WMI process creation (could affect remote admin or scoring) and obfuscated scripts (needs cloud protection).
  - Also enforced by the *Bulwark - DC Hardening* GPO. Blocks raise `ASR-BLOCK` alerts (Defender 1121).
- **`LOG-SYSMON`** – installs Sysmon with the pinned config and verifies the loaded config hash. Measured at **18 MB** on the lab DC. Sentinel restarts it if it's stopped and adds Sysmon detections:
  - LSASS memory access (10) and remote-thread injection (8)
  - implant named pipes such as Cobalt Strike's `MSSE-*-server`/`postex_*`, plus PsExec and Sliver (17/18)
  - LOLBins making outbound connections (3)
  - WMI subscriptions (19–21), unsigned drivers (6), process tampering (25)
  - registry autoruns, IFEO, LSA, firewall and Defender keys (12/13)
  - files dropped in Startup, Tasks or SYSVOL script folders (11)
  - Sysmon stopped or reconfigured (4/16)
- **`DNS-BACKUP` and the DNS backups card** (Changes & baselines):
  - backs up every primary zone (zone file plus a record-level copy plus the zone ACL)
  - **What changed?** compares live DNS with the backup
  - **Restore deleted records** puts back missing records, or whole deleted zones, and leaves extras for you to review
  - the check fails as soon as anything in the backup goes missing
- **`DNS-ZONE-ACL`** – finds Deny entries (the "lock admins out of DNS" trick seen at CCDC) and rogue full-control or delete rights on AD-integrated zones, and removes them, with undo.

## Incident reports

On **Reports & IR**, tick the alerts that belong to one incident and press **Build incident report**. Bulwark generates a printable HTML report (print to PDF for NISE) with:
- a summary: detections, first/last time, ATT&CK techniques, source IPs, accounts
- a timeline with the evidence (command lines, hashes, pipes, registry keys)
- Sentinel's automatic responses
- every related action from the change journal
- yellow boxes for what only your team knows: narrative, impact, root cause

The Alerts page has a per-alert *Start incident report* button for a quick text version.

## Testimo integration (AD health)

[Testimo](https://github.com/EvotecIT/Testimo) (Evotec, free on the PowerShell Gallery, Windows PowerShell 5.1) runs about 90 forest, domain and DC test sources. It's strongest on *health*: replication, FSMO, DNS forwarders and resolution, SYSVOL/DFSR, time sync, services, ports, LDAP/SMB/RDP settings, GPO permission consistency and privileged groups. Bulwark complements it with security fixes, undo and the scoring guard. The two are bridged:

- **Testimo** tab → **Run CCDC set** or **Run everything**:
  - Testimo runs in a separate background process (it changes global PowerShell preferences and loads large modules), so the console stays responsive.
  - The CCDC set is every security-category source, plus the health of what scoring and authentication depend on.
- Results are normalized (pass/fail/skip, target, source, test, detail, importance → severity) and imported into Priorities as `TESTIMO-AD-HEALTH`.
- Every failure maps to the Bulwark check that can fix it, with a button to open it. For example, krbtgt age → `ID-KRBTGT-AGE`, LDAP insecure bindings → `PROTO-LDAP-SIGNING`, SMB protocols → `PROTO-SMB1`, GPO permissions → `GPO-EDIT-RIGHTS`, WinRM → `SCORE-WINRM`.
- Testimo's HTML report is saved under `C:\ProgramData\Bulwark\exports` and linked from the tab.
- Install it at the competition with `tools\Install-Testimo.ps1` (PowerShell Gallery; internet needed). In this isolated lab, run `tools\Stage-TestimoForLab.ps1` on the laptop: it `Save-Module`s Testimo and its dependencies and copies them into the AD VM. Bulwark works without Testimo; the check reports `skip`.

Notes:
- Testimo's GitHub repo has no LICENSE file; it is free to download from the Gallery, which satisfies the packet's free-software rule.
- It calls the GitHub API for a version check, which is harmless offline.

## Live response and passwords

- **Live response** tab:
  - Lists sessions (console/RDP, SMB, WinRM), established connections and processes, flagging attacker command lines, user-writable paths, known tool names and shells spawned by services.
  - Actions: end session, kill process, block IP (inbound and outbound, undoable). Bulwark refuses to kill LSASS or any process hosting a core service. It also refuses to block the DC, the scoring core (172.31.20+team.1/.2) or the firewall, so you can't break rule 9.
- **Passwords & admins** tab:
  1. *Make your own admin account*: creates a Domain Admin with a random 16-character password, shown once and saved to `C:\ProgramData\Bulwark\secrets`. It's tagged "Bulwark team admin" so the lock and the privileged-group check always expect it.
  2. *Change Administrator password*: random password for the built-in Administrator (the Red Team knows the packet passwords). If you're logged in as Administrator you stay logged in.
  3. *Lock the admin groups*: tick who stays in each group; everyone else is removed (their accounts keep working as normal users). The defaults keep Administrator, your team admins and `adminLock.keepDomainAdmins` from `profile.json` (svc-splunk). Bulwark refuses to remove your own account or to take Domain Admins out of Administrators. Tested: a backdoor Domain Admin re-added after locking was removed by the DC 20 seconds later. Add future admins here, not in AD Users and Computers, or the lock removes them. Undo is in the change journal.
- Bulk rotation: rotates selected accounts to random 16-character, CSV-safe passwords and gives you the `username,password` CSV for Quotient PCR. Scored accounts are flagged and your own login is unticked by default. The CSV is also saved to `C:\ProgramData\Bulwark\secrets` (SYSTEM and Administrators only).

**Prioritization.** Score = severity × status, +60 for anything that threatens scoring, +15 for first-15-minute items, +8 for safe automated quick wins. Bands: P1 ≥ 90, P2 ≥ 60, P3 ≥ 30, P4 below that.

## Scoring accounts the scorer picks at random

At the Nov 14 competition the AD WinRM check logged in with different accounts: Quotient picks a **random row of its credential list** every round, so any domain user may be a scoring account, and you never get the list. What this means and what Bulwark does (all tested against the exact upstream Quotient):

- **How the scorer logs in.** Quotient's WinRM check (`github.com/dbaseqp/Quotient`, `engine/checks/winrm.go`) uses NTLM over plain HTTP 5985 *without* message encryption, and runs its command through the WinRM command shell. Three things must hold for a round to pass:
  1. WinRM **AllowUnencrypted = true** (Basic auth can stay off). With it false, every round fails with `401 - invalid content type`. `PROTO-WINRM-CONFIG` now keeps it allowed (profile `scored.winrm.allowUnencrypted`), and a scoring probe makes the guard roll back anything that turns it off.
  2. The account may use WinRM: an admin, or a member of **Remote Management Users**.
  3. For a non-admin, the WinRM service ACL (RootSDDL) must let Remote Management Users run commands; by default only Administrators can use the shell. Otherwise the round fails even though the account is in Remote Management Users.
- **Learning the accounts.** WinRM over HTTP leaves a recognisable logon on the DC (type 3, NTLM, no source address), and the scorer's address shows on the WinRM port. Sentinel records every such login each minute. Accounts seen logging in while the scorer was connecting become scoring accounts everywhere: excluded from rotation and evict by default, never deleted, locked, or left without WinRM. See them under **Passwords & admins > Scoring accounts**; untick anything that is not the scorer.
- **Removing admin rights safely.** The admin lock and `ID-PRIV-GROUPS` add a scoring account to Remote Management Users (and allow that group in the WinRM ACL) *before* taking it out of Domain Admins. Remote Management Users itself is never emptied automatically. `SCORE-SCORER-ACCESS` (Phase 0) shows any scoring account that can't log in and fixes it.
- **Passwords.** Any rotation means: **paste the whole CSV into Quotient's PCR page right away.** Quotient updates the rows on its list and skips the rest, so submitting everyone is safe. Until PCR has the new password, any round that picks that account fails.

## Deep scans and the attack map

Free tools a pentester or the Red Team would run, used here first so you can fix what they would find. Bulwark downloads each from its official release page (pinned version, SHA-256 checked; Sysinternals by Microsoft signature), runs them headless one at a time in a background process (never together with Testimo), and turns their output into plain findings. They only read; nothing is changed. **Install tools** once (about 160 MB, needs internet), then **Run deep scans** from the dashboard's bottom line or the **Deep scans** page.

| Scan | Finds | Shows up in |
|---|---|---|
| PingCastle 4.1.2.0 | ~100 scored AD misconfiguration rules | What to fix now (rules Bulwark already covers appear once, under the Bulwark check) |
| Locksmith | AD Certificate Services ESC1-ESC17 (skipped when there is no CA) | What to fix now |
| **Adalanche r1014 - attack map** | Who can become Domain Admin, run DCSync, change GPOs or copy the AD database, and through which permission. Empty groups are left out. **Open the attack map** shows the graph in the browser (127.0.0.1 only, ~50 MB RAM; BloodHound would need Docker and 8 GB) | What to fix now (critical), attack map |
| DSInternals v7.2 - password quality | Every account's password checked offline: blank, weak/guessable, default, shared between accounts, reversible, LM hash. Reads the hashes over replication (same as DCSync; Sentinel labels it as Bulwark's audit). Only account names leave the scan, never a password or hash | What to fix now |
| HardeningKitty v.0.9.4 | Microsoft's Server 2022 DC security baseline; high-risk differences listed, the rest summarised | What to fix now |
| PrivescCheck | The local privilege-escalation checks a pentester runs (audit mode) | What to fix now |
| HollowsHunter 0.4.1.1 | Implants hidden in process memory (hollowed or injected code: in-memory beacons) | What to fix now |
| New files on C: (built in) | Every program or script created or changed anywhere on C: since drop flag, minus Microsoft-signed and Windows servicing | What to fix now |
| Autoruns, Trawler 1.0.0 | Every autostart / ~90 persistence locations (Trawler: stock Server 2022 noise and Bulwark's own items filtered; first run is the baseline) | What to fix now |
| Snaffler 1.0.244 | Passwords left in files: SYSVOL, NETLOGON, other shares, C:\Users, ProgramData and non-standard folders on C: | What to fix now |
| Nmap 7.92 | What attackers see on the other domain machines; SMB signing and EternalBlue (MS17-010) | What to fix now |
| Missing patches (built in) | Security updates Windows Update says are missing, with CVEs and severity (needs internet) | What to fix now |
| Defender scan of C: (built in) | Known malware and implants anywhere on C: (detection only; slowest scan) | What to fix now |
| Hayabusa 4.4.0 | Thousands of Sigma rules over the event logs since drop flag; Bulwark's own activity and generic Sysmon tags filtered. Sentinel re-runs it every 45 minutes (`sentinel.autoRespond.hayabusaMinutes`) | Alerts (Is anyone attacking?) |

**Hand tools:** Process Explorer, TCPView, Process Monitor, AccessChk and Sigcheck install and open with one click from the Deep scans page, for looking around yourself.

Install Sysmon first (the Lock the doors step) so Hayabusa also sees process, network and registry activity. Tools deliberately **not** included: offensive tools such as Seatbelt, WinPEAS, SharpHound, NetExec, Certify and PowerUp (Defender blocks most, Sentinel would alert on them, and your activity would look like the Red Team's in your incident reports); Chainsaw (same job as Hayabusa); Purple Knight and KAPE (registration forms); bulk baseline apply (LGPO/SCT) because it bypasses the scoring guard.
## Evict red team

The **Evict red team** tab is the one-button cleanup for after you find how they got in, or after a DCSync, ZeroLogon or pass-the-hash alert. **1. Build plan** scans and lists exactly what will happen; untick anything, then **2. Evict now**:

1. Kill suspicious processes (implants in user-writable paths, known tools, shells spawned by services).
2. Close other sessions (console, SMB, WinRM). Your own session and the scoring account's WinRM shells are kept.
3. Remove persistence and repair: every failing check among 31 (service killers, firewall tamper, tasks, services, hidden services, Run keys, WMI, IFEO, port proxies, Active Setup, staged tools, dangerous registry values, Winlogon, LSA packages, DSRM, privileged groups, DCSync/AdminSDHolder ACEs, RBCD, SID history, Defender, firewall, DNS plugin, scored services/accounts/records). Each fix goes through the scoring guard.
4. Optional: disable accounts created after drop flag that aren't Bulwark team admins (red teams add backdoor users named like service accounts).
5. New passwords. One server-side account policy (the same one the Passwords tab and the weak-password fix use) decides: by default every enabled account **except** configured/confirmed scoring accounts, candidate scorers, service identities (SPN, `svc-` names, accounts running services on the DC), `protectedAccounts`, `doNotRotate` and `adminLock.keepDomainAdmins`, Bulwark team admins, and your own login (never) and krbtgt (own workflow). Exclusions apply first: an excluded account created after drop flag is still excluded and only flagged NEW. You can tick excluded accounts explicitly; the confirmation lists why each was excluded (services that use it, PCR), and the server re-checks the policy before resetting. Each new password is written to an admin-only recovery ledger (`secrets\rotation-*.jsonl`, write-through) **before** that account is reset, so a crash or full disk never leaves an account with a password nobody has.
6. **krbtgt recovery workflow (off by default).** Each run does one step and saves its state: reset 1, confirm every DC shows that exact reset (pwdLastSet value), then reset 2 only after the domain's ticket lifetime (`MaxTicketAge` from the Default Domain Policy, default 10 h, plus clock skew). A retry while a reset is still replicating re-checks instead of resetting again. **Accelerated invalidation** (reset 2 now) is an explicit incident decision: every Kerberos ticket issued before reset 1 stops working at once, so users and Kerberos services on member servers (SQL, IIS, mail, file shares) may fail until they re-authenticate or restart, which can cost a round on those boxes. NTLM logons (WinRM scoring on this DC) are not affected.
7. **DC machine account password (off by default):** kills silver tickets forged with the DC key; confirmed only when every DC shows the new value, and a retry never resets twice.
8. Restart scored services if needed and compare scoring probes before and after. Scoring before/after is reported separately from whether the actions succeeded; the overall result is `verified` only when every chosen action completed and no probe regressed or is failing.

The same tab restores deleted user accounts from the AD Recycle Bin.

## Registry security

- `REG-KEY-PERMISSIONS`: every service key plus the keys that run code or hold security settings (Run/RunOnce, Winlogon, IFEO, LSA, security providers, Session Manager, print monitors, netsh, time providers, winreg, firewall and Defender policy). It fails if Everyone, Users, Authenticated Users, Domain Users or an ordinary account can write one, or owns it: that is a one-step path to SYSTEM (change a service's ImagePath). The fix removes those entries (undo restores the old permissions). About 600 keys, under a second.
- `REG-DANGEROUS-VALUES`:
  - values that hand out SYSTEM or passwords: AlwaysInstallElevated, autologon passwords, blank-password network logons, UAC off, LocalAccountTokenFilterPolicy, SafeDllSearchMode off
  - code-loading persistence: unsigned netsh helper DLLs, time providers, print monitors, AppCertDlls, AeDebug, BootExecute, extra LSA security providers
  - null-session pipes and shares, and SAM hive files readable by Users (HiveNightmare)
- `REG-REMOTE-ACCESS`: Remote Registry service disabled (it enables remote hive dumps and remote persistence), and the winreg remotely-readable path lists at their defaults. Tested: Testimo still runs all 236 tests with it disabled.
- `REG-AUDIT`: puts an audit entry on 13 persistence keys and turns on "Audit Registry", so every change logs event 4657 with the account and process, even if Sysmon is killed. Sentinel alerts on them (`REGISTRY-PERSISTENCE`, deduplicated with Sysmon) and ignores Group Policy's own rewrites.

## Tested against scoring (lab, 2026-11-24, full chain)

VyOS, OPNsense, the AD DC and Quotient running, scoring AD every ~60 s with ICMP, DNS (UDP+TCP), a fixed-account encrypted WinRM check **and Quotient's built-in WinRM check picking a random account from an 8-user credential list** (as at the Nov 14 competition). Every round was recorded (`tests\lab\Watch-QuotientRounds.ps1`) while the DC ran the competition flow (`tests\lab\Run-ScoringSoak.ps1`, `Invoke-AttackSoak.ps1`; lab only, they expect the lab folder layout):

| What ran on the DC | Rounds lost |
| --- | --- |
| Verified install, full scan, `Harden-Firewall.ps1` (default-block profiles, DC GPO, Sentinel), Fix all safe, Evict (defaults), WinRM restart, DNS restart, gpupdate | 0 |
| Password rotation with the default account policy | 0 (Bulwark had learned all 8 random scorer accounts from their WinRM logons and kept them out) |
| Attacks with Sentinel's instant triggers: DNS stopped, WinRM stopped, WinRM blocked by a firewall rule, DNS disabled + stopped | 0 (recovered in 10-18 s) |
| The same attacks with the once-a-minute Sentinel (before the triggers) | 1 round each for WinRM stop and the block rule |

Further lab checks on the DC (`tests\lab`):

- **Unreadable event log** (DNS audit log locked for Administrators): Sentinel reported "could not read events", kept its bookmark, marked collection unhealthy and raised an alert; once access was back it read every record created in the meantime.
- **Deep-scan outcomes** (stand-in tool binaries driving the real runner): report produced = findings/clean; exit 0 without the report = failed; non-zero exit = failed with the last good result and its time kept; Hayabusa's clean exit with no file = clean with an explicit note. Defender's MpCmdRun returns **2 for both "threats found" and a failed scan**, so the adapter requires MpCmdRun's own "Scan finished" line.
- **Audit policy tampering**: process-creation auditing switched off with `auditpol` was restored by the Bulwark GPO after 165 s, and Sentinel alerted with the account that did it.
- **Rotating every account on the scorer's list** (all 8, explicitly ticked, CSV submitted to Quotient PCR right away): the DC took 8 s to reset them and PCR was accepted 2 s later, so the scorer held stale passwords for about 9 s. No round was lost (rounds after it passed with the new passwords); a check that happens to land inside that window would fail that one round. Submit the CSV immediately.
- **Peer check** (`tools\Test-BulwarkFromPeer.ps1`, run from a teammate's Windows machine): ICMP, DNS over UDP and TCP with the expected answer, TCP 5985, WinRM identify and an authenticated command as one account from the scorer's list. Windows' own client needs the DC in TrustedHosts to use NTLM against a bare IP; the script then retries by DNS name (Kerberos) and says so.

## Tested against scoring (lab, 2026-11-23)

The laptop can't run the whole Quotient chain at once, so the exact Quotient checks were replayed from inside the lab before and after every change: from the SQL server, AD WinRM over NTLM with encryption to `CCDC.Score`, DNS over UDP and TCP, and ping. From the DC, the SQL login query, the signed SMB read of the SOP share, and RDP (port, plus the scoring account authenticating). All 8 passed after every step.

| Change | Result |
|---|---|
| DC GPO with the new settings + Domain Baseline on the SQL server | 8/8, SQL RDP unaffected |
| Re-apply every refresh | Red Team edits reverted within one 5-minute refresh; local firewall rule and unrelated registry value kept |
| Team admin + Administrator password change + admin group lock | Works; backdoor admin removed in 20 s |
| LSA protection + reboot | LSASS protected (level 4); DC back in about 1 minute; 8/8 |
| LDAP signing required + channel binding | 8/8; SQL Group Policy and secure channel fine. In competition, run `PROTO-LDAP-UNSIGNED-CLIENTS` first: any webmail or app that logs users in over plain LDAP would break |
| Kerberos AES only | 8/8; SQL tickets are AES-256. Scorer WinRM uses NTLM, so unaffected |
| WinRM: no Basic, no unencrypted | **Breaks real Quotient scoring.** Quotient's built-in WinRM check logs in with NTLM over plain HTTP; with unencrypted refused, every round failed (`401 invalid content type`). Bulwark now keeps Basic off but unencrypted **allowed** while WinRM is scored |
| Remote Registry disabled | Testimo unaffected |
| AppLocker audit mode | Not adopted: admins (and so the Red Team) are allowed everything, so it logs nothing Sysmon doesn't |
| New checks: hidden service, port proxy, Active Setup, staged unsigned implant, service killer | All detected and fixed with probes 20/20; the unsigned implant was killed and quarantined |
| Sentinel against planted attacks | Hidden service, port proxy, implant listening on 4444 and connected out, DNS stopped by a planted task (restarted, task disabled), ZeroLogon event, clock +30 min, scoring account deleted (restored from the Recycle Bin in the same pass), WMI remote shell, NTLM admin logon from SQL: all alerted |
| Egress block | PowerShell to an outside address blocked; to the team network allowed; DNS fine; 8/8 |
| DC ports scoped to the team network | 50 rules scoped; SQL Group Policy, secure channel and all 8 scoring checks fine |
| Evict red team (full run) | 51 s; backdoor admin removed, port proxy and DNS killer removed, passwords rotated (scoring account kept), krbtgt x2, DC machine password reset; probes 20/20 → 20/20; afterwards 8/8, SQL secure channel OK, new Kerberos tickets issued, SYSVOL reachable |
| Full chain with the real scorer (VyOS, OPNsense, Quotient f634fdf verified byte-identical to GitHub, AD with 116 users, 8 Domain Admins, 1 Enterprise Admin) | Drop flag, team admin, admin lock (Domain Admins down to Administrator, svc-splunk, team admin), 23 safe fixes, GPOs, egress, Sentinel, then Evict (109 passwords, krbtgt x2, DC machine password): AD ICMP, DNS and WinRM **UP in every Quotient round** before, during and after; all 109 new passwords log in |
| Randomized misconfiguration hunt (two resets, 44-item catalog: weak/guessable passwords, roastable and delegation accounts, DCSync/AdminSDHolder/RBCD backdoors, open ports and allow-all rules, RDP without NLA, weak SMB/NTLM/WDigest, DNS transfer/updates/plugin, Defender and audit tampering, tasks/services/WMI/hidden services/port proxies, dangerous registry values and ACLs, open shares, GPP passwords, lockout trap...) | Every item that could be planted was found. Items that couldn't be planted: SMBv1 (not on Server 2022), sticky keys (Defender blocked the plant itself), and two planter bugs. Then Bulwark fixed them with scoring UP every round; 5 checks left are deliberate manual ones |
| Fixed while testing | DS Access auditing was set to Failure only by the DC GPO, which silenced DCSync detection (now Success and Failure); the web server never routed the Passwords & admins actions (now fixed) |
| Windows LAPS | Not available on this build (20348.587); needs the April 2023 update. Check `Get-Command Get-LapsADPassword` on the competition image. The SQL RDP check uses its own local account, not Administrator, so LAPS wouldn't affect it here |
## How the scoring guard works

1. Before a fix, `Invoke-BwProbes` records what the scorer exercises on this box:
   - DNS answers over UDP and TCP
   - for each scored port and ICMP, whether the **active** firewall profile allows it from any source (loopback tests bypass Windows Firewall, so the policy is evaluated directly, including program/service-scoped rules)
   - WinRM identify and an authenticated PowerShell command
   - the scoring endpoint and scoring accounts
   - the core AD services
2. The fix runs. Each change's **prior state is recorded before the change is made** and written to `inflight\<id>.json`, so a fix that throws part-way, or a console that is closed or crashes mid-fix, still leaves undo records (the next start journals it as `interrupted`). Changes to an existing Bulwark GPO record the overwritten policy values, audit settings, added GPO firewall rules, security template and the link's enabled/enforced/order state.
3. The probes run again, with retries for slow-starting services. If any probe that passed now fails **or no longer reports**, every recorded change is undone. Native tools' exit codes and PowerShell errors are checked; the journal says `rolled-back` only when every step was restored and the probes recovered, `rolled-back-still-broken` if restored but still failing, and `rollback-failed` (failed steps kept for **Undo** to retry) otherwise. Undo re-runs the probes too.
4. These probes are **local** evidence with your credentials (DNS on this DC, the firewall policy of the interface carrying the scored address, WinRM self-test). They are not the scorer's view. Bulwark does not connect to the scoreboard: green means nothing on this DC is stopping the scorer, which narrows troubleshooting to what is outside it.

Tested on the lab DC: a fix that stopped DNS was rolled back within seconds. During a simulated attack (rogue Domain Admin, encoded-PowerShell task, rogue A record, non-secure zone, WinRM block rule, Defender exclusion), probes fell to 17/20. Bulwark detected every change and its fixes brought probes back to 20/20.

## Files

```
bulwark/
  Bulwark.cmd              double-click launcher (elevates)
  Harden-Firewall.ps1      scoring-safe firewall hardening + GPO enforcement + Sentinel watchdog
  Start-Bulwark.ps1        console server (-Port, -NoBrowser, -Preview)
  Invoke-Bulwark.ps1       headless CLI: scan | probe | fix | verify | undo | baseline | drift | journal | dropflag | list
  config/profile.json      packet-derived profile: scored records/ports, DC addressing, allowlists, Quotient
  engine/Bulwark.psm1      scan, probes, scoring guard, undo journal, inventory/baselines/diff
  engine/checks/*.ps1      the check catalog (one file per area)
  engine/lib/*.ps1         Sentinel EDR, GPO audit/hardening, live response, password rotation
  engine/lib/signatures.json  encoded detection signatures
  engine/Run-Sentinel.ps1  entry point for the Sentinel scheduled task
  engine/Run-Testimo.ps1   background Testimo runner (results normalised for Bulwark)
  tools/Install-Testimo.ps1, tools/Stage-TestimoForLab.ps1  get Testimo onto the DC
  tools/New-BulwarkRelease.ps1  writes release.json and prints the fingerprint for your runbook
  tools/Stage-ToolsForLab.ps1   lab only: pre-load the pinned tools into the offline AD VM
  config/tools.json        pinned third-party tools (URL + SHA-256)
  tools/Reset-DemoDC.ps1   lab only: revert the AD VM and plant a Red Team foothold for practice (takes 8-10 min)
  web/                     console UI (vanilla JS/CSS, no external assets)
  tools/Push-BulwarkToLab.ps1  lab only: copy Bulwark into the AD VM through VMware Tools
```

State lives on the DC in `C:\ProgramData\Bulwark`, restricted to SYSTEM and Administrators: `session.json`, `scans\`, `baselines\`, `journal.jsonl` and `exports\`.

## Adapting to the competition-day image

Edit `config/profile.json`, or copy it to `C:\ProgramData\Bulwark\profile.json`, which takes precedence:

- `dc` – hostname, internal IP, public IP (`172.25.20+team.100`), domain.
- `scored[].records` – the exact names and answers the scorer looks up. The NISE/Quotient lists the scored services; Quotient's service names usually reveal the record.
- `scoringAccounts` – accounts the scorer authenticates with. Bulwark never removes these and always checks they are usable.
- `protectedAccounts`, `privilegedAllowlist` – who is allowed in each admin group. The packet's `sysadmin` is pre-listed.
- `expectedTcpPorts` – listening ports considered normal on the DC.

## Practicing in this lab

```powershell
.\lab.ps1 start ad -Single                  # or: .\lab.ps1 start scoring-ad
.\bulwark\tools\Push-BulwarkToLab.ps1       # copies to C:\Bulwark in the AD VM
.\lab.ps1 console ad                        # in the VM: double-click C:\Bulwark\Bulwark.cmd
```

The lab's Quotient dashboard is at `http://192.168.126.2` (host-only control network). Watch it in a browser on the laptop; `tests\lab\Watch-QuotientRounds.ps1` records every round to a CSV while you test.

Preview mode refuses every action that would scan or change the machine it runs on. Point `$env:BULWARK_DATA` at a copy of a DC's `C:\ProgramData\Bulwark` to review real results, or use it to train teammates on the UI.

**Known lab finding:** `scripts/scoring/Install-AdScoreEndpoint.ps1` creates WinRM and DNS allow rules limited to `172.31.21.1`. On the DC's active profile, WinRM is then reachable only from the scorer and the local subnet. That is the knife-edge setup packet rule 9 prohibits. Bulwark flags it as `SCORE-FIREWALL-EXPOSURE`, and its fix adds allow-from-any rules.

## Roadmap

- Evidence capture bundle (process tree, connections, autoruns and event slices zipped per incident).
- Sysmon-driven detections (LSASS handle access, parent/child anomalies) when Sysmon is installed.
- The same engine for the 2019 MSSQL server (SQL, SMB and RDP scoring), then the Windows 11 workstation.
