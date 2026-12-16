# Member-server monitoring (SQL server and Windows 11)

Sentinel runs on the domain controller and, until now, read only the DC's own event logs. This note records how it now
also sees attacks on the domain-joined members, and why this design was chosen.

## Decision: Windows Event Forwarding, pushed by the members to the DC

Each member pushes a filtered set of its events to the DC (a *source-initiated* subscription). The events land in the DC's
`ForwardedEvents` log, and Sentinel runs them through the same rules it uses for its own logs.

| Option | New ports or services on members | Credentials stored | If a member is down or blocked | Risk to scoring | Verdict |
|---|---|---|---|---|---|
| **WEF, source-initiated (chosen)** | None. Members connect *out* to the DC's WinRM on 5985, which the DC already listens on for scoring. On Windows 11 the WinRM service is started; it opens no port without a listener. | None. Kerberos with the members' machine accounts. | Members queue the events and send them later. The DC sees a missed heartbeat and Sentinel raises `MEMBER-SILENT`. | Low. Logging only on the members. On the DC it starts the Event Collector service, which Windows already registers on the 5985 URL (`NT SERVICE\Wecsvc`), so the scored WinRM listener, its auth settings and the `CCDC.Score` endpoint stay as they are. | Lightest and safest. |
| Sentinel pulls with `Get-WinEvent -ComputerName` | Remote Event Log Management (RPC 135 plus dynamic ports) must be opened inbound on each member. | The DC's machine account must be allowed to read logs on members. | Each pass waits for timeouts, and the Sentinel pass has a 5-minute limit. | Medium: firewall changes on the SQL box. | Rejected. |
| Run Sentinel on each member | A SYSTEM task on every box. | None. | Alerts stay on the member, where the console cannot see them. | High: Sentinel's auto-responses (service restarts, firewall changes) would run on a scored box that Bulwark cannot probe. | Rejected. |
| WinRM `Invoke-Command` polling from the DC | A WinRM listener must be opened on Windows 11. | A domain admin session to every box, every minute. | Same timeout problem as pulling. | Medium. | Rejected. |
| Ship logs to Splunk or syslog | An agent or forwarder on each box. | Agent configuration. | Depends on the agent. | Low, but it is a dependency Bulwark must not have. | Rejected (no dependencies). |

## What Bulwark sets up (check `LOG-MEMBER-FORWARDING`)

**On the DC (collector):**
- Windows Event Collector (`Wecsvc`) set to Automatic and started.
- `ForwardedEvents` turned on, with a 128 MB size.
- Subscription `Bulwark-Members`: source-initiated, allowed sources *Domain Computers* only (DCs are not in that group), HTTP 5985 with Kerberos, batches of up to 15 s, and a 60 s heartbeat.

**GPO "Bulwark - Member Monitoring":** linked to the domain. Its security filtering applies it to *Domain Computers* only, so it never applies to the DC. It contains:
- `EventForwarding\SubscriptionManager` = `Server=http://<dc-fqdn>:5985/wsman/SubscriptionManager/WEC,Refresh=60`.
- Security log `ChannelAccess` that also gives read access to `NETWORK SERVICE` (the forwarder's account).
- The WinRM service set to Automatic and started (Group Policy Preferences). On Windows 11 it is Manual by default.
- Process-creation command lines, PowerShell script-block logging, and the same advanced audit policy as the DC (so 4688, 4720, 4732, 4697 and 4698 are written).

Nothing in it touches the firewall, services that are scored, authentication settings or passwords. This is unlike
`GPO-BULWARK-DOMAIN`, which also changes NTLM and LSA settings and stays an optional, separate fix.

**What is forwarded:**
- **Security:** 4688, 4720, 4722, 4724, 4726, 4732, 4697, 4698, 4702, 1102, 4719, 4625, and 4624 (logon types 3 and 10 only).
- **System:** 7045, 104, 7040, and 7036 for the firewall and Defender services.
- **PowerShell/Operational:** 4104.
- **Defender/Operational:** 1116, 1117, 5001, 5007, 1121, 1122 and 5013.
- **Firewall:** 2003, 2082, 2004 and 2097.
- **Sysmon (only if installed):** the IDs Sentinel already reads. These sit in their own query, because a member without Sysmon must not lose the rest.

## Sentinel

- Reads `ForwardedEvents` through an `EventLogReader` bookmark on the log's own position. Forwarded events keep the source's
  record numbers, so the `EventRecordID` bookmark used for local logs would mix machines. The same 2000-per-pass limit and
  backlog reporting apply.
- Each forwarded event goes through the rule block for its original channel. Actions that only make sense on the DC are
  skipped for member events: AD Recycle Bin restore, clock correction, the registry re-hunt, DCSync, Kerberos and directory
  changes. So are the "Made by Bulwark" time windows, because Bulwark never changes a member.
- Alerts carry `host` = the member's name, and their title starts with `[CCDC-SQL]`, so the dashboard, the Alerts page
  and incident reports all show where the event happened.
- Member scoring logons (`members.scoringAccounts` in `config/profile.json`, for example `ccdc-rdp-score`, the account
  for scored RDP on SQL) do not raise new-logon-source alerts.
- `MEMBER-SILENT`: a member that was sending heartbeats and stops for 10 minutes raises a high alert. This is what you see
  when the Red Team stops WinRM or the forwarding on that box. A member that comes back raises a low alert.

## First-hour setup

New step **"Watch the SQL server and Windows 11 too"**, right after *Lock the doors*. It runs the fix. **Nothing is done on
the members by hand:** Group Policy sets each one up at its next background refresh (within 90 minutes) or reboot. If you
want it at once, `gpupdate /target:computer /force` on that member is optional. The step counts as done once the collector
and the GPO are in place; the check stays *warn* until every member has reported in.

## Which machine is which

- Every alert carries `host`. A member's title starts with `[CCDC-SQL]`, and the Alerts page tags each alert with its machine
  (*CCDC-AD (this DC)* or the member's name) and has a machine filter.
- The Alerts page also lists every watched machine: how its logs get to the DC (read directly, or forwarded) and when it
  last reported. For each log (Security, System, PowerShell, Defender, Firewall, Sysmon) it shows the time of the newest
  event. A member that is silent, or a domain computer that never reported, is shown in red.

## Collector URL reservation

On Server 2016 and later, WinRM and the Event Collector run in separate service hosts, so the http.sys reservation for
`http://+:5985/wsman/` must include both service SIDs. Server 2022 already has this (checked in the lab). The check reports
it if it is missing. The fix then adds only the collector's SID next to WinRM's, records the old SDDL for Undo, and runs
inside the scoring guard, because WinRM on the DC is scored.

## Undo

The fix journals every change: the GPO (deleted if Bulwark created it), the subscription, the `Wecsvc` start mode and state, and
`ForwardedEvents` enabled/size. **Change log & undo** reverses them all. Members drop the policy at their next refresh.
