(function () {
  'use strict';
  var B = window.BW; if (!B) return;
  var $ = function (id) { return document.getElementById(id); };
  var esc = B.esc, arr = B.arr, fmt = B.fmtTime;
  var SEV = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  var A = { alerts: [], sentinel: null, live: null, gpo: null, pw: null };

  // ---------------------------------------------------------------- machines: which machine each alert and log comes from
  function dcHost() { var d = B.S.data || {}; return String((d.latest && d.latest.host) || d.host || '').toUpperCase(); }
  function hostTag(h) { h = String(h || '').toUpperCase(); if (!h) return ''; var dc = h === dcHost(); return '<span class="hosttag' + (dc ? '' : ' member') + '" title="' + (dc ? 'Happened on this domain controller' : 'Happened on member server ' + esc(h) + ' (its events are forwarded to this DC)') + '">' + esc(dc ? h + ' (this DC)' : h) + '</span>'; }
  function agoIso(t) { if (!t) return 'never'; var s = Math.max(0, Math.round((Date.now() - new Date(t).getTime()) / 1000)); return s < 90 ? s + ' s ago' : s < 5400 ? Math.round(s / 60) + ' min ago' : Math.round(s / 3600) + ' h ago'; }
  var LOGNAME = { 'Security': 'Security', 'System': 'System', 'Microsoft-Windows-PowerShell/Operational': 'PowerShell', 'Microsoft-Windows-Windows Defender/Operational': 'Defender', 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall': 'Firewall', 'Microsoft-Windows-Sysmon/Operational': 'Sysmon' };
  function machinesHtml(s) {
    var hb = s && s.heartbeat; if (!hb) return '';
    var ms = arr(hb.members);
    var rows = ['<tr><td>' + hostTag(hb.host || dcHost()) + '</td><td class="' + (s.healthy ? 'ok' : 'bad') + '">' + (s.healthy ? 'watched' : 'NOT watched') + '</td><td>read directly every pass (last ' + esc(agoIso(hb.lastRun)) + ')</td><td>Security, System, PowerShell, Defender, Firewall, DNS, Sysmon (its own logs)</td></tr>'].concat(ms.map(function (m) {
      var logs = arr(m.logs).map(function (l) { return esc(LOGNAME[l.log] || l.log) + ' <span class="muted">' + esc(agoIso(l.last)) + '</span>'; }).join(', ');
      return '<tr' + (m.reporting ? '' : ' class="mt-bad"') + '><td>' + hostTag(m.host) + '</td><td class="' + (m.reporting ? 'ok' : 'bad') + '">' + (m.reporting ? 'reporting' : m.status === 'never reported' ? 'NEVER REPORTED' : 'SILENT') + '</td><td>' +
        (m.status === 'never reported' ? 'no contact yet: it joins at its next policy refresh (within 90 min) or a reboot' : 'forwarded to this DC, last heard ' + esc(agoIso(m.lastHeartbeat)) + (m.lastError && m.lastError !== '0' ? ' (error ' + esc(m.lastError) + ')' : '')) + '</td><td>' + (logs || '<span class="muted">no events yet</span>') + '</td></tr>';
    }));
    return '<table class="mtab"><tr><th>Machine</th><th>Sentinel</th><th>How its logs get here</th><th>Logs seen (newest event)</th></tr>' + rows.join('') + '</table>' +
      (ms.length ? '' : '<p class="muted">Only this DC is watched. Turn on LOG-MEMBER-FORWARDING to watch the SQL server and Windows 11 as well.</p>');
  }

  function kv(o) { if (!o) return ''; return Object.keys(o).filter(function (k) { return o[k] !== '' && o[k] != null; }).map(function (k) { return '<div><span class="muted">' + esc(k) + ':</span> ' + esc(typeof o[k] === 'object' ? JSON.stringify(o[k]) : o[k]) + '</div>'; }).join(''); }

  // ---------------------------------------------------------------- alerts / Sentinel
  function loadAlerts(quiet) {
    var p = B.api('alerts').then(function (x) { A.alerts = arr(x.alerts); A.sentinel = x.sentinel; renderAlerts(); });
    return quiet ? p.catch(function () { }) : B.run('Loading alerts…', function () { return p; });
  }
  function agoSec(a) { if (a == null) return 'never'; return a < 90 ? a + ' s ago' : a < 5400 ? Math.round(a / 60) + ' min ago' : Math.round(a / 3600) + ' h ago'; }
  function renderAlerts() {
    var s = A.sentinel || {};
    var cfg = s.config || {};
    $('senStatus').innerHTML = '<span class="' + (s.healthy ? 'ok' : s.starting ? '' : 'bad') + '">' + (s.healthy ? 'HEALTHY' : s.starting ? 'STARTING (first pass reads the existing logs, a few minutes)' : !s.installed ? 'NOT INSTALLED' : /disabled/i.test(s.state || '') ? 'TURNED OFF (task disabled)' : 'STALLED (task ' + esc(String(s.state || '').toLowerCase()) + ' but not reporting)') + '</span>' +
      (s.heartbeat ? ' · last pass ' + fmt(s.heartbeat.lastRun) + ' (' + agoSec(s.ageSeconds) + ', ' + s.heartbeat.ms + ' ms)' : '') +
      ' · auto-response: ' + Object.keys(cfg).map(function (k) { return '<span class="chip ' + (cfg[k] ? 'fix' : '') + '">' + esc(k) + (cfg[k] ? ' on' : ' off') + '</span>'; }).join(' ');
    $('senMachines').innerHTML = machinesHtml(s);
    var sev = $('alertSev').value, open = $('alertOpen').checked, hostSel = $('alertHost');
    // Machine filter: every machine that has an alert, plus the members Sentinel watches.
    var hosts = {}; A.alerts.forEach(function (a) { if (a.host) hosts[String(a.host).toUpperCase()] = 1; });
    arr(s.heartbeat && s.heartbeat.members).forEach(function (m) { hosts[String(m.host).toUpperCase()] = 1; });
    var cur = hostSel.value;
    hostSel.innerHTML = '<option value="">All machines</option>' + Object.keys(hosts).sort().map(function (h) { return '<option' + (h === cur ? ' selected' : '') + ' value="' + esc(h) + '">' + esc(h + (h === dcHost() ? ' (this DC)' : '')) + '</option>'; }).join('');
    var host = hostSel.value;
    var list = A.alerts.slice().reverse().filter(function (a) { return (!sev || a.severity === sev) && (!open || !a.acked) && (!host || String(a.host || '').toUpperCase() === host); });
    var unacked = A.alerts.filter(function (a) { return !a.acked && SEV[a.severity] >= 3; }).length;
    $('alertBadge').textContent = unacked; $('alertBadge').classList.toggle('hidden', !unacked);
    if (window.BWHome) window.BWHome();
    $('alertCount').textContent = list.length + ' shown · ' + A.alerts.length + ' total';
    $('alerts').innerHTML = list.length ? list.map(function (a) {
      return '<div class="alert sev-' + esc(a.severity) + (a.acked ? ' acked' : '') + '"><div class="alert-head"><span class="sevtag">' + esc(a.severity) + '</span>' + hostTag(a.host) + '<b>' + esc(a.title) + '</b><span class="muted">' + fmt(a.time) + ' · ' + esc(a.rule) + ' · ' + esc(a.attack) + '</span>' +
        (a.acked ? '' : '<button data-ack="' + esc(a.id) + '">Acknowledge</button>') + '</div>' +
        '<div class="alert-body">' + (a.response ? '<div class="ok"><b>Already handled automatically:</b> ' + esc(a.response) + '</div>' : '') +
        '<div class="todo"><b>What to do:</b> ' + esc(guide(a).text) + '</div>' + kv(a.details) +
        '<div class="alert-actions">' + guide(a).checks.map(function (id) { return B.S.cat[id] ? '<button data-open="' + esc(id) + '" title="' + esc(B.S.cat[id].title) + '">Open check: ' + esc(B.S.cat[id].title) + '</button>' : ''; }).join('') +
        (a.details && a.details.sourceIp && a.details.sourceIp !== '-' ? '<button data-blockip="' + esc(a.details.sourceIp) + '">Block ' + esc(a.details.sourceIp) + '</button>' : '') +
        '<button data-ir="' + esc(a.id) + '">Start incident report</button></div></div></div>';
    }).join('') : '<div class="card">No alerts' + (open ? ' awaiting acknowledgement' : '') + '. ' + (A.sentinel && A.sentinel.healthy ? 'Sentinel is watching.' : 'Install Sentinel to start detection.') + '</div>';
  }
  var GUIDE = [
    [/MEMBER-SILENT/, 'A member server stopped sending its events to this DC, so Sentinel is blind there. On that machine (console or RDP): check that the WinRM service is running (Start-Service WinRM) and run gpupdate /force. If WinRM was stopped or the policy removed, the Red Team may be hiding what they do there: look at it now.', ['LOG-MEMBER-FORWARDING']],
    [/MEMBER-BACK/, 'The member is sending its events again. Events it logged while it was silent arrive now and are checked like any others.', ['LOG-MEMBER-FORWARDING']],
    [/SCORED-SERVICE/, 'A scored or domain service was stopped. Sentinel restarted it and neutralised any planted killer it found; find who did it (the suspected cause is listed) and remove their access.', ['SCORE-SERVICES', 'PERSIST-SERVICE-KILLERS']],
    [/C2-OUTBOUND|NEW-LISTENER/, 'Likely an implant. On Live response, kill the process and block the remote address, then find how it starts (tasks, services, Run keys) and quarantine the file.', ['FW-EGRESS-LOLBINS', 'PERSIST-STAGED-TOOLS', 'PERSIST-SCHEDULED-TASKS']],
    [/ZEROLOGON|DC-ACCOUNT/, 'Make sure Netlogon secure channel enforcement is on, then run Evict red team (krbtgt and DC machine password reset): assume every domain hash was taken.', ['PROTO-ZEROLOGON', 'ID-KRBTGT-AGE']],
    [/ADMIN-NTLM/, 'If this was not your team: someone is using an admin password hash. Rotate that account, then run Evict red team.', ['ID-PRIV-GROUPS']],
    [/ACCOUNT-DELETED/, 'Restore the account from Evict red team > Restore deleted accounts (scoring accounts are restored automatically), then find who deleted it.', ['SCORE-ACCOUNTS', 'ID-RECYCLE-BIN']],
    [/PERSISTENCE-HOOK|REGISTRY-PERSISTENCE/, 'Open PERSIST-HOOKS (and REG-DANGEROUS-VALUES): each hook shows how certain it is and the file it would run. Keep the file as evidence (hash it), then remove the hook.', ['PERSIST-HOOKS', 'REG-DANGEROUS-VALUES', 'PERSIST-AUTORUNS']],
    [/TIME-CHANGED/, 'A wrong clock breaks Kerberos for every domain member. Sentinel moved it back; check w32tm /query /status and find who changed it.', []],
    [/EGRESS/, 'Someone removed the outbound block rules (Sentinel re-created them). Look for what they wanted to let out.', ['FW-EGRESS-LOLBINS']],
    [/SENTINEL-COLLECTION/, 'Sentinel could not read part of an event log, so it may have missed something there. If a log cannot be read, check that it exists and is enabled; if it stays far behind, look for something flooding it (the Red Team does this to bury their activity).', ['EDR-SENTINEL', 'LOG-SYSMON']],
    [/FIREWALL-RULE-ADDED/, 'A new inbound allow rule opens a door into this server. If your team or a Windows app did not add it, disable the rule and find what created it.', ['FW-LATERAL-RULES', 'FW-TAMPER-PERSISTENCE']],
    [/FIREWALL-RULE-DELETED/, 'A firewall rule was removed. Bulwark puts its own scored-port and block rules back by itself; for any other rule, check whether it mattered.', ['SCORE-FIREWALL-EXPOSURE', 'FW-EGRESS-LOLBINS']],
    [/FIREWALL|DEF-FIREWALL/, 'Make sure the firewall is locked (Start here > Lock the firewall), then remove whatever turned it off.', ['FW-TAMPER-PERSISTENCE', 'FW-PROFILES', 'GPO-BULWARK-DC']],
    [/TASK-/, 'If it is not yours: it has been disabled if malicious. Export it for evidence (schtasks /query /tn <name> /xml), then delete it and look for how it got there.', ['PERSIST-SCHEDULED-TASKS', 'FW-TAMPER-PERSISTENCE']],
    [/SERVICE-/, 'Check the image path. If it is not a legitimate install, stop and disable it, keep the binary as evidence.', ['PERSIST-SERVICES']],
    [/PRIV-GROUP|ACCOUNT-CREATED|PERSIST-ACCOUNT/, 'Unless an inject asked for it, remove the account from the group, disable the account and rotate the password of whoever added it.', ['ID-PRIV-GROUPS', 'DRIFT-USERS']],
    [/SPRAY|BRUTE/, 'Confirm the source is not the scoring engine, then block it. Check whether any of the targeted accounts logged on successfully afterwards.', ['ID-LOCKOUT-WEAPON']],
    [/KERBEROAST|ASREP/, 'Give the targeted account a new long random password now; it may be cracked offline.', ['ID-KERBEROAST-PRIV', 'ID-ASREP-ROAST']],
    [/DCSYNC|CRED-NTDS|CRED-LSASS/, 'Assume all domain passwords are stolen: rotate admin and service passwords, reset krbtgt (twice), and find the foothold.', ['ID-DCSYNC-ACL', 'ID-KRBTGT-AGE', 'ID-DEFAULT-PASSWORDS']],
    [/DEF-|MALWARE/, 'Make sure Defender is on with no exclusions; find and remove the file it flagged.', ['AV-DEFENDER-ON', 'AV-EXCLUSIONS']],
    [/IFEO|STICKY/, 'The debugger value was removed automatically if auto-response is on. Verify the accessibility binaries are genuine.', ['PERSIST-IFEO', 'PERSIST-ACCESSIBILITY-BINARIES']],
    [/DIRECTORY-CHANGE/, 'If you did not make this change, review it on the Group Policy page and disable the GPO or revert the attribute.', ['GPO-DANGEROUS-SETTINGS', 'GPO-EDIT-RIGHTS', 'ID-ADMINSDHOLDER-ACL']],
    [/DNS/, 'The scored DNS record must answer exactly the expected address. Repair it and make sure dynamic updates are secure only.', ['SCORE-DNS-RECORDS', 'DNS-DYNAMIC-UPDATE']],
    [/LOG-CLEARED|AUDIT-POLICY/, 'Re-apply logging (it is enforced by the Bulwark GPO) and write this up: clearing logs is a reportable incident.', ['LOG-AUDIT-POLICY', 'GPO-BULWARK-DC']],
    [/REGRESSION/, 'Something you fixed was undone. Open the check, fix it again, and look for the persistence that reverted it.', []],
    [/NEW-LOGON|LATERAL|EXEC-|RECON|PS-/, 'Verify this was one of your team. If not, end the session on Live response, change that account’s password and look for what it ran.', []]
  ];
  function guide(a) {
    // Sentinel already recognised it as normal (e.g. a Windows app's own firewall rule): say so instead of attacker advice.
    if (/^Expected/.test(a.response || '')) return { text: 'Nothing to do: this is normal Windows activity. Acknowledge it to clear it from the list.', checks: [] };
    for (var i = 0; i < GUIDE.length; i++) if (GUIDE[i][0].test(a.rule)) { var g = { text: GUIDE[i][1], checks: GUIDE[i][2].slice() }; if (a.rule === 'REGRESSION' && a.details && a.details.check) g.checks = [a.details.check]; return g; }
    return { text: 'Verify whether this was your team. If not, contain it (Live response) and document it.', checks: [] };
  }
  $('alerts').onclick = function (ev) {
    var t = ev.target, id = t.getAttribute('data-ack');
    if (id) return B.api('ack', { ids: [id] }).then(function () { loadAlerts(true); });
    if (t.getAttribute('data-open')) return B.openDrawer(t.getAttribute('data-open'));
    if (t.getAttribute('data-blockip')) {
      var ip = t.getAttribute('data-blockip'), r = 'Blocked from Alerts';
      B.run('Blocking…', function () { return B.api('respond', { op: 'block', ip: ip, reason: r }); }).then(function (e) { B.toast(e.title + ' (undo from Changes)'); });
      return;
    }
    if (t.getAttribute('data-ir')) { B.goTab('export'); var al = A.alerts.filter(function (x) { return x.id === t.getAttribute('data-ir'); })[0]; if (al && window.BWIrFromAlert) window.BWIrFromAlert(al); }
  };
  $('btnAckAll').onclick = function () {
    var sev = $('alertSev').value, host = $('alertHost').value;
    var ids = A.alerts.filter(function (a) { return !a.acked && (!sev || a.severity === sev) && (!host || String(a.host || '').toUpperCase() === host); }).map(function (a) { return a.id; });
    if (ids.length) B.api('ack', { ids: ids }).then(function () { loadAlerts(true); });
  };
  $('alertSev').onchange = renderAlerts; $('alertOpen').onchange = renderAlerts; $('alertHost').onchange = renderAlerts;
  $('btnSenRun').onclick = function () { B.run('Running Sentinel detection pass…', function () { return B.api('sentinel', { op: 'run' }); }).then(function (x) { B.toast(x.newAlerts + ' new alert(s).'); return loadAlerts(true); }); };
  $('btnSenInstall').onclick = function () {
    B.run('Installing Sentinel…', function () { return B.api('sentinel', { op: 'install' }); }).then(function () { B.toast('Sentinel installed.'); return loadAlerts(true); });
  };
  $('btnSenRemove').onclick = function () { B.ask('Remove Sentinel?', 'Stops alerting and the automatic repairs (firewall, Defender, scored DNS record).', 'Remove', true).then(function (yes) { if (yes) B.run('Removing…', function () { return B.api('sentinel', { op: 'uninstall' }); }).then(function () { return loadAlerts(true); }); }); };
  setInterval(function () { loadAlerts(true); }, 30000);

  // ---------------------------------------------------------------- live response
  function loadLive() { return B.run('Collecting live state…', function () { return B.api('live', {}); }).then(function (x) { A.live = x; renderLive(); }); }
  function renderLive() {
    var x = A.live; if (!x) return;
    $('liveTime').textContent = 'Collected ' + fmt(x.time);
    // Not recognised: accounts that are not the team, the scorer or a computer, and addresses outside the team network that are
    // not the scorer. This is where the Red Team shows up.
    var unk = arr(x.unknown);
    var banner = unk.length ? '<div class="notice bad"><b>Not recognised right now (' + unk.length + '):</b><ul class="unk">' + unk.map(function (u) {
      return '<li><b>' + esc(u.what) + '</b> <span class="muted">' + esc(arr(u.why).join('; ')) + '</span> ' +
        (u.ip && arr(x.neverBlock).indexOf(u.ip) < 0 ? '<button data-block="' + esc(u.ip) + '">Block ' + esc(u.ip) + '</button> ' : '') +
        (u.kind === 'session' ? '<button data-logoff="' + esc(u.id) + '" data-kind="' + esc(u.sessionKind) + '" data-user="' + esc(u.user) + '">End session</button>' : '') + '</li>';
    }).join('') + '</ul><span class="muted">Known: your team network, your team admins, the scorer (' + (arr(x.scorerIps).join(', ') || 'address not learned yet') + ') and scorer accounts, and computer accounts.</span></div>'
      : '<div class="notice good">Every session and connection is your team, the scorer or a computer.</div>';
    var WHO = { you: ['ok', 'you'], team: ['ok', 'team'], scorer: ['ok', 'scorer'], 'scorer-candidate': ['ok', 'scorer?'], computer: ['muted', 'computer'], 'team-infra': ['ok', 'router/firewall'], local: ['muted', 'this DC'], unknown: ['bad', 'NOT RECOGNISED'], none: ['muted', ''] };
    function who(k) { var w = WHO[k]; return w && w[1] ? '<span class="chip who-' + w[0] + '">' + w[1] + '</span>' : ''; }
    $('liveSessions').innerHTML = banner + (arr(x.sessions).length ? '<table><tr><th>Type</th><th>User</th><th>Who</th><th>Detail</th><th></th></tr>' + arr(x.sessions).map(function (s) {
      var bad = s.userClass === 'unknown' || s.ipClass === 'unknown';
      return '<tr class="' + (bad ? 'susp' : '') + '"><td>' + esc(s.kind) + '</td><td>' + esc(s.user) + '</td><td>' + who(s.userClass) + (s.ipClass ? ' ' + who(s.ipClass) : '') + '</td><td class="muted">' + esc(s.detail) + '</td><td>' + (s.userClass === 'scorer' || s.userClass === 'scorer-candidate' || s.ipClass === 'scorer' ? '<span class="muted">scorer: kept</span>' : '<button data-logoff="' + esc(s.id) + '" data-kind="' + esc(s.kind) + '" data-user="' + esc(s.user) + '">End</button>') + '</td></tr>';
    }).join('') + '</table>' : '<p class="muted">No sessions.</p>');
    $('liveConns').innerHTML = '<table><tr><th>Remote</th><th>Local</th><th>Process</th><th>Flags</th><th></th></tr>' + arr(x.connections).map(function (c) {
      return '<tr class="' + (arr(c.suspicious).length || c.ipClass === 'unknown' ? 'susp' : '') + '"><td>' + esc(c.remote) + ' ' + who(c.ipClass) + '</td><td>' + esc(c.local) + '</td><td>' + esc(c.process) + ' (' + c.pid + ')' + (arr(c.services).length ? ' <span class="muted">' + esc(arr(c.services).join(',')) + '</span>' : '') + '</td><td class="bad">' + esc(arr(c.suspicious).join('; ')) + '</td>' +
        '<td>' + (arr(x.neverBlock).indexOf(c.remoteIp) >= 0 ? '<span class="muted">protected</span>' : '<button data-block="' + esc(c.remoteIp) + '">Block IP</button>') + '</td></tr>';
    }).join('') + '</table>';
    var procs = arr(x.processes).filter(function (p) { return $('liveAll').checked || arr(p.suspicious).length; });
    $('liveProcs').innerHTML = procs.length ? '<table><tr><th>PID</th><th>Process</th><th>Parent</th><th>Command line</th><th>Flags</th><th></th></tr>' + procs.map(function (p) {
      return '<tr class="' + (arr(p.suspicious).length ? 'susp' : '') + '"><td>' + p.pid + '</td><td>' + esc(p.name) + (arr(p.services).length ? '<div class="muted">' + esc(arr(p.services).join(',')) + '</div>' : '') + '</td><td>' + esc(p.parentName) + '</td><td class="cmd">' + esc(p.cmd || p.path) + '</td><td class="bad">' + esc(arr(p.suspicious).join('; ')) + '</td><td><button data-kill="' + p.pid + '" data-name="' + esc(p.name) + '">Kill</button></td></tr>';
    }).join('') + '</table>' : '<p class="ok">No suspicious processes. Tick "Show all processes" to browse everything.</p>';
  }
  $('btnLive').onclick = loadLive; $('liveAll').onchange = renderLive;
  $('tab-live').onclick = function (ev) {
    var t = ev.target, op = null, body = null;
    var go = function (b) { B.run('Responding…', function () { return B.api('respond', b); }).then(function (e) { B.toast(e.title + ' (journaled' + (arr(e.undo).length ? ', undoable' : '') + ')'); return loadLive(); }); };
    if (t.getAttribute('data-kill')) { var kb = { op: 'kill', pid: +t.getAttribute('data-kill') }; B.ask('Kill ' + t.getAttribute('data-name') + '?', 'PID ' + t.getAttribute('data-kill') + '. A killed process cannot be brought back; its command line is saved in the journal.', 'Kill it', true).then(function (y) { if (y) go(kb); }); return; }
    else if (t.getAttribute('data-block')) { go({ op: 'block', ip: t.getAttribute('data-block'), reason: 'Not recognised: blocked from Live response' }); return; }
    else if (t.getAttribute('data-logoff')) { body = { op: 'logoff', id: t.getAttribute('data-logoff'), kind: t.getAttribute('data-kind'), user: t.getAttribute('data-user') }; }
    if (!body) return;
    B.run('Responding…', function () { return B.api('respond', body); }).then(function (e) { B.toast(e.title + ' (journaled' + (arr(e.undo).length ? ', undoable' : '') + ')'); return loadLive(); });
  };

  // ---------------------------------------------------------------- group policy
  function loadGpo() { return B.run('Analysing every GPO…', function () { return B.api('gpo', {}); }).then(function (x) { A.gpo = arr(x); renderGpo(); }); }
  function renderGpo() {
    var S = B.S;
    $('gpoBulwark').innerHTML = '<h3>Bulwark hardening GPOs</h3>' + ['GPO-BULWARK-DC', 'GPO-BULWARK-DOMAIN', 'GPO-DANGEROUS-SETTINGS', 'GPO-EDIT-RIGHTS'].map(function (id) {
      var c = S.cat[id], r = S.res[id] || {}; if (!c) return '';
      return '<div class="check' + (r.status === 'pass' ? ' done' : '') + '" data-id="' + id + '"><span class="box">' + (r.status === 'pass' ? '✓' : '') + '</span><span class="t">' + esc(c.title) + ' <span class="muted">' + esc(r.summary || 'not checked') + '</span></span><span class="status s-' + esc(r.status || 'skip') + '" style="width:64px">' + esc(r.status || 'todo') + '</span></div>';
    }).join('') + '<p class="muted">Open an item to apply it behind the scoring guard. GPO-enforced firewall and Defender settings override local "turn it off" commands.</p>';
    if (!A.gpo) { $('gpoList').innerHTML = ''; return; }
    $('gpoList').innerHTML = A.gpo.map(function (g) {
      var f = arr(g.findings), worst = f.reduce(function (m, x) { return Math.max(m, SEV[x.severity] || 0); }, 0);
      return '<details class="gpo card"' + (worst >= 3 ? ' open' : '') + '><summary><b>' + esc(g.name) + '</b> ' + (g.isDefault ? '<span class="chip">default</span> ' : '') + (g.isBulwark ? '<span class="chip fix">Bulwark</span> ' : '') +
        '<span class="chip ' + (worst >= 4 ? 'risk-high' : worst >= 3 ? 'risk-medium' : '') + '">' + f.filter(function (x) { return x.severity !== 'info'; }).length + ' finding(s)</span> <span class="muted">' + esc(g.status) + ' · modified ' + esc(g.modified) + ' · ' + (arr(g.links).length ? 'linked to ' + arr(g.links).map(esc).join('; ') : '<span class="bad">not linked</span>') + '</span></summary>' +
        (f.length ? '<ul>' + f.map(function (x) { return '<li class="sev-' + esc(x.severity) + '"><span class="sevtag">' + esc(x.severity) + '</span> ' + esc(x.text) + '</li>'; }).join('') + '</ul>' : '<p class="ok">No risky settings.</p>') +
        '<details><summary class="muted">' + arr(g.settings).length + ' configured setting(s)</summary><pre>' + esc(arr(g.settings).join('\n')) + '</pre></details><div class="muted">' + esc(g.id) + '</div></details>';
    }).join('');
  }
  $('btnGpo').onclick = loadGpo;

  // ---------------------------------------------------------------- passwords
  $('btnPwLoad').onclick = function () {
    B.run('Loading accounts…', function () { return B.api('rotate-preview', {}); }).then(function (x) {
      A.pw = arr(x);
      $('pwList').innerHTML = '<table><tr><th><input type="checkbox" id="pwAll"></th><th>Account</th><th>Flags</th><th>Password last set</th><th>Note</th></tr>' + A.pw.map(function (u) {
        return '<tr><td><input type="checkbox" class="pwSel" value="' + esc(u.user) + '"' + (u.default ? ' checked' : '') + (u.blocked ? ' disabled' : '') + '></td><td>' + esc(u.user) + ' <span class="muted">' + esc(u.name) + '</span></td><td>' +
          (u.privileged ? '<span class="chip risk-medium">admin</span> ' : '') + (u.scored ? '<span class="chip risk-high">SCORED</span> ' : '') + (u.candidate ? '<span class="chip risk-high">candidate scorer</span> ' : '') + (u.kind === 'service' ? '<span class="chip">service</span> ' : '') + (u.isNew ? '<span class="chip risk-high">NEW</span> ' : '') + (u.current ? '<span class="chip">you</span>' : '') + '</td><td>' + esc(u.lastSet) + '</td><td class="muted">' + esc(u.note) + '</td></tr>';
      }).join('') + '</table>';
      $('pwAll').onchange = function () { Array.prototype.forEach.call(document.querySelectorAll('.pwSel'), function (c) { c.checked = $('pwAll').checked; }); };
    });
  };
  $('btnPwRotate').onclick = function () {
    var users = Array.prototype.filter.call(document.querySelectorAll('.pwSel'), function (c) { return c.checked; }).map(function (c) { return c.value; });
    if (!users.length) return B.toast('Load accounts and tick at least one.');
    var scored = (A.pw || []).filter(function (u) { return u.scored && users.indexOf(u.user) >= 0; }).map(function (u) { return u.user; });
    var expl = (A.pw || []).filter(function (u) { return u.explicit && users.indexOf(u.user) >= 0; });
    B.ask('Set new passwords?', 'Set new random passwords for ' + users.length + ' account(s)? This cannot be undone.' + (scored.length ? '\n\nSCORED accounts selected (' + scored.join(', ') + '): submit the CSV on Quotient > PCR right away or their checks will fail.' : '') +
      (expl.length ? '\n\nYou explicitly selected ' + expl.length + ' account(s) that are excluded by default:\n' + expl.map(function (u) { return '- ' + u.user + ': ' + u.note; }).join('\n') + '\n\nUpdate every service that uses them, and submit scored ones on PCR.' : ''), 'Change passwords', true).then(function (yes) { if (!yes) return;
    B.run('Rotating passwords…', function () { return B.api('rotate', { users: users, acknowledge: expl.map(function (u) { return u.user; }), length: +$('pwLen').value || 16 }); }).then(function (r) {
      $('pwCsv').classList.remove('hidden'); $('pwCsv').value = r.csv; $('pwCsv').select();
      $('pwNote').innerHTML = '<div class="notice good">' + r.count + ' password(s) changed. Saved to ' + esc(r.file) + '.</div>' + '<div class="notice bad"><b>Submit the whole CSV on Quotient PCR now</b>' + (arr(r.scored).length ? ' (known scoring accounts in it: ' + arr(r.scored).map(esc).join(', ') + ')' : '') + '. The scorer picks accounts at random; Quotient skips rows not on its list.</div>' + (arr(r.failed).length ? '<div class="notice bad">Failed: ' + arr(r.failed).map(esc).join('; ') + '</div>' : '');
      return B.load();
    }); });
  };

  // ---------------------------------------------------------------- team admin + admin group lock
  $('btnTaCreate').onclick = function () {
    var n = $('taName').value.trim();
    if (!/^[A-Za-z][A-Za-z0-9._-]{2,19}$/.test(n)) return B.toast('Use 3-20 letters/digits/._- starting with a letter.');
    B.run('Creating admin…', function () { return B.api('admins', { op: 'create', name: n }); }).then(function (r) {
      $('taNote').innerHTML = '<div class="notice good"><b>' + esc(r.user) + '</b> password: <code style="font-size:1.25em;user-select:all">' + esc(r.password) + '</code><br>Saved to ' + esc(r.file) + '.' +
        (r.locked ? ' Added to the admin group lock.' : ' Tip: lock the admin groups (step 3) so only your accounts stay admins.') + ' Sentinel will raise "account created" and "added to privileged group" alerts for this: acknowledge them.</div>';
      $('taName').value = ''; if (A.lock) loadLock();
    });
  };
  $('btnAdminPw').onclick = function () {
    B.ask('New Administrator password?', 'Set a new random password for the built-in Administrator account?\n\nIf you are logged in as Administrator you stay logged in, but you need the new password for your next logon. Make sure you have another admin account first (step 1).', 'Change it', false).then(function (yes) { if (!yes) return;
    B.run('Changing Administrator password…', function () { return B.api('rotate', { users: ['Administrator'], acknowledge: ['Administrator'], length: 16 }); }).then(function (r) {
      var pw = (r.csv || '').split(',').slice(1).join(',');
      $('taNote').innerHTML = arr(r.failed).length ? '<div class="notice bad">Failed: ' + arr(r.failed).map(esc).join('; ') + '</div>' : '<div class="notice good">New Administrator password: <code style="font-size:1.25em;user-select:all">' + esc(pw) + '</code><br>Saved to ' + esc(r.file) + '.</div>';
    }); });
  };
  function loadLock() {
    return B.run('Reading admin groups…', function () { return B.api('admins', {}); }).then(function (x) { A.lock = x; renderLock(); });
  }
  function renderLock() {
    var x = A.lock; if (!x) return;
    var g = x.gpo || {};
    $('lockState').innerHTML = g.exists ? (g.linked && g.enforced ? '<span class="ok">Locked</span> · GPO modified ' + esc(g.modified) : '<span class="bad">Lock GPO exists but is not linked/enforced</span>') : '<span class="bad">Not locked</span>';
    $('lockList').innerHTML = '<table><tr><th>Group</th><th>Keep (tick) / remove (untick)</th><th>Also keep (names, comma separated)</th></tr>' + arr(x.groups).map(function (grp, i) {
      var names = arr(grp.members).map(function (m) { return m.name; });
      var extra = arr(grp.keep).filter(function (k) { return names.indexOf(k) < 0; });
      return '<tr><td><b>' + esc(grp.group) + '</b></td><td>' + (arr(grp.members).length ? arr(grp.members).map(function (m) {
        var me = m.name === x.me, ta = arr(x.teamAdmins).indexOf(m.name) >= 0;
        return '<label style="display:inline-block;margin-right:12px"><input type="checkbox" class="lockSel" data-g="' + i + '" value="' + esc(m.name) + '"' + (m.keep ? ' checked' : '') + '> ' + esc(m.name) +
          (m.type === 'group' ? ' <span class="chip">group</span>' : '') + (me ? ' <span class="chip">you</span>' : '') + (ta ? ' <span class="chip fix">team admin</span>' : '') + (!m.keep ? ' <span class="chip risk-high">will be removed</span>' : '') + '</label>';
      }).join('') : '<span class="muted">empty</span>') + '</td><td><input class="lockExtra" data-g="' + i + '" value="' + esc(extra.join(', ')) + '" style="width:100%"></td></tr>';
    }).join('') + '</table><p class="muted">Defaults keep Administrator, your Bulwark team admins and any account listed in the profile (<code>adminLock.keepDomainAdmins</code>, e.g. svc-splunk). Service accounts usually do not need Domain Admin: give them only what they need when you can.</p>';
  }
  $('btnLockLoad').onclick = loadLock;
  $('btnLockApply').onclick = function () {
    if (!A.lock) return loadLock();
    var groups = {}, removed = [];
    arr(A.lock.groups).forEach(function (grp, i) {
      var keep = [];
      Array.prototype.forEach.call(document.querySelectorAll('.lockSel[data-g="' + i + '"]'), function (c) { if (c.checked) keep.push(c.value); else removed.push(grp.group + ': ' + c.value); });
      var ex = document.querySelector('.lockExtra[data-g="' + i + '"]');
      if (ex) ex.value.split(',').forEach(function (s) { s = s.trim(); if (s && keep.indexOf(s) < 0) keep.push(s); });
      groups[grp.group] = keep;
    });
    B.ask('Lock the admin groups?', 'Lock the admin groups?\n\nRemoved now and on every refresh:\n' + (removed.length ? removed.join('\n') : '(nobody)') + '\n\nUndo is available in the change journal.', 'Lock', true).then(function (yes) { if (!yes) return;
    B.run('Writing the lock GPO and applying it…', function () { return B.api('admins', { op: 'lock', groups: groups }); }).then(function (r) {
      B.toast(arr(r.drift).length ? 'Lock written; not fully applied yet: ' + arr(r.drift).join('; ') : 'Admin groups locked (' + arr(r.removed).length + ' removed).');
      return Promise.all([loadLock(), B.load()]);
    }); });
  };

  // ---------------------------------------------------------------- Testimo
  var tmTimer = null;
  function loadTm(quiet) {
    var p = B.api('testimo', { op: 'results' }).then(function (x) { A.tm = x; renderTm(); });
    return quiet ? p.catch(function () { }) : B.run('Loading Testimo results…', function () { return p; });
  }
  function renderTm() {
    var x = A.tm || {}, s = x.status || {};
    var state = !s.installed ? '<span class="bad">NOT INSTALLED</span> – ' + esc(s.installHint) :
      'Testimo ' + esc(s.version) + ' · ' + (s.state === 'running' ? '<span class="spinner"></span> running ' + esc(s.mode) + ' set since ' + fmt(s.started) :
        s.state === 'done' ? 'last run ' + fmt(s.finished) + ' (' + esc(s.mode) + '): <b>' + s.failed + '</b> failed of ' + s.count + ' · <a href="/api/testimo-report?t=' + encodeURIComponent(document.body.getAttribute('data-token')) + '">HTML report</a>' :
          s.state === 'error' ? '<span class="bad">last run failed: ' + esc(s.error) + '</span>' : esc(s.state));
    $('tmStatus').innerHTML = state;
    ['btnTmCcdc', 'btnTmAll'].forEach(function (id) { $(id).disabled = !s.installed || s.state === 'running'; });
    clearTimeout(tmTimer); if (s.state === 'running') tmTimer = setTimeout(function () { loadTm(true).then(function () { if (A.tm.status.state === 'done') B.run('Importing results…', function () { return B.api('scan', { ids: ['TESTIMO-AD-HEALTH'] }); }).then(B.load); }); }, 10000);
    var q = $('tmFilter').value.toLowerCase(), failOnly = $('tmFailOnly').checked;
    var rows = arr(x.results).filter(function (r) { return (!failOnly || r.status === 'fail') && (!q || (r.source + ' ' + r.test + ' ' + r.target + ' ' + r.detail).toLowerCase().indexOf(q) >= 0); });
    rows.sort(function (a, b) { return (SEV[b.severity] || 0) - (SEV[a.severity] || 0) || (a.source > b.source ? 1 : -1); });
    $('tmCount').textContent = rows.length + ' shown · ' + arr(x.results).length + ' tests';
    $('tmResults').innerHTML = rows.length ? '<table><tr><th></th><th>Target</th><th>Source / test</th><th>Detail</th><th>Fix with Bulwark</th></tr>' + rows.map(function (r) {
      return '<tr><td class="status s-' + esc(r.status) + '">' + esc(r.status) + '</td><td>' + esc(r.target) + '<div class="muted">' + esc(r.scope) + '</div></td><td><b>' + esc(r.source) + '</b><div>' + esc(r.test) + '</div><div class="muted">' + esc(r.category) + (r.importance ? ' · importance ' + esc(r.importance) : '') + (r.assessment ? ' · ' + esc(r.assessment) : '') + '</div></td><td class="cmd">' + esc(r.detail) + '</td><td>' +
        arr(r.bulwark).map(function (id) { return '<button data-open="' + esc(id) + '">' + esc(id) + '</button>'; }).join(' ') + '</td></tr>';
    }).join('') + '</table>' : '<div class="card">' + (arr(x.results).length ? 'No failing Testimo tests.' : 'No Testimo results yet.') + '</div>';
  }
  $('tmResults').onclick = function (ev) { var id = ev.target.getAttribute('data-open'); if (id) B.openDrawer(id); };
  $('tmFailOnly').onchange = renderTm; $('tmFilter').oninput = renderTm; $('btnTmRefresh').onclick = function () { loadTm(false); };
  function runTm(mode) { B.run('Starting Testimo…', function () { return B.api('testimo', { op: 'run', mode: mode }); }).then(function () { B.toast('Testimo is running in the background; results import automatically.'); return loadTm(true); }); }
  $('btnTmCcdc').onclick = function () { runTm('ccdc'); };
  $('btnTmAll').onclick = function () { runTm('all'); };

  // ---------------------------------------------------------------- tab hooks + IR starter integration
  window.BWTab = function (t) {
    if (t === 'alerts') loadAlerts(false);
    if (t === 'live' && !A.live) loadLive();
    if (t === 'gpo') { renderGpo(); if (!A.gpo) loadGpo(); }
    if (t === 'testimo') loadTm(false);
  };
  window.BW2 = { alerts: function () { return A.alerts; }, sentinel: function () { return A.sentinel; }, loadAlerts: loadAlerts };
  window.BWAlertsForIr = function () { return A.alerts.filter(function (a) { return !a.acked && SEV[a.severity] >= 2; }); };
  loadAlerts(true);
})();
