// Dashboard: the home screen, built for operators who did not write the tool. Every tool page is in the left menu.
//   - The first question is answered first: am I scoring? Then one box per scored service, the Red Team, what to fix.
//   - Gray when fine; color only where someone has to act (control-room practice: color = abnormal).
//   - Every fact lives in one place and every problem carries its own button. Nothing moves around.
//   - The Red Team is recognised by what it DOES, never by address or account: the scorer and the Red Team can share an
//     address, addresses rotate, and the scorer logs in with random domain accounts the Red Team may also know.
(function () {
  'use strict';
  var B = window.BW; if (!B) return;
  var $ = function (id) { return document.getElementById(id); };
  var esc = B.esc, arr = B.arr, S = B.S;
  var store = { get: function (k) { try { return JSON.parse(localStorage.getItem(k) || 'null'); } catch (e) { return null; } }, set: function (k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { } } };
  var preview = false; function isPreview() { return document.body.getAttribute('data-preview') === '1'; }
  var U = { admins: null, lastPw: null, lastCsv: null, working: false, err: null, showAll: false, showHandled: false, showSteps: false, open: null, live: null, liveAt: 0, liveBusy: false };

  function st(id) { var r = S.res[id]; return r ? r.status : null; }
  function ago(t) { if (!t) return 'never'; var s = (Date.now() - new Date(t).getTime()) / 1000; if (s < 90) return Math.max(0, Math.round(s)) + ' s ago'; if (s < 5400) return Math.round(s / 60) + ' min ago'; return Math.round(s / 3600) + ' h ago'; }
  function since() { var x = S.data && S.data.session && S.data.session.start; return x ? new Date(x).getTime() : 0; }
  // The team's deep scan has started this session: a tool other than Hayabusa ran, is running or is queued. Sentinel's own
  // scheduled Hayabusa-only hunts do not count.
  function deepStarted() {
    var s = DS && DS.status; if (!s) return false;
    var t = since(), notHaya = function (n) { return n && n !== 'hayabusa'; };
    return arr(s.tools).some(function (x) { return notHaya(x.name) && x.lastRun && new Date(x.lastRun).getTime() >= t; }) ||
      (s.state === 'running' && notHaya(s.current)) || arr(s.queued).some(notHaya);
  }
  function journalSince(type, re) { return arr(S.data && S.data.journal).some(function (e) { return e.type === type && new Date(e.time).getTime() >= since() && (!re || re.test((e.title || '') + ' ' + (e.message || ''))); }); }
  function alerts() { return window.BW2 ? window.BW2.alerts() : []; }
  function sentinel() { return window.BW2 ? window.BW2.sentinel() : null; }
  // One word for the attack watcher everywhere on the dashboard. "stalled" = the task exists and is not disabled but stopped
  // reporting (e.g. the VM was suspended, or something is killing each run): saying OFF next to "task is Running" confused people.
  function watcher() {
    var sn = sentinel(); if (!sn) return null;
    var w = sn.healthy ? 'running' : sn.starting ? 'starting' : !sn.installed ? 'not installed' : /disabled/i.test(sn.state || '') ? 'disabled' : 'stalled';
    return { state: w, last: ago(sn.heartbeat && sn.heartbeat.lastRun) };
  }
  function work(text, fn) { U.working = true; render(); return B.run(text, fn).then(function (x) { U.working = false; return x; }, function (e) { U.working = false; render(); throw e; }); }
  function reload() { return B.load().then(function () { if (window.BW2) window.BW2.loadAlerts(true); B.runProbes(true); U.liveAt = 0; }); }
  function btn(label, attrs, cls) { return '<button class="' + (cls || '') + '" ' + attrs + '>' + esc(label) + '</button>'; }

  // ------------------------------------------------------------ scoring: one box per scored service
  function svcKey(n) { n = String(n || ''); return /dns/i.test(n) ? 'DNS' : /winrm|account/i.test(n) ? 'WinRM' : /icmp|ping/i.test(n) ? 'Ping' : /domain services|core/i.test(n) ? 'Active Directory' : n; }
  var JOB = { DNS: 'Answers the scorer’s name lookups', WinRM: 'Lets the scorer log in and run a command', Ping: 'Answers the scorer’s ping', 'Active Directory': 'The directory services DNS and WinRM depend on' };
  var WAYS = [[/^svc-/, 'The Windows service is running'], [/^dns-/, 'The DNS record answers correctly'], [/^fw-icmp/, 'The firewall lets ping in'], [/^fw-/, 'The firewall lets the scorer reach the port'],
    [/^winrm-identify/, 'WinRM answers'], [/^winrm-endpoint/, 'The scorer is allowed to use WinRM'], [/^acct-/, 'The scoring account can log in'], [/^core-/, 'A domain service is running']];
  function wayText(p) { for (var i = 0; i < WAYS.length; i++) if (WAYS[i][0].test(p.id)) return WAYS[i][1]; return p.name; }
  function tiles() {
    var by = {}, order = [];
    function get(k) { if (!by[k]) { by[k] = { key: k, probes: [], checks: [] }; order.push(k); } return by[k]; }
    ['DNS', 'WinRM', 'Ping'].forEach(function (k) { if (arr(S.data && S.data.profile && S.data.profile.scored).some(function (s) { return svcKey(s.name) === k; })) get(k); });
    arr(S.probes && S.probes.probes).forEach(function (p) { get(svcKey(p.service)).probes.push(p); });
    return order.map(function (k) {
      var t = by[k];
      t.bad = t.probes.filter(function (p) { return !p.ok; });
      t.down = t.bad.length > 0;
      t.rounds = arr(S.probes && S.probes.history).map(function (h) {
        var sv = h.services || {}, seen = false, ok = true;
        Object.keys(sv).forEach(function (n) { if (svcKey(n) === t.key) { seen = true; if (sv[n] === false) ok = false; } });
        return seen ? { time: h.time, up: ok } : null;
      }).filter(Boolean).slice(-10);
      t.fixIds = [];
      t.bad.forEach(function (p) { var id = window.BW3 ? window.BW3.probeCheck(p.id) : null; if (id && S.cat[id] && S.cat[id].canFix && t.fixIds.indexOf(id) < 0) t.fixIds.push(id); });
      return t;
    });
  }
  // These are checks run ON this DC. Green means nothing on this server is stopping the scorer; the scoreboard can still show a
  // service down because of something upstream (router, firewall, a password not on PCR). That split is the point: it tells
  // the team where to look.
  function headHtml(ts) {
    if (!S.probes) return '<section class="dh"><div class="dh-dot"></div><div><div class="dh-title">Checking this server\u2026</div></div></section>';
    var down = ts.filter(function (t) { return t.down; });
    if (!down.length) return '<section class="dh dh-ok"><div class="dh-dot" aria-hidden="true">✓</div><div><div class="dh-title">Nothing on this server is stopping the scorer</div><div class="dh-sub">DNS, WinRM and ping pass every check on this DC (checked ' + ago(S.probes.time) + '). If the scoreboard still shows one down, look outside this server: the router or firewall in front of it, or a changed password not yet on Quotient PCR.</div></div></section>';
    var names = down.map(function (t) { return t.key; });
    return '<section class="dh dh-bad"><div class="dh-dot"></div><div><div class="dh-title">This server is breaking scoring: ' + esc(names.join(' and ')) + '</div>' +
      '<div class="dh-sub">You lose points every round until it is fixed. The fix button is in the red box below.</div></div></section>';
  }
  function svcHtml(ts) {
    return ts.map(function (t) {
      var status = t.down ? 'BROKEN' : 'Working';
      var checks = t.probes.length ? (t.bad.length ? t.bad.length + ' of ' + t.probes.length + ' checks failing' : 'All ' + t.probes.length + ' checks pass') : 'Bulwark has not checked yet';
      var why = '';
      if (t.down) {
        var first = t.bad[0];
        why = '<div class="dt-why"><b>Why:</b> ' + esc(wayText(first)) + ' is failing: ' + esc(first.detail || first.name) + '</div>' +
          (preview ? '' : t.fixIds.length ? btn('Fix ' + t.key, 'data-s="fixsvc" data-ids="' + esc(t.fixIds.join(',')) + '"', 'dbtn-bad') : btn('Show me how', 'data-s="how" data-id="' + esc(window.BW3 ? window.BW3.probeCheck(first.id) : '') + '"'));
      }
      var bars = t.rounds.length ? '<div class="dt-bars" aria-label="last ' + t.rounds.length + ' checks">' + t.rounds.map(function (r) { return '<span class="' + (r.up ? 'up' : 'down') + '" title="' + esc(new Date(r.time).toLocaleTimeString()) + (r.up ? ': working' : ': BROKEN') + '"></span>'; }).join('') + '<em>last ' + t.rounds.length + ' checks, newest right</em></div>' : '';
      return '<div class="dt' + (t.down ? ' dt-bad' : '') + '"><div class="dt-top"><span class="dt-name">' + esc(t.key) + '</span><span class="dt-status">' + esc(status) + '</span></div>' +
        (JOB[t.key] ? '<div class="dt-job">' + esc(JOB[t.key]) + '</div>' : '') + bars + '<div class="dt-checks">' + esc(checks) + '</div>' + why + '</div>';
    }).join('');
  }

  // ------------------------------------------------------------ first-hour setup strip (gone once every step is done)
  // "Lock the doors" names only the parts still missing, so it never asks for something the footer already shows as done.
  var LOCK_PARTS = [['FW-PROFILES', 'turn the firewall on'], ['GPO-BULWARK-DC', 'lock the firewall with Group Policy'], ['EDR-SENTINEL', 'turn on the attack watcher'],
    ['AV-ASR-RULES', 'add the extra antivirus rules'], ['TOOLS-VERIFIED', 'download and verify the scan tools'], ['LOG-SYSMON', 'turn on extra logging (Sysmon)']];
  function lockWhy() {
    var w = watcher();
    var left = LOCK_PARTS.filter(function (p) { return st(p[0]) !== 'pass'; }).map(function (p) { return p[0] === 'EDR-SENTINEL' && w && w.state === 'stalled' ? 'repair the attack watcher (stalled)' : p[0] === 'EDR-SENTINEL' && w && w.state === 'starting' ? 'wait a few minutes for the attack watcher’s first pass' : p[1]; });
    if (!left.length || left.length === LOCK_PARTS.length) return 'Firewall on and locked, attack watcher on, extra antivirus rules and logging. The scored ports stay open.';
    return 'Still to do: ' + left.join(', ') + '. The scored ports stay open.';
  }
  function steps() {
    var d = S.data || {};
    var start = since();
    var scanned = d.latest && new Date(d.latest.time).getTime() >= start && /drop flag/i.test((d.session || {}).note || '');
    var lockIds = window.BW3 ? window.BW3.LOCK_STEPS : [];
    var safe = window.BW3 ? window.BW3.safeFixes() : [];
    var p0 = arr(d.catalog).filter(function (c) { return c.phase === 0; });
    return [
      { id: 'clock', title: 'Start the competition clock', why: 'Press this the moment the competition starts: passwords set before now count as ones the Red Team has.', btn: 'Start the clock', done: /drop flag/i.test((d.session || {}).note || ''),
        run: function () { return work('Starting the clock…', function () { return B.api('session', {}); }).then(reload); } },
      { id: 'scan', title: 'Check the whole server', why: 'About a minute. Nothing is changed.', btn: 'Check now', done: !!scanned,
        run: function () { return work('Checking everything (about a minute)…', function () { return B.api('scan', {}); }).then(reload); } },
      { id: 'scoring', title: 'Make sure you are scoring', why: 'Fixes anything that stops DNS, WinRM or ping for the scorer.', btn: 'Fix scoring problems', done: scanned && p0.every(function (c) { return st(c.id) === 'pass'; }) && S.probes && S.probes.ok,
        run: function () { var ids = p0.filter(function (c) { return st(c.id) === 'fail' && c.canFix; }).map(function (c) { return c.id; }); if (!ids.length) { U.err = 'Nothing Bulwark can fix by itself here: see the red service box, or Checklist by phase in the menu.'; render(); return; } return window.BW3.runFixes(ids, 'Fixing scoring', { log: $('sLog'), stay: true }).then(reload); } },
      { id: 'dns', title: 'Back up DNS', why: 'If the Red Team deletes records, Bulwark puts them back from this backup.', btn: 'Back up DNS', done: st('DNS-BACKUP') === 'pass',
        run: function () { return work('Backing up DNS…', function () { return B.api('dns', { op: 'backup' }).then(function () { return B.api('scan', { ids: ['DNS-BACKUP'] }); }); }).then(reload); } },
      { id: 'lock', title: 'Lock the doors', why: lockWhy(), btn: 'Lock the doors', done: LOCK_PARTS.every(function (p) { return st(p[0]) === 'pass'; }),
        run: function () { var ids = lockIds.filter(function (id) { return S.cat[id] && st(id) !== 'pass' && !(st(id) === 'warn' && id === 'FW-TAMPER-PERSISTENCE'); }); if (!ids.length) return; return window.BW3.runFixes(ids, 'Locking the doors', { log: $('sLog'), stay: true }).then(function () { return work('Re-checking the server (the new Group Policy fixed more than it set out to)…', function () { return B.api('scan', {}); }); }).then(reload); } },
      // Right after the tools are installed: the deep scan runs in the background (one tool at a time) while the team does the
      // admin and password steps. Its findings land in "To fix", each marked with the tool that found it.
      { id: 'deep', title: 'Run the deep scan (in the background)', why: 'Autoruns, Trawler, PingCastle, memory implants, password quality and more, one tool at a time (10-20 min). Carry on with the next steps; what they find appears in To fix, marked with the tool that found it.', btn: 'Start the deep scan', done: deepStarted(),
        run: function () {
          return work('Starting the deep scan…', function () { return B.api('deepscan', { op: 'run' }); }).then(function (r) {
            U.info = arr(r && r.queued).length ? 'Deep scan queued: it starts as soon as the scan already running (' + (r.current === 'hayabusa' ? 'the scheduled log hunt' : 'another scan') + ') finishes.' : 'Deep scan started in the background. Carry on with the next step; findings appear in To fix as each tool finishes.';
            tmAt = 0; loadTestimo(); return reload();
          }, function (e) { U.err = 'Could not start the deep scan: ' + e.message; render(); });
        } },
      // Sentinel on this DC also watches the SQL server and Windows 11 (their events are forwarded here). Done once the collector
      // and the GPO are in place ('warn' = set up, some member not reporting yet); members join at their next policy refresh.
      { id: 'members', title: 'Watch the SQL server and Windows 11 too', why: 'They send their security events to this DC, so the attack watcher sees attacks there as well. Logging only: no ports, services or passwords change on them.', btn: 'Watch them',
        done: st('LOG-MEMBER-FORWARDING') === 'pass' || st('LOG-MEMBER-FORWARDING') === 'warn',
        run: function () {
          if (!S.cat['LOG-MEMBER-FORWARDING']) return;
          return window.BW3.runFixes(['LOG-MEMBER-FORWARDING'], 'Turning on member monitoring', { log: $('sLog'), stay: true }).then(function () {
            U.info = 'Member monitoring is on. Nothing to do on the SQL server or Windows 11: Group Policy sets them up at their next refresh (within 90 minutes). The Alerts page shows each machine, which logs it sends and when it last reported; it turns red if one stops.';
            return reload();
          });
        } },
      { id: 'admin', title: 'Make your own admin account', why: 'Everyone knows the built-in Administrator password. Its password is shown once: write it down.', btn: 'Create my admin', input: true, done: !!(U.admins && arr(U.admins.teamAdmins).length) || journalSince('response', /Created team admin/i),
        run: function () {
          var n = ($('sAdminName') || {}).value; n = (n || '').trim();
          if (!/^[A-Za-z][A-Za-z0-9._-]{2,19}$/.test(n)) { U.err = 'Type a name for your admin first: 3-20 letters or numbers, e.g. blue.jordan'; render(); return; }
          return work('Creating ' + n + '…', function () { return B.api('admins', { op: 'create', name: n }); }).then(function (r) { U.err = null; U.lastPw = { who: r.user, pw: r.password, note: 'Saved to ' + r.file + '. Log off and log back in as ' + r.user + ' when you can.' + (r.locked ? '' : r.lockError ? ' Could not add it to the admin lock: ' + r.lockError : '') }; U.admins = null; return reload(); }, function (e) { U.err = 'Could not create the admin: ' + e.message; render(); });
        } },
      { id: 'adminpw', title: 'Change the Administrator password', why: 'The Red Team has the default one. The new one is shown once: write it down.', btn: 'Change it', done: journalSince('rotate', /Reset: [^.]*\bAdministrator\b/) || !!store.get('bw-adminpw-' + start),
        run: function () {
          U.err = null;
          return work('Changing the password…', function () { return B.api('rotate', { users: ['Administrator'], acknowledge: ['Administrator'], length: 16 }); }).then(function (r) {
            var line = String(r.csv || '').split(/\r?\n/).filter(function (l) { return /^Administrator,/i.test(l); })[0];
            if (line) { store.set('bw-adminpw-' + start, true); U.lastPw = { who: 'Administrator', pw: line.slice(line.indexOf(',') + 1), note: 'Also saved to ' + r.file + '. If you are logged in as Administrator you stay logged in; use this next time.' }; }
            else U.err = 'The Administrator password was NOT changed: ' + (arr(r.failed).concat(arr(r.excluded)).join('; ') || 'no reason given') + '.';
            return reload();
          }, function (e) { U.err = 'The Administrator password was NOT changed: ' + e.message; render(); });
        } },
      { id: 'admins', title: 'Take admin rights from everyone else', why: 'Keeps only Administrator, your admins and service accounts that need it, and puts it back every 5 minutes if someone adds an admin.', btn: 'Remove extra admins', done: st('ID-ADMIN-LOCK') === 'pass',
        run: function () {
          return work('Reading admin groups…', function () { return B.api('admins', {}); }).then(function (x) {
            var groups = {}, removed = [];
            arr(x.groups).forEach(function (g) { var keep = []; arr(g.members).forEach(function (m) { if (m.keep) keep.push(m.name); else removed.push(g.group + ': ' + m.name); }); arr(g.keep).forEach(function (k) { if (keep.indexOf(k) < 0) keep.push(k); }); groups[g.group] = keep; });
            return B.ask('Remove these admin rights?', (removed.length ? removed.join('\n') : '(nobody to remove: this just locks the groups)') + '\n\nTheir accounts still work as normal users. Undo: Change log & undo in the menu.', 'Remove admin rights', removed.length > 0).then(function (yes) {
              if (!yes) return;
              return work('Removing extra admins…', function () { return B.api('admins', { op: 'lock', groups: groups }); }).then(function (r) {
                U.err = arr(r && r.dropped).length ? 'Skipped names that no longer exist: ' + arr(r.dropped).join('; ') : null;
                if (r && arr(r.drift).length) U.err = (U.err ? U.err + '. ' : '') + 'Not fully applied yet: ' + arr(r.drift).join('; ');
                return B.api('scan', { ids: ['ID-ADMIN-LOCK', 'ID-PRIV-GROUPS', 'SCORE-SCORER-ACCESS'] });
              }, function (e) { U.err = 'Admins were NOT removed: ' + e.message; }).then(reload);
            });
          });
        } },
      { id: 'safe', title: 'Fix everything that is safe to fix', why: safe.length ? safe.length + ' problem(s) Bulwark can fix without risking your score.' : 'Nothing left to fix automatically.', btn: 'Fix them', done: scanned && !safe.length,
        run: function () { if (!safe.length) return; return window.BW3.runFixes(safe.map(function (c) { return c.id; }), 'Fixing', { log: $('sLog'), stay: true }).then(reload); } },
      { id: 'pw', title: "Change everyone's passwords", why: 'Every normal user gets a new random password. Then paste the list into Quotient PCR: the scorer can log in as any user.', btn: 'Change passwords', done: journalSince('rotate', /Rotated \d{2,} /) || !!store.get('bw-pcr-done-' + start),
        run: function () {
          if (U.lastCsv) return;
          return work('Listing accounts…', function () { return B.api('rotate-preview', {}); }).then(function (list) {
            var users = arr(list).filter(function (u) { return u.default; }).map(function (u) { return u.user; });
            return B.ask('Change ' + users.length + ' passwords?', 'Service accounts, known scoring accounts and your own login are not changed.\n\nRight after this the list appears at the top: paste it into Quotient > PCR.', 'Change passwords', true).then(function (yes) {
              if (!yes) return;
              return work('Changing ' + users.length + ' passwords…', function () { return B.api('rotate', { users: users, length: 16 }); }).then(function (r) { U.lastCsv = r.csv; U.err = arr(r.failed).length ? 'Not changed: ' + arr(r.failed).join('; ') : null; return reload(); });
            });
          });
        } },
      // krbtgt twice: kills golden tickets forged with a key the Red Team could have taken with the default admin password.
      // Only useful AFTER admins are locked and passwords changed (otherwise they DCSync the new key), so it sits here.
      { id: 'krbtgt', title: 'Reset the Kerberos master key (krbtgt) twice', why: 'Golden tickets forged with the old key stop working. Do it after the password step: if the Red Team still has an admin, they just take the new key.', btn: 'Reset krbtgt twice', done: journalSince('fix', /krbtgt workflow: complete/),
        run: function () {
          return B.ask('Reset krbtgt twice now?', 'Both resets run now (accelerated), so every Kerberos ticket in the domain stops working at once:\n' +
            '- This DC: nothing to do. WinRM scoring uses NTLM and is not affected.\n' +
            '- SQL server and Windows 11: they get new tickets by themselves within minutes. To make it immediate, on each one run in an admin prompt:\n    klist -li 0x3e7 purge\n    klist purge\n  and restart services that run as a DOMAIN account (e.g. SQL Server, if it uses one). A reboot always works but costs a round.\n' +
            '- Users already logged on to those boxes: log off and on again.\n\nThis cannot be undone. Run it after admins are locked and passwords are changed.', 'Reset krbtgt twice', true).then(function (yes) {
            if (!yes) return;
            var once = function () { return B.api('evict', { op: 'run', steps: ['krbtgt'], krbtgtAccelerated: true, users: [], acknowledge: [], pids: [], sessions: [], checks: [], disable: [] }); };
            var lines = function (r) { return arr(r && r.steps && r.steps.krbtgt).join(' '); };
            return work('Resetting krbtgt (reset 1 of 2)…', function () {
              return once().then(function (r1) {
                if (r1.status && r1.status.krbtgt === 'failed') throw new Error(lines(r1));
                // Reset 1 may already have been done earlier: then this call did reset 2 and the workflow is complete.
                if (/Both resets|Reset 2 (done|confirmed)/.test(lines(r1))) return r1;
                return once();
              });
            }).then(function (r) {
              var t = lines(r);
              U.err = /Both resets|Reset 2 (done|confirmed)/.test(t) ? null : 'krbtgt not finished: ' + t;
              if (!U.err) U.info = 'krbtgt reset twice: forged (golden) tickets no longer work. On the SQL server and Windows 11, run "klist -li 0x3e7 purge" and "klist purge" in an admin prompt and restart services that run as a domain account, or just wait a few minutes. Users logged on there: log off and on.';
              return reload();
            }, function (e) { U.err = 'krbtgt reset failed: ' + e.message; render(); });
          });
        } },
      { id: 'baseline', title: 'Take a snapshot of the clean server', why: 'From now on Bulwark reports every new admin, account, task, service, open port or DNS change.', btn: 'Take snapshot', done: arr(d.baselines).some(function (b) { return new Date(b.time).getTime() >= start; }),
        run: function () { return work('Taking a snapshot…', function () { return B.api('baseline', { name: 'Clean after lockdown' }); }).then(reload); } }
    ];
  }
  var baseSteps = steps;
  steps = function () { return baseSteps().map(function (s) { if (!s.done && store.get('bw-skip-' + s.id + '-' + since())) s.done = true; return s; }); };

  function noticesHtml() {
    var h = '';
    if (U.err) h += '<div class="dn dn-bad">' + esc(U.err) + ' ' + btn('Dismiss', 'data-s="errok"', 'link') + '</div>';
    if (U.info) h += '<div class="dn dn-act">' + esc(U.info) + ' ' + btn('OK', 'data-s="infook"', 'link') + '</div>';
    if (U.lastPw) h += '<div class="dn dn-act"><div>New password for <b>' + esc(U.lastPw.who) + '</b> (shown once, write it down):</div><code class="spw-code">' + esc(U.lastPw.pw) + '</code><div class="muted">' + esc(U.lastPw.note) + '</div>' + btn('I wrote it down', 'data-s="pwok"') + '</div>';
    if (U.lastCsv) h += '<div class="dn dn-act"><b>Do this now: paste these new passwords into Quotient &gt; PCR and submit.</b> Until you do, any round where the scorer picks one of these accounts is lost.' +
      '<textarea id="sCsv" rows="6" readonly>' + esc(U.lastCsv) + '</textarea><div class="dn-actions">' + btn('Copy the list', 'data-s="copy"') + btn('I pasted it into Quotient', 'data-s="pcrdone"', 'primary') + '</div></div>';
    return h;
  }
  function setupHtml(list) {
    var i = -1; list.forEach(function (s, k) { if (!s.done && i < 0) i = k; });
    if (i < 0) return '';
    var done = list.filter(function (s) { return s.done; }).length, s = list[i];
    return '<section class="dsetup"><div class="dsetup-row"><b>First-hour setup</b><span class="dots">' + list.map(function (x) { return '<span class="' + (x.done ? 'on' : '') + '"></span>'; }).join('') + '</span>' +
      '<span class="muted">' + done + ' of ' + list.length + ' done</span><span>Next: <b>' + esc(s.title) + '</b> <span class="muted">' + esc(s.why) + '</span></span>' +
      (s.input ? '<label class="dsetup-in">Admin name <input id="sAdminName" placeholder="e.g. blue.jordan" autocomplete="off"></label>' : '') + '<span class="grow"></span>' +
      (preview ? '<span class="muted">Preview: buttons are off.</span>' : btn(s.btn, 'data-s="step" data-i="' + i + '"' + (U.working ? ' disabled' : ''), 'dbtn-main')) +
      btn('Skip', 'data-s="skip" data-i="' + i + '"', 'link') + btn(U.showSteps ? 'Hide steps' : 'Show all steps', 'data-s="steps"') + '</div>' +
      (U.showSteps ? '<ol class="dsetup-list">' + list.map(function (x, k) { return '<li class="' + (x.done ? 'ok' : k === i ? 'cur' : '') + '">' + (x.done ? '✓ ' : '') + esc(x.title) + '</li>'; }).join('') + '</ol>' : '') + '</section>';
  }

  // ------------------------------------------------------------ Red Team: judged by what happens
  var PLAIN = [
    [/MEMBER-SILENT/, 'A member server stopped sending its logs', 'Bulwark cannot see attacks there now. On that machine check that the WinRM service runs and run gpupdate /force; the Red Team may have stopped it to hide what they do.'],
    [/EXEC-ENCODED|ENCODED|HIDDEN-PS/, 'PowerShell ran a hidden or encoded command', 'Attackers hide what they run this way. If it was not your team, look at what it ran (Details) and use Kick out all of it.'],
    [/HAYABUSA|HUNT/, 'The event logs show an attack pattern', 'Open Details to see when, which account and which command.'],
    [/SCORED-WINRM/, 'The scorer\u2019s accounts lost WinRM access', 'Bulwark gives it back automatically. Look for what keeps removing it.'],
    [/SCORED-SERVICE/, 'A service you are scored on was stopped', 'Bulwark restarts it. If it keeps happening, something planted is stopping it.'],
    [/PASSWORD-SPRAY|BRUTE-FORCE/, 'Someone is guessing passwords', 'Change the passwords of the accounts they tried (then paste them into Quotient PCR).'],
    [/FIREWALL/, 'Someone turned off or changed the firewall', 'Bulwark turns it back on. Remove whatever keeps doing it.'],
    [/C2-|NEW-LISTENER|LATERAL|INJECTION|CRED-|DCSYNC|KERBEROAST|ASREP|ZEROLOGON/, 'Attack activity on the server', 'This usually means the Red Team is in: use Kick out all of it.'],
    [/ADMIN-NTLM|NEW-LOGON/, 'An admin account logged in in a way attackers do', 'If it was not your team, change that account’s password.'],
    [/PRIV-GROUP|ACCOUNT-CREATED|PERSIST-ACCOUNT/, 'Someone made a new account or a new admin', 'If your team did not do it, remove the admin rights (Bulwark does this every 5 minutes once admins are locked).'],
    [/ACCOUNT-DELETED/, 'A user account was deleted', 'Scoring accounts are put back automatically.'],
    [/TASK-|SERVICE-|WMI-|REGISTRY|IFEO|PERSIST/, 'Something was set up to run by itself', 'Malicious ones are switched off automatically. Check the rest.'],
    [/DEF-|MALWARE|ASR-|SYSMON/, 'Someone weakened the antivirus, or it caught something', 'Bulwark turns protection back on.'],
    [/LOG-CLEARED|AUDIT-POLICY/, 'Someone erased logs or turned logging off', 'Logging comes back automatically. Note it for your incident report.'],
    [/DIRECTORY-CHANGE/, 'Someone changed Active Directory or a Group Policy', 'If your team did not do it, look at the details.'],
    [/DNS/, 'DNS records were changed', 'The scored record is repaired automatically.'],
    [/TIME-CHANGED/, 'The server clock was changed', 'A wrong clock breaks logins for every other computer.'],
    [/EGRESS/, 'Someone removed the outbound block rules', 'They are put back automatically.']
  ];
  function plainAlert(rule) { for (var i = 0; i < PLAIN.length; i++) if (PLAIN[i][0].test(rule)) return { title: PLAIN[i][1], todo: PLAIN[i][2] }; return null; }
  var OURS = /^(DIRECTORY-CHANGE|FIREWALL-RULE-ADDED|FIREWALL-RULE-DELETED|REGISTRY-PERSISTENCE|DNS-RECORD-CHANGE|AUDIT-POLICY-CHANGED|PRIV-GROUP-ADD|PRIV-GROUP-NEW-MEMBER|ACCOUNT-CREATED|PASSWORD-RESET|SERVICE-INSTALLED|SERVICE-NEW|TASK-CREATED|TASK-NEW|DEF-CONFIG-TAMPER|DC-ACCOUNT-CHANGED|SYSMON-CONFIG|EGRESS-RULES-REMOVED)$/;
  function ourWindows() {
    // Only around what Bulwark did itself (30 s before it started to 5 min after), never for responses aimed at an account.
    return arr(S.data && S.data.journal).filter(function (e) { return /^(fix|auto|response|rotate|undo|sentinel|evict)$/.test(e.type) && e.outcome !== 'noop' && !(e.type === 'response' && /^(Closed|Logged off|Killed|Disabled|Blocked)/.test(e.title || '')); })
      .map(function (e) { var t = new Date(e.time).getTime(); return [t - 30000, t + 300000, JSON.stringify([e.title, e.message, e.undo, e.log])]; });
  }
  // Alerts from a member server (forwarded events, LOG-MEMBER-FORWARDING) carry that machine's name in a.host.
  function memberHost(a) { var dc = String((S.data && ((S.data.latest && S.data.latest.host) || S.data.host)) || ''); return a.host && dc && String(a.host).toUpperCase() !== dc.toUpperCase() ? String(a.host) : ''; }
  function madeByUs(a, wins) {
    if (memberHost(a)) return false;   // Bulwark never changes a member, so its own-change windows do not apply there
    if (!OURS.test(a.rule) || /^Made by Bulwark/.test(a.response || '')) return OURS.test(a.rule) && /^Made by Bulwark/.test(a.response || '');
    var t = new Date(a.time).getTime(), d = a.details || {};
    var who = /^(ACCOUNT-CREATED|PASSWORD-RESET|PRIV-GROUP-ADD|PRIV-GROUP-NEW-MEMBER|DC-ACCOUNT-CHANGED)$/.test(a.rule) ? [d.account, d.member].filter(Boolean).map(function (x) { return String(x).split(',')[0].replace(/^CN=/, '').split('\\').pop(); }) : null;
    return wins.some(function (w) { return t >= w[0] && t <= w[1] && (!who || who.some(function (n) { return n && w[2].indexOf(n) >= 0; })); });
  }
  var RECENT_MS = 3600000;   // the Red Team box is about NOW: older alerts are counted on one line, never listed
  function realAlert(a, wins) { return !a.acked && (a.severity === 'critical' || a.severity === 'high') && !/^Expected/.test(a.response || '') && !madeByUs(a, wins); }
  // The tab title uses the same rule as the dashboard (no Bulwark-made or expected alerts), so the two numbers agree.
  window.BW5 = { unseenAlerts: function () { var wins = ourWindows(); return alerts().filter(function (a) { return realAlert(a, wins); }).length; } };
  function olderAlerts() { var wins = ourWindows(), cut = Date.now() - RECENT_MS; return alerts().filter(function (a) { return realAlert(a, wins) && new Date(a.time).getTime() < cut; }).length; }
  function attackGroups() {
    var g = {}, wins = ourWindows(), cut = Date.now() - RECENT_MS;
    alerts().filter(function (a) { return realAlert(a, wins) && new Date(a.time).getTime() >= cut; }).forEach(function (a) {
      var p = plainAlert(a.rule) || { title: a.title, todo: 'Open the details on the Alerts page.' }, mh = memberHost(a);
      var key = mh ? p.title + ' on ' + mh : p.title;
      if (!g[key]) g[key] = { title: key, todo: p.todo, list: [], handled: true, accounts: {}, member: mh };
      g[key].list.push(a); if (!a.response) g[key].handled = false;
      // Account buttons act on domain accounts: a member's local account is changed on that machine, so none are offered.
      var acc = !mh && a.details && (a.details.account || a.details.user); if (acc) g[key].accounts[String(acc)] = 1;
    });
    return Object.keys(g).map(function (k) { var x = g[k]; x.last = x.list[x.list.length - 1]; return x; }).sort(function (a, b) { return new Date(b.last.time) - new Date(a.last.time); });
  }
  function loadLive() {
    if (preview || U.liveBusy || U.working || Date.now() - U.liveAt < 45000 || document.hidden || $('tab-simple').classList.contains('hidden')) return;
    U.liveBusy = true;
    B.api('live', {}).then(function (x) { U.live = x; U.liveAt = Date.now(); U.liveBusy = false; render(); }, function () { U.liveBusy = false; U.liveAt = Date.now(); });
  }
  function bareUser(u) { return String(u || '').split('\\').pop().split('@')[0]; }
  function accountButtons(user) {
    var u = bareUser(user); if (!u || /\$$/.test(u)) return '';
    return btn('Change ' + u + '’s password', 'data-s="acctpw" data-user="' + esc(u) + '"') + btn('Disable ' + u, 'data-s="disable" data-user="' + esc(u) + '"');
  }
  function watcherLine() {
    var w = watcher(); if (!w) return '';
    if (w.state === 'running') return ' The attack watcher checks every minute.';
    if (w.state === 'starting') return ' The attack watcher is starting: its first pass reads the existing event logs and takes a few minutes.';
    if (w.state === 'stalled') return ' <b>The attack watcher is stalled:</b> it is scheduled but last reported ' + esc(w.last) + ', so new attacks are not being noticed. Repair it with the "Lock the doors" setup step.';
    return ' <b>The attack watcher is ' + (w.state === 'disabled' ? 'turned off' : 'not installed') + ':</b> do the "Lock the doors" setup step.';
  }
  var lastGroups = [];
  function whoHtml() {
    var x = U.live, signs = arr(x && x.signs), open = lastGroups.filter(function (g) { return !g.handled; }), handled = lastGroups.filter(function (g) { return g.handled; });
    var items = signs.map(function (s) {
      var acts = s.kind === 'process' || s.kind === 'connection' ? btn('Stop it', 'data-s="kill" data-pid="' + esc(s.pid) + '" data-name="' + esc(s.what) + '"', 'dbtn-bad-o')
        : btn('End this session', 'data-s="logoff" data-kind="' + esc(s.sessionKind) + '" data-id="' + esc(s.id) + '" data-user="' + esc(s.user) + '"', 'dbtn-bad-o') + accountButtons(s.user);
      return '<li><div class="dw-what"><b>' + esc(s.what) + '</b> <span class="muted">' + esc(s.where || '') + '</span></div><div class="dw-why">' + esc(arr(s.why).join('; ')) + '</div><div class="dw-acts">' + (preview ? '' : acts) + '</div></li>';
    }).concat(open.map(function (g) {
      var accs = Object.keys(g.accounts);
      return '<li><div class="dw-what"><b>' + esc(g.title) + '</b>' + (g.list.length > 1 ? ' <span class="muted">x' + g.list.length + '</span>' : '') + ' <span class="muted">' + (g.last.title !== g.title ? esc(g.last.title) + ' · ' : '') + ago(g.last.time) + '</span></div><div class="dw-why">' + esc(g.todo) + '</div>' +
        '<div class="dw-acts">' + (preview ? '' : (accs.length === 1 ? accountButtons(accs[0]) : '') + btn('Details', 'data-s="details"') + btn('That was us', 'data-s="ack" data-g="' + lastGroups.indexOf(g) + '"')) + '</div></li>';
    }));
    var n = items.length, more = n > 6 ? n - 6 : 0; items = items.slice(0, 6);
    var old = olderAlerts();
    var known = x && x.known ? 'Recognised by what they do: ' + [x.known.scorerChecks ? x.known.scorerChecks + ' scoring check(s) running right now' : 'scoring checks come and go every round', arr(x.known.team).length ? 'your team: ' + arr(x.known.team).join(', ') : '', x.known.computers ? x.known.computers + ' computer account(s)' : ''].filter(Boolean).join(' · ') + '.'
      : (preview ? '' : 'Looking at who is on the server…');
    var hcount = handled.reduce(function (s, g) { return s + g.list.length; }, 0);
    return '<div class="dp-head"><h2>Signs of the Red Team</h2><span class="pill' + (n ? ' pill-bad' : '') + '">' + (n ? n + ' to deal with' : 'none') + '</span><span class="grow"></span>' +
      (n && !preview ? btn('Kick out all of it', 'data-s="evict"', 'dbtn-bad') : '') + '</div>' +
      (n ? '<ul class="dw">' + items.join('') + '</ul>' + (more ? '<p class="dp-note">' + more + ' more: ' + btn('see them all in Alerts', 'data-s="details"', 'link') + '</p>' : '') : '<p class="dp-calm">Nothing on the server is acting like an attacker.' + watcherLine() + '</p>') +
      '<p class="dp-note">' + esc(known) + ' Bulwark judges by actions, not by address or account: the scorer and the Red Team can share both.</p>' +
      (old ? '<p class="dp-note">' + old + ' older alert(s) (over an hour ago) nobody has looked at. ' + btn('Look at them', 'data-s="details"', 'link') + (preview ? '' : ' ' + btn('Mark all as seen', 'data-s="ackold"', 'link')) + '</p>' : '') +
      (hcount ? '<div class="dp-foot"><span class="grow">Bulwark fixed ' + hcount + ' thing(s) by itself.</span>' + btn(U.showHandled ? 'Hide' : 'What?', 'data-s="showhandled"') + (preview ? '' : btn('Clear', 'data-s="ackhandled"')) + '</div>' +
        (U.showHandled ? '<ul class="dp-handled">' + handled.map(function (g) { return '<li>' + esc(g.title) + ': ' + esc(g.last.response || '') + ' (' + ago(g.last.time) + ')</li>'; }).join('') + '</ul>' : '') : '');
  }

  // ------------------------------------------------------------ to fix: most critical first, each with what / after / why
  var TM = null, tmAt = 0, DS = null;
  function loadTestimo() {
    if (Date.now() - tmAt < 30000) return;
    tmAt = Date.now();
    B.api('testimo', { op: 'results' }).then(function (x) { TM = x; render(); }).catch(function () { });
    B.api('deepscan', { op: 'results' }).then(function (x) { DS = x; render(); }).catch(function () { });
  }
  var SEVR = { critical: 0, high: 1, medium: 2, low: 3 }, SEVL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
  var RISK = { none: 'safe', low: 'safe', medium: 'watch', high: 'read' };
  function firstSentence(t) { t = String(t || ''); var m = t.match(/^.*?[.!?](\s|$)/); return (m ? m[0] : t).trim(); }
  function todoItems() {
    var out = [];
    arr(S.data && S.data.catalog).forEach(function (c) {
      var r = S.res[c.id];
      if (!r || (r.status !== 'fail' && r.status !== 'warn') || /^DRIFT-|^TESTIMO-/.test(c.id)) return;
      var sev = r.status === 'warn' && SEVR[c.severity] < 2 ? 'medium' : c.severity;
      out.push({ key: 'b:' + c.id, src: 'Bulwark check', id: c.id, sev: sev, pri: r.priority || 0, title: (r.summary && r.summary.length >= 40 ? r.summary : c.title), why: firstSentence(c.description),
        now: (r.summary && r.summary.length < 40 ? [r.summary] : []).concat(arr(r.items).slice(0, 6)), after: c.title, bad: c.description, steps: c.canFix && !c.irreversible ? [] : String(c.manual || '').split(/\r?\n/).filter(function (l) { return l.trim(); }),
        fix: !!(c.canFix && !c.irreversible), fixLabel: c.fixLabel, risk: RISK[c.scoring] || 'watch' });
    });
    arr(TM && TM.results).forEach(function (t) {
      if (t.status !== 'fail') return;
      var linked = arr(t.bulwark).filter(function (id) { return S.cat[id]; });
      if (linked.some(function (id) { var r = S.res[id]; return r && (r.status === 'fail' || r.status === 'warn'); })) return;
      out.push({ key: 't:' + t.test + (t.target || ''), src: 'Testimo', id: linked[0] || null, sev: t.severity || 'medium', pri: 0, title: t.test, why: (t.source || '') + (t.category ? ' (' + t.category + ')' : ''),
        now: [(t.target ? t.target + ': ' : '') + (t.detail || 'failed')], after: 'Testimo reports this test as passed.', bad: t.description || '', steps: ['Open Testimo in the menu for this test’s full detail.'], fix: false, risk: 'watch', tool: 'testimo' });
    });
    // Deep-scan findings, grouped so one tool cannot bury the list: every "New files" finding becomes ONE item broken down by
    // folder (the lab run listed 177 files of a module Bulwark itself installs for Testimo), and a finding a tool repeats
    // (Trawler: 35 x the same GPO extension review) becomes one item with a count. Nothing is dropped: Details lists the
    // folders/examples and the Deep scans page keeps every row.
    var groups = {}, order = [];
    arr(DS && DS.findings).forEach(function (f) {
      if (f.kind === 'activity') return;
      var linked = arr(f.bulwark).filter(function (id) { return S.cat[id]; });
      if (linked.some(function (id) { var r = S.res[id]; return r && (r.status === 'fail' || r.status === 'warn'); })) return;
      if (linked.length && linked.every(function (id) { return st(id) === 'pass'; }) && f.tool === 'PingCastle') return;
      var gk = f.tool + '|' + (f.kind === 'newfile' ? 'newfile' : f.title);
      if (!groups[gk]) { groups[gk] = { list: [], linked: linked }; order.push(gk); }
      groups[gk].list.push(f);
    });
    var BW_MODULES = /\\Modules\\(Testimo|PSWriteHTML|PSEventViewer|PSSharedGoods|ADEssentials|GPOZaurr|PSWriteColor)\\/i;
    var worst = function (list) { return list.map(function (f) { return f.severity || 'medium'; }).sort(function (a, b) { return (SEVR[a] === undefined ? 2 : SEVR[a]) - (SEVR[b] === undefined ? 2 : SEVR[b]); })[0]; };
    order.forEach(function (gk) {
      var g = groups[gk], f = g.list[0], n = g.list.length;
      if (n === 1) {
        out.push({ key: 'd:' + f.tool + f.title, src: f.tool + ' (deep scan)', id: g.linked[0] || null, sev: f.severity || 'medium', pri: f.kind === 'attackpath' ? 5 : 0, title: f.title, why: firstSentence(f.detail),
          now: [f.detail || ''], after: f.tool + ' no longer reports it the next time the deep scan runs.', bad: f.why || f.detail || '', steps: f.fix ? [f.fix] : [], fix: false, risk: 'watch', tool: 'deep' });
        return;
      }
      if (f.kind === 'newfile') {
        var byDir = {}, ours = 0;
        g.list.forEach(function (x) { var p = String(x.id || x.detail || '').split(' | ')[0]; if (BW_MODULES.test(p)) ours++; var d = p.replace(/\\[^\\]*$/, '\\').replace(/^(([A-Za-z]:\\)?(?:[^\\]+\\){0,4}).*$/, '$1'); byDir[d] = (byDir[d] || 0) + 1; });
        var dirs = Object.keys(byDir).sort(function (a, b) { return byDir[b] - byDir[a]; });
        out.push({ key: 'd:' + gk, src: f.tool + ' (deep scan)', id: g.linked[0] || null, sev: worst(g.list), pri: 0, title: n + ' new programs or scripts on C: since drop flag' + (ours ? ' (' + ours + ' from modules Bulwark installed for Testimo)' : ''),
          why: 'Red Teams drop their tools as new files. Look first at folders your team did not put anything in.',
          now: dirs.slice(0, 8).map(function (d) { return byDir[d] + ' in ' + d + (BW_MODULES.test(d) ? ' (installed by Bulwark for Testimo: expected)' : ''); }).concat(dirs.length > 8 ? ['…and ' + (dirs.length - 8) + ' more folder(s): see Deep scans'] : []),
          after: 'Every new file is either yours or removed.', bad: 'Files appearing after drop flag that your team did not put there are usually Red Team tools or implants.',
          steps: ['Open Deep scans in the menu for every file with its path and time.', 'For anything you did not put there: hash it, keep a copy as evidence, then delete or quarantine it.'], fix: false, risk: 'watch', tool: 'deep' });
        return;
      }
      out.push({ key: 'd:' + gk, src: f.tool + ' (deep scan)', id: g.linked[0] || null, sev: worst(g.list), pri: f.kind === 'attackpath' ? 5 : 0, title: n + ' × ' + f.title, why: firstSentence(f.detail),
        now: g.list.slice(0, 6).map(function (x) { return x.detail || x.id || ''; }).concat(n > 6 ? ['…and ' + (n - 6) + ' more: see Deep scans'] : []),
        after: f.tool + ' no longer reports it the next time the deep scan runs.', bad: f.why || f.detail || '', steps: f.fix ? [f.fix] : [], fix: false, risk: 'watch', tool: 'deep' });
    });
    return out.sort(function (a, b) { return ((SEVR[a.sev] === undefined ? 2 : SEVR[a.sev]) - (SEVR[b.sev] === undefined ? 2 : SEVR[b.sev])) || (b.pri - a.pri); });
  }
  var PW_IDS = /^(ID-DEFAULT-PASSWORDS|ID-WEAK-PASSWORDS|ID-PASSWORD-IN-DESCRIPTION|ID-PASSWD-NOTREQD)$/;
  function pwUsers(id) { return arr(S.res[id] && S.res[id].items).map(function (t) { var m = /^([A-Za-z0-9._$-]+):\s/.exec(t); return m && !/\$$/.test(m[1]) ? m[1] : null; }).filter(Boolean); }
  function mainButton(x) {
    if (preview) return '';
    if (x.id && PW_IDS.test(x.id) && pwUsers(x.id).length) return btn('Change ' + pwUsers(x.id).length + ' password' + (pwUsers(x.id).length > 1 ? 's' : ''), 'data-s="fixpw" data-id="' + esc(x.id) + '"', 'dbtn-main');
    if (x.id && /^(ID-ADMIN-LOCK|ID-PRIV-GROUPS)$/.test(x.id)) return btn('Remove extra admins', 'data-s="fixadmins"', 'dbtn-main');
    if (x.fix) return btn('Fix', 'data-s="fixone" data-id="' + esc(x.id) + '"', 'dbtn-main');
    return '';
  }
  function todoHtml() {
    if (!S.data || !S.data.latest) return '<div class="dp-head"><h2>To fix</h2></div><p class="dp-calm">Nothing checked yet: do "Check the whole server" in the setup strip.</p>';
    var items = todoItems();
    if (!items.length) return '<div class="dp-head"><h2>To fix</h2><span class="pill">0</span></div><p class="dp-calm">Every check passes. Check again every 20-30 minutes.</p>';
    var safe = items.filter(function (x) { return x.fix && x.risk === 'safe'; });
    var shown = U.showAll ? items : items.slice(0, 5);
    return '<div class="dp-head"><h2>To fix</h2><span class="pill">' + items.length + '</span><span class="muted">Critical first, then High, then Medium</span><span class="grow"></span>' +
      (safe.length && !preview ? btn('Fix the ' + safe.length + ' safe one' + (safe.length > 1 ? 's' : ''), 'data-s="fixsafe"', 'dbtn-main') : '') + '</div><ul class="dr-list">' +
      shown.map(function (x) {
        var open = U.open === x.key;
        var tag = x.risk === 'safe' ? '<span class="tag">Safe for scoring</span>' : x.risk === 'read' ? '<span class="tag tag-read">Read first: can affect scoring</span>' : '';
        var det = !open ? '' : '<div class="dr-det"><div class="dr-who">' + (x.fix ? 'Bulwark can fix this itself: press ' + esc(x.fixLabel && x.fixLabel.length < 40 ? 'Fix (' + x.fixLabel + ')' : 'Fix') + '. It checks scoring before and after and undoes the change if scoring breaks.'
          : mainButton(x) ? 'Bulwark can do this for you with the button on the right.' : 'Bulwark can’t fix this one by itself.' + (x.steps.length ? ' Do it by hand:' : '')) + '</div>' +
          '<div class="dr-ba"><div><em>RIGHT NOW</em>' + (x.now.length ? '<ul>' + x.now.map(function (l) { return '<li>' + esc(l) + '</li>'; }).join('') + '</ul>' : esc(x.title)) + '</div><div><em>AFTER THE FIX</em>' + esc(x.after) + '</div></div>' +
          (!x.fix && x.steps.length ? '<ol class="dr-steps">' + x.steps.map(function (l) { return '<li>' + esc(l.replace(/^\s*\d+[.)]\s*/, '')) + '</li>'; }).join('') + '</ol>' : '') +
          (x.bad ? '<div><b>Why it’s bad:</b> ' + esc(x.bad) + '</div>' : '') +
          '<div class="muted dr-src">Found by ' + esc(x.src) + (x.id ? ' · ' + btn('Everything about it', 'data-s="how" data-id="' + esc(x.id) + '"', 'link') : x.tool ? ' · ' + btn('Open ' + (x.tool === 'deep' ? 'Deep scan' : 'Testimo'), 'data-s="' + (x.tool === 'deep' ? 'deep' : 'tm') + '"', 'link') : '') + '</div></div>';
        return '<li class="dr"><div class="dr-row"><span class="sev sev-' + esc(x.sev) + '">' + esc(SEVL[x.sev] || x.sev) + '</span><div class="dr-main"><div class="dr-title">' + esc(x.title) + '</div><div class="dr-why">' + esc(x.why) + ' ' + tag + '</div></div>' +
          mainButton(x) + btn(open ? 'Hide' : 'Details', 'data-s="open" data-k="' + esc(x.key) + '" aria-expanded="' + open + '"') + '</div>' + det + '</li>';
      }).join('') + '</ul>' + (items.length > 5 ? btn(U.showAll ? 'Show only the top 5' : 'Show all ' + items.length, 'data-s="all"') : '');
  }

  // ------------------------------------------------------------ protections + deep scan (bottom line)
  function footHtml() {
    var w = watcher();
    // Before the first full check these have no result: say so in gray instead of a red OFF (Defender was on).
    var NC = 'not checked yet', nc = function (id) { return st(id) === null; };
    var g = [
      ['Firewall', nc('FW-PROFILES') || (st('FW-PROFILES') === 'pass' && st('FW-TAMPER-PERSISTENCE') !== 'fail'), nc('FW-PROFILES') ? NC : st('GPO-BULWARK-DC') === 'pass' ? 'on, locked' : st('FW-PROFILES') === 'pass' ? 'on' : 'OFF'],
      ['Antivirus', nc('AV-DEFENDER-ON') || (st('AV-DEFENDER-ON') === 'pass' && st('AV-EXCLUSIONS') !== 'fail'), nc('AV-DEFENDER-ON') ? NC : st('AV-DEFENDER-ON') === 'pass' ? 'on' : 'OFF'],
      ['Attack watcher', !!(w && (w.state === 'running' || w.state === 'starting')), !w ? 'OFF' : w.state === 'running' || w.state === 'starting' ? w.state : w.state === 'disabled' ? 'OFF' : w.state.toUpperCase()],
      ['Admin groups', nc('ID-ADMIN-LOCK') || st('ID-ADMIN-LOCK') === 'pass', nc('ID-ADMIN-LOCK') ? NC : st('ID-ADMIN-LOCK') === 'pass' ? 'locked' : 'not locked']
    ];
    var s = DS && DS.status, deep = '';
    if (s) {
      var inst = arr(s.tools).filter(function (t) { return t.installed; }), last = arr(s.tools).map(function (t) { return t.lastRun; }).filter(Boolean).sort().pop();
      var found = todoItems().filter(function (x) { return x.tool === 'deep'; }).length;   // as grouped in To fix
      var title = function (n) { var t = arr(s.tools).filter(function (x) { return x.name === n; })[0]; return t && t.title || n; };
      deep = s.state === 'running' ? '<span>Deep scan: <b>running ' + esc(title(s.current)) + '</b>' + (arr(s.queued).length ? ' (' + arr(s.queued).length + ' more queued)' : '') + '</span>'
        : !inst.length ? '<span>Deep scan: not installed</span>' + (preview ? '' : btn('Install (needs internet)', 'data-s="deepinstall"'))
        : '<span>Deep scan: ' + (last ? ago(last) + (found ? ', <b>' + found + ' finding(s) in To fix</b>' : ', nothing found') : 'not run') + '</span>' + (preview ? '' : btn('Run (10-20 min)', 'data-s="deeprun"'));
      // Hayabusa is the scheduled log hunt Sentinel runs by itself; it silently does nothing until the tool is installed.
      var hy = arr(s.tools).filter(function (x) { return x.name === 'hayabusa'; })[0], every = (sentinel() && sentinel().config && sentinel().config.hayabusaMinutes) || 45;
      deep += hy && hy.installed ? '<span>Log hunt: every ' + every + ' min, ' + (hy.lastRun ? 'last ' + ago(hy.lastRun) : 'first run soon') + '</span>'
        : '<span>Log hunt: <b class="bad">off</b> (tools not installed: Lock the doors installs them)</span>';
    }
    return g.map(function (x) { return '<span>' + esc(x[0]) + ': <b class="' + (x[1] ? '' : 'bad') + '">' + esc(x[2]) + '</b></span>'; }).join('') + '<span class="grow"></span>' + deep +
      '<span>Full check ' + ago(S.data && S.data.latest && S.data.latest.time) + '</span>' + (preview ? '' : btn('Check everything again', 'data-s="rescan"'));
  }

  // ------------------------------------------------------------ render + events
  function render() {
    if (!$('tab-simple') || !S.data) return;
    preview = isPreview();
    var list = steps(), ts = tiles();
    lastGroups = attackGroups();
    var keep = $('sAdminName') ? $('sAdminName').value : '';
    $('sSetup').innerHTML = noticesHtml() + setupHtml(list);
    if (keep && $('sAdminName')) $('sAdminName').value = keep;
    $('sHead').innerHTML = headHtml(ts);
    $('sSvc').innerHTML = svcHtml(ts);
    $('sSvc').classList.toggle('dsvc-4', ts.length === 4);
    var who = $('sWho'); who.innerHTML = whoHtml(); who.classList.toggle('dp-bad', !!who.querySelector('.dw'));
    $('sTodo').innerHTML = todoHtml();
    $('sFoot').innerHTML = footHtml();
    $('sClock').textContent = since() ? 'Competition clock ' + ago(S.data.session.start).replace(' ago', '') : '';
    loadTestimo(); loadLive();
    if (!U.admins && !preview) { U.admins = {}; B.api('admins', {}).then(function (x) { U.admins = x; render(); }).catch(function () { }); }
  }
  window.BWSimple = function () { try { if (document.activeElement && document.activeElement.id === 'sAdminName') return; render(); } catch (e) { if (window.console) console.error(e); } };

  function fixPasswords(id) {
    var want = pwUsers(id);
    return B.api('rotate-preview', {}).then(function (list) {
      var pol = {}; arr(list).forEach(function (u) { pol[u.user.toLowerCase()] = u; });
      var users = want.filter(function (u) { var p = pol[u.toLowerCase()]; return p && !p.blocked; });
      var skip = want.filter(function (u) { var p = pol[u.toLowerCase()]; return !p || p.blocked; });
      if (!users.length) { U.err = 'None of these can be changed from here: ' + skip.join(', ') + '. See Passwords & admins in the menu.'; render(); return; }
      var special = users.filter(function (u) { return pol[u.toLowerCase()].explicit; });
      return rotate(users, special, users.join(', ') + (special.length ? '\n\nHeads up: ' + special.map(function (u) { return u + ' (' + pol[u.toLowerCase()].note + ')'; }).join('\n') : '') + (skip.length ? '\n\nNot changed (your own login or not allowed): ' + skip.join(', ') : '')).then(function () { return B.api('scan', { ids: [id] }); }).then(reload);
    });
  }
  function rotate(users, ack, body) {
    return B.ask('Change ' + users.length + ' password' + (users.length > 1 ? 's' : '') + '?', body + '\n\nThe new passwords appear at the top: paste them into Quotient > PCR.', 'Change', true).then(function (yes) {
      if (!yes) return;
      return work('Changing passwords…', function () { return B.api('rotate', { users: users, acknowledge: ack, length: 16 }); }).then(function (r) {
        U.lastCsv = r.csv || null; U.err = arr(r.failed).concat(arr(r.excluded)).length ? 'Not changed: ' + arr(r.failed).concat(arr(r.excluded)).join('; ') : null;
        window.scrollTo(0, 0); render();
      });
    });
  }
  function respond(b, text) { return work(text, function () { return B.api('respond', b); }).then(function (e) { B.toast(e.title + ' (in the change journal)'); U.liveAt = 0; return reload(); }, function (e) { U.err = e.message; render(); }); }

  $('tab-simple').addEventListener('click', function (ev) {
    var b = ev.target.closest && ev.target.closest('[data-s]'); if (!b) return;
    var k = b.getAttribute('data-s'), i = +b.getAttribute('data-i');
    if (k === 'step') { var s = steps()[i]; if (s && s.run) { var r = s.run(); if (r && r.then) r.then(render, render); } }
    if (k === 'skip') { var sk = steps()[i]; if (sk) { store.set('bw-skip-' + sk.id + '-' + since(), true); render(); } }
    if (k === 'steps') { U.showSteps = !U.showSteps; render(); }
    if (k === 'pwok') { U.lastPw = null; render(); }
    if (k === 'errok') { U.err = null; render(); }
    if (k === 'infook') { U.info = null; render(); }
    if (k === 'copy') { var ta = $('sCsv'); ta.select(); try { document.execCommand('copy'); B.toast('Copied. Now paste it into Quotient > PCR.'); } catch (e) { B.toast('Select the text and press Ctrl+C.'); } }
    if (k === 'pcrdone') { store.set('bw-pcr-done-' + since(), true); U.lastCsv = null; render(); }
    if (k === 'rescan') { work('Checking everything (about a minute)…', function () { return B.api('scan', {}); }).then(reload); }
    if (k === 'fixsvc') { window.BW3.runFixes(b.getAttribute('data-ids').split(','), 'Fixing scoring', { log: $('sLog'), stay: true }).then(reload); }
    if (k === 'fixone') { window.BW3.runFixes([b.getAttribute('data-id')], 'Fixing', { log: $('sLog'), stay: true }).then(reload); }
    if (k === 'fixsafe') { window.BW3.runFixes(todoItems().filter(function (x) { return x.fix && x.risk === 'safe'; }).map(function (x) { return x.id; }), 'Fixing', { log: $('sLog'), stay: true }).then(reload); }
    if (k === 'fixpw') { var fp = fixPasswords(b.getAttribute('data-id')); if (fp && fp.then) fp.then(render, function (e) { U.err = e.message; render(); }); }
    if (k === 'fixadmins') { var sa = steps().filter(function (x) { return x.id === 'admins'; })[0]; if (sa) { var ra = sa.run(); if (ra && ra.then) ra.then(render, render); } }
    if (k === 'open') { var kk = b.getAttribute('data-k'); U.open = U.open === kk ? null : kk; render(); }
    if (k === 'all') { U.showAll = !U.showAll; render(); }
    if (k === 'how') { B.openDrawer(b.getAttribute('data-id')); }
    if (k === 'tm') { B.goTab('testimo'); }
    if (k === 'deep') { B.goTab('deep'); }
    if (k === 'details') { B.goTab('alerts'); }
    if (k === 'evict') { if (window.BW4) window.BW4.openWithPlan(); else B.goTab('evict'); }
    if (k === 'deeprun') { B.api('deepscan', { op: 'run' }).then(function (x) { DS = DS || {}; DS.status = x; tmAt = 0; render(); B.toast(arr(x && x.queued).length ? 'Deep scan queued: it starts when the scan already running finishes.' : 'Deep scan started. Results show up in To fix as each tool finishes.'); }, function (e) { U.err = e.message; render(); }); }
    if (k === 'deepinstall') { work('Downloading and verifying the tools (about 140 MB)…', function () { return B.api('deepscan', { op: 'install' }); }).then(function (r) { var bad = arr(r).filter(function (x) { return !x.ok; }); U.err = bad.length ? 'Some tools failed: ' + bad.map(function (x) { return x.name + ' (' + x.error + ')'; }).join('; ') : null; tmAt = 0; render(); }); }
    if (k === 'showhandled') { U.showHandled = !U.showHandled; render(); }
    if (k === 'ack') { var g = lastGroups[+b.getAttribute('data-g')]; if (g) B.api('ack', { ids: g.list.map(function (a) { return a.id; }) }).then(function () { return window.BW2.loadAlerts(true); }).then(render); }
    if (k === 'ackold') { var wins0 = ourWindows(), cut0 = Date.now() - RECENT_MS, ids0 = alerts().filter(function (a) { return realAlert(a, wins0) && new Date(a.time).getTime() < cut0; }).map(function (a) { return a.id; }); if (ids0.length) B.api('ack', { ids: ids0 }).then(function () { return window.BW2.loadAlerts(true); }).then(render); }
    if (k === 'ackhandled') { var hid = []; lastGroups.forEach(function (gg) { if (gg.handled) gg.list.forEach(function (a) { hid.push(a.id); }); }); if (hid.length) B.api('ack', { ids: hid }).then(function () { return window.BW2.loadAlerts(true); }).then(render); }
    if (k === 'kill') { var pid = +b.getAttribute('data-pid'); B.ask('Stop ' + b.getAttribute('data-name') + '?', 'A stopped program cannot be brought back. Its command line is saved in the change journal for your incident report.', 'Stop it', true).then(function (y) { if (y) respond({ op: 'kill', pid: pid }, 'Stopping it…'); }); }
    if (k === 'logoff') { respond({ op: 'logoff', kind: b.getAttribute('data-kind'), id: b.getAttribute('data-id'), user: b.getAttribute('data-user') }, 'Ending the session…'); }
    if (k === 'disable') { var du = b.getAttribute('data-user'); B.ask('Disable ' + du + '?', 'The account can no longer log in. Bulwark refuses if the scorer may use it; then change its password instead.\n\nUndo: Change log & undo in the menu.', 'Disable', true).then(function (y) { if (y) respond({ op: 'disable', user: du, reason: 'Red Team activity (dashboard)' }, 'Disabling ' + du + '…'); }); }
    if (k === 'acctpw') { var au = b.getAttribute('data-user'); rotate([au], [au], au + ' gets a new random password, so whoever used the old one is locked out. If the scorer uses this account, it keeps working once the new password is on Quotient PCR.').then(reload, function (e) { U.err = e.message; render(); }); }
  });

  document.body.classList.add('simple');
  B.goTab('simple');
  setInterval(function () { if (!document.hidden) { B.runProbes(true); } }, 60000);
  setInterval(window.BWSimple, 10000);
})();
