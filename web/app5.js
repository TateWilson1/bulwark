// Simple view: one screen, plain words, one big button at a time. The expert console is one click away.
(function () {
  'use strict';
  var B = window.BW; if (!B) return;
  var $ = function (id) { return document.getElementById(id); };
  var esc = B.esc, arr = B.arr, S = B.S;
  var store = { get: function (k) { try { return JSON.parse(localStorage.getItem(k) || 'null'); } catch (e) { return null; } }, set: function (k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { } } };
  var preview = false; function isPreview() { return document.body.getAttribute('data-preview') === '1'; }
  var U = { admins: null, lastPw: null, lastCsv: null, working: false, err: null, showAll: false, showHandled: false };

  function st(id) { var r = S.res[id]; return r ? r.status : null; }
  function ago(t) { if (!t) return 'never'; var s = (Date.now() - new Date(t).getTime()) / 1000; if (s < 90) return 'just now'; if (s < 5400) return Math.round(s / 60) + ' min ago'; return Math.round(s / 3600) + ' h ago'; }
  function since() { var x = S.data && S.data.session && S.data.session.start; return x ? new Date(x).getTime() : 0; }
  function journalSince(type, re) { return arr(S.data && S.data.journal).some(function (e) { return e.type === type && new Date(e.time).getTime() >= since() && (!re || re.test((e.title || '') + ' ' + (e.message || ''))); }); }
  function alerts() { return window.BW2 ? window.BW2.alerts() : []; }
  function sentinel() { return window.BW2 ? window.BW2.sentinel() : null; }
  function work(text, fn) { U.working = true; render(); return B.run(text, fn).then(function (x) { U.working = false; return x; }, function (e) { U.working = false; render(); throw e; }); }
  function reload() { return B.load().then(function () { if (window.BW2) window.BW2.loadAlerts(true); B.runProbes(true); }); }

  // ------------------------------------------------------------ mode switch
  function setMode(m) {
    store.set('bw-mode', m);
    document.body.classList.toggle('simple', m === 'simple');
    $('btnMode').textContent = m === 'simple' ? 'Expert view' : 'Simple view';
    B.goTab(m === 'simple' ? 'simple' : 'home');
  }
  $('btnMode').onclick = function () { setMode(document.body.classList.contains('simple') ? 'expert' : 'simple'); };

  // ------------------------------------------------------------ the big light
  var PLAIN_PROBE = [[/^dns-/, 'DNS lookups'], [/^fw-icmp/, 'Ping'], [/^fw-/, 'The firewall lets the scorer in'], [/^winrm-/, 'WinRM (remote PowerShell)'], [/^acct-/, 'A scoring account'], [/^(svc|core)-/, 'A Windows service the scorer needs']];
  function plainProbe(p) { for (var i = 0; i < PLAIN_PROBE.length; i++) if (PLAIN_PROBE[i][0].test(p.id)) return PLAIN_PROBE[i][1] + ' (' + p.name + ')'; return p.name; }
  function light() {
    var p = S.probes, q = S.quotient;
    if (!p) return '<div class="sl sl-unk"><div class="sl-icon">…</div><div><div class="sl-title">Checking if you are scoring…</div></div></div>';
    var bad = arr(p.probes).filter(function (x) { return !x.ok; });
    var qline = q && q.connected && !q.error ? '<div class="sl-sub">Scoreboard round ' + q.round + ': ' + arr(q.services).filter(function (s) { return s.up; }).length + ' of ' + arr(q.services).length + ' services up.</div>' : '';
    if (!bad.length) return '<div class="sl sl-ok"><div class="sl-icon">&#10004;</div><div><div class="sl-title">You are scoring</div><div class="sl-sub">DNS, WinRM and ping all work from outside. Checked ' + ago(p.time) + '.</div>' + qline + '</div></div>';
    return '<div class="sl sl-bad"><div class="sl-icon">&#10006;</div><div style="flex:1"><div class="sl-title">Scoring is broken: you are losing points</div><ul class="sl-list">' + bad.slice(0, 4).map(function (x) { return '<li>' + esc(plainProbe(x)) + ' <span class="muted">' + esc(x.detail) + '</span></li>'; }).join('') + '</ul>' + qline + '</div>' +
      (preview ? '' : '<button class="big danger-fill" data-s="fixscoring">Fix it now</button>') + '</div>';
  }
  function fixScoring() {
    var bad = arr(S.probes && S.probes.probes).filter(function (x) { return !x.ok; });
    var ids = []; bad.forEach(function (x) { var id = window.BW3.probeCheck(x.id); if (ids.indexOf(id) < 0 && S.cat[id] && S.cat[id].canFix) ids.push(id); });
    if (!ids.length) return B.toast('This needs a person: open Expert view > Scoring.');
    window.BW3.runFixes(ids, 'Fixing scoring', { log: $('sLog'), stay: true }).then(reload);
  }

  // ------------------------------------------------------------ every scored service, and every way it can go down
  var SVC_WAYS = [[/^svc-/, 'The Windows service is running'], [/^dns-/, 'The record answers correctly'], [/^fw-icmp/, 'The firewall lets ping in'], [/^fw-/, 'The firewall lets the scorer reach the port'],
    [/^winrm-identify/, 'WinRM answers'], [/^winrm-endpoint/, 'The scorer is allowed to use WinRM'], [/^acct-/, 'The scoring account can log in'], [/^core-/, 'A domain service is running']];
  function wayText(p) { for (var i = 0; i < SVC_WAYS.length; i++) if (SVC_WAYS[i][0].test(p.id)) return SVC_WAYS[i][1]; return p.name; }
  function qFor(name) {
    var q = S.quotient; if (!q || !q.connected || q.error) return null;
    var n = String(name || '').toLowerCase().replace(/^ad-/, ''), alt = n === 'icmp' ? 'ping' : n === 'ping' ? 'icmp' : n;
    return arr(q.services).filter(function (s) { var x = String(s.name || '').toLowerCase(); return x.indexOf(n) >= 0 || x.indexOf(alt) >= 0; })[0] || null;
  }
  function services() {
    var p = S.probes; if (!p) return '';
    var by = {}, order = [];
    arr(p.probes).forEach(function (x) { var k = x.service || 'Other'; if (!by[k]) { by[k] = []; order.push(k); } by[k].push(x); });
    return '<div class="svcgrid">' + order.map(function (k) {
      var list = by[k], bad = list.filter(function (x) { return !x.ok; }), q = qFor(k);
      var ok = !bad.length && (!q || q.up);
      var fixIds = []; bad.forEach(function (x) { var id = window.BW3 ? window.BW3.probeCheck(x.id) : null; if (id && S.cat[id] && S.cat[id].canFix && fixIds.indexOf(id) < 0) fixIds.push(id); });
      return '<details class="svc ' + (ok ? 'svc-ok' : 'svc-bad') + '"' + (ok ? '' : ' open') + '><summary><span class="svc-dot">' + (ok ? '&#10004;' : '&#10006;') + '</span> <b>' + esc(k) + '</b> ' +
        (q ? '<span class="muted">scoreboard: ' + (q.up ? 'up' : '<b class="bad">DOWN</b>') + '</span> ' : '') +
        '<span class="muted">' + (bad.length ? bad.length + ' of ' + list.length + ' checks failing' : 'all ' + list.length + ' checks pass') + '</span></summary><ul class="svc-ways">' +
        list.map(function (x) { return '<li class="' + (x.ok ? 'ok' : 'bad') + '">' + (x.ok ? '&#10004; ' : '&#10006; ') + esc(wayText(x)) + ' <span class="muted">' + esc(x.name) + (x.ok ? '' : ': ' + esc(x.detail)) + '</span></li>'; }).join('') + '</ul>' +
        (!bad.length || preview ? '' : fixIds.length ? '<button class="primary" data-s="fixsvc" data-ids="' + esc(fixIds.join(',')) + '">Fix ' + esc(k) + '</button>' : '<button data-s="how" data-id="' + esc(window.BW3 ? window.BW3.probeCheck(bad[0].id) : '') + '">Show me how</button>') + '</details>';
    }).join('') + '</div>';
  }

  // ------------------------------------------------------------ guards (small status chips under the light)
  function guards() {
    var sn = sentinel();
    var g = [
      ['Firewall', st('FW-PROFILES') === 'pass' && st('FW-TAMPER-PERSISTENCE') !== 'fail', st('GPO-BULWARK-DC') === 'pass' ? 'locked' : st('FW-PROFILES') === 'pass' ? 'on' : 'off'],
      ['Antivirus', st('AV-DEFENDER-ON') === 'pass' && st('AV-EXCLUSIONS') !== 'fail', st('AV-DEFENDER-ON') === 'pass' ? 'on' : 'off'],
      ['Attack watcher', !!(sn && sn.healthy), sn && sn.healthy ? 'watching' : 'off'],
      ['Admins', st('ID-ADMIN-LOCK') === 'pass', st('ID-ADMIN-LOCK') === 'pass' ? 'locked' : 'not locked']
    ];
    return '<div class="sg">' + g.map(function (x) { return '<div class="sg-chip ' + (x[1] ? 'ok' : 'bad') + '"><span>' + (x[1] ? '&#10004;' : '&#10006;') + '</span> ' + esc(x[0]) + ': <b>' + esc(x[2]) + '</b></div>'; }).join('') + '</div>';
  }

  // ------------------------------------------------------------ guided steps
  function steps() {
    var d = S.data || {};
    var start = since();
    var scanned = d.latest && new Date(d.latest.time).getTime() >= start && /drop flag/i.test((d.session || {}).note || '');
    var p0 = arr(d.catalog).filter(function (c) { return c.phase === 0; });
    var lockIds = window.BW3 ? window.BW3.LOCK_STEPS : [];
    var safe = window.BW3 ? window.BW3.safeFixes() : [];
    return [
      { id: 'clock', title: 'Start the competition clock', why: 'Press this the moment the competition starts. Bulwark then knows that any password set before now is one the Red Team already has.', btn: 'Start the clock', done: /drop flag/i.test((d.session || {}).note || ''),
        run: function () { return work('Starting the clock…', function () { return B.api('session', {}); }).then(reload); } },
      { id: 'scan', title: 'Check the whole server', why: 'Bulwark looks at about 110 things the Red Team abuses. Takes about a minute. Nothing is changed.', btn: 'Check now', done: !!scanned,
        run: function () { return work('Checking everything (about a minute)…', function () { return B.api('scan', {}); }).then(reload); } },
      { id: 'scoring', title: 'Make sure you are scoring', why: 'DNS, WinRM and ping must work for the scorer. Bulwark fixes anything that is broken and checks again.', btn: 'Fix scoring problems', done: scanned && p0.every(function (c) { return st(c.id) === 'pass'; }) && S.probes && S.probes.ok,
        run: function () { var ids = p0.filter(function (c) { return st(c.id) === 'fail' && c.canFix; }).map(function (c) { return c.id; }); if (!ids.length) { B.toast('Nothing Bulwark can fix by itself here: open Expert view > Checklist, Phase 0.'); return; } return window.BW3.runFixes(ids, 'Fixing scoring', { log: $('sLog'), stay: true }).then(reload); } },
      { id: 'dns', title: 'Back up DNS', why: 'DNS is scored. If the Red Team deletes records, Bulwark can put them back in seconds from this backup.', btn: 'Back up DNS', done: st('DNS-BACKUP') === 'pass',
        run: function () { return work('Backing up DNS…', function () { return B.api('dns', { op: 'backup' }).then(function () { return B.api('scan', { ids: ['DNS-BACKUP'] }); }); }).then(reload); } },
      { id: 'lock', title: 'Lock the doors', why: 'Turns the firewall on and locks it so it cannot be switched off, turns on the attack watcher, extra antivirus rules and logging. The ports the scorer uses stay open.', btn: 'Lock the doors', done: ['GPO-BULWARK-DC', 'EDR-SENTINEL', 'FW-PROFILES', 'LOG-SYSMON', 'AV-ASR-RULES'].every(function (id) { return st(id) === 'pass'; }),
        run: function () { var ids = lockIds.filter(function (id) { return S.cat[id] && st(id) !== 'pass' && !(st(id) === 'warn' && id === 'FW-TAMPER-PERSISTENCE'); }); if (!ids.length) return; return window.BW3.runFixes(ids, 'Locking the doors', { log: $('sLog'), stay: true }).then(reload); } },
      { id: 'admin', title: 'Make your own admin account', why: 'Everyone knows the built-in Administrator password. Make a new admin only your team knows. Its password is shown once: write it down.', btn: 'Create my admin', input: true, done: !!(U.admins && arr(U.admins.teamAdmins).length) || journalSince('response', /Created team admin/i),
        run: function () {
          var n = ($('sAdminName') || {}).value; n = (n || '').trim();
          if (!/^[A-Za-z][A-Za-z0-9._-]{2,19}$/.test(n)) { B.toast('Type a name first: 3-20 letters/numbers, e.g. blue.jordan'); return; }
          return work('Creating ' + n + '…', function () { return B.api('admins', { op: 'create', name: n }); }).then(function (r) { U.err = null; U.lastPw = { who: r.user, pw: r.password, note: 'Saved to ' + r.file + '. Log off and log back in as ' + r.user + ' when you can.' + (r.locked ? '' : r.lockError ? ' Could not add it to the admin lock: ' + r.lockError : '') }; U.admins = null; return reload(); }, function (e) { U.err = 'Could not create the admin: ' + e.message; render(); });
        } },
      { id: 'adminpw', title: 'Change the Administrator password', why: 'The Red Team has the default password. This gives Administrator a new random one. It is shown once: write it down.', btn: 'Change it', done: journalSince('rotate', /Reset: [^.]*\bAdministrator\b/) || !!store.get('bw-adminpw-' + start),
        run: function () {
          U.err = null;
          return work('Changing the password…', function () { return B.api('rotate', { users: ['Administrator'], acknowledge: ['Administrator'], length: 16 }); }).then(function (r) {
            var line = String(r.csv || '').split(/\r?\n/).filter(function (l) { return /^Administrator,/i.test(l); })[0];
            if (line) { store.set('bw-adminpw-' + start, true); U.lastPw = { who: 'Administrator', pw: line.slice(line.indexOf(',') + 1), note: 'Also saved to ' + r.file + '. If you are logged in as Administrator you stay logged in; use this next time.' }; }
            else U.err = 'The Administrator password was NOT changed: ' + (arr(r.failed).concat(arr(r.excluded)).join('; ') || 'no reason given') + '. Try Expert view > Passwords.';
            return reload();
          }, function (e) { U.err = 'The Administrator password was NOT changed: ' + e.message; render(); });
        } },
      { id: 'admins', title: 'Take admin rights away from everyone else', why: 'The Red Team adds itself to admin groups. This keeps only Administrator, your own admins and service accounts that need it, and puts it back automatically every 5 minutes if someone adds an admin. The scorer keeps working.', btn: 'Remove extra admins', done: st('ID-ADMIN-LOCK') === 'pass',
        run: function () {
          return work('Reading admin groups…', function () { return B.api('admins', {}); }).then(function (x) {
            var groups = {}, removed = [];
            arr(x.groups).forEach(function (g) { var keep = []; arr(g.members).forEach(function (m) { if (m.keep) keep.push(m.name); else removed.push(g.group + ': ' + m.name); }); arr(g.keep).forEach(function (k) { if (keep.indexOf(k) < 0) keep.push(k); }); groups[g.group] = keep; });
            return B.ask('Remove these admin rights?', (removed.length ? removed.join('\n') : '(nobody to remove: this just locks the groups)') + '\n\nTheir accounts still work as normal users. Undo: Expert view > Changes.', 'Remove admin rights', removed.length > 0).then(function (yes) { if (!yes) return; return work('Removing extra admins…', function () { return B.api('admins', { op: 'lock', groups: groups }); }).then(function (r) { U.err = arr(r && r.dropped).length ? 'Skipped names that no longer exist: ' + arr(r.dropped).join('; ') : null; if (r && arr(r.drift).length) U.err = (U.err ? U.err + '. ' : '') + 'Not fully applied yet: ' + arr(r.drift).join('; '); return B.api('scan', { ids: ['ID-ADMIN-LOCK', 'ID-PRIV-GROUPS', 'SCORE-SCORER-ACCESS'] }); }, function (e) { U.err = 'Admins were NOT removed: ' + e.message; }).then(reload); });
          });
        } },
      { id: 'safe', title: 'Fix everything that is safe to fix', why: safe.length ? safe.length + ' problem(s) can be fixed automatically without risking your score, for example: ' + safe.slice(0, 3).map(function (c) { return c.title; }).join('; ') + '. Each one is tested and undone if it breaks scoring.' : 'Nothing left to fix automatically.', btn: 'Fix them', done: scanned && !safe.length,
        run: function () { if (!safe.length) return; return window.BW3.runFixes(safe.map(function (c) { return c.id; }), 'Fixing', { log: $('sLog'), stay: true }).then(reload); } },
      { id: 'pw', title: "Change everyone's passwords", why: 'Gives every user a new random password except the scoring and service accounts. Then you MUST paste the list into Quotient (PCR page), because the scorer can log in as any user.', btn: 'Change passwords', done: journalSince('rotate', /Rotated \d{2,} /) || !!store.get('bw-pcr-done-' + start),
        run: function () {
          if (U.lastCsv) return;   // waiting for the PCR confirmation
          return work('Listing accounts…', function () { return B.api('rotate-preview', {}); }).then(function (list) {
            var users = arr(list).filter(function (u) { return u.default; }).map(function (u) { return u.user; });
            return B.ask('Change ' + users.length + ' passwords?', 'Every normal user gets a new random password. Service accounts, the scorer\'s known accounts and your own login are not changed.\n\nRight after this, the list appears here: paste it into Quotient > PCR.', 'Change passwords', true).then(function (yes) { if (!yes) return;
              return work('Changing ' + users.length + ' passwords…', function () { return B.api('rotate', { users: users, length: 16 }); }).then(function (r) { U.lastCsv = r.csv; U.err = arr(r.failed).length ? 'Not changed: ' + arr(r.failed).join('; ') : null; return reload(); }); });
          });
        } },
      { id: 'baseline', title: 'Take a snapshot of the clean server', why: 'From now on Bulwark tells you about every new admin, account, task, service, open port or DNS change, compared with this snapshot.', btn: 'Take snapshot', done: arr(d.baselines).some(function (b) { return new Date(b.time).getTime() >= start; }),
        run: function () { return work('Taking a snapshot…', function () { return B.api('baseline', { name: 'Clean after lockdown' }); }).then(reload); } }
    ];
  }

  function stepCard(list) {
    var i = -1; list.forEach(function (s, k) { if (!s.done && i < 0) i = k; });
    var done = list.filter(function (s) { return s.done; }).length;
    var bar = '<div class="sp"><div class="sp-fill" style="width:' + Math.round(100 * done / list.length) + '%"></div></div><div class="muted sp-text">' + done + ' of ' + list.length + ' setup steps done</div>';
    var errBox = U.err ? '<div class="notice bad">' + esc(U.err) + ' <button class="link" data-s="errok">Dismiss</button></div>' : '';
    var pw = errBox + (U.lastPw ? '<div class="spw"><div>New password for <b>' + esc(U.lastPw.who) + '</b> (shown once, write it down):</div><code class="spw-code">' + esc(U.lastPw.pw) + '</code><div class="muted">' + esc(U.lastPw.note) + '</div><button data-s="pwok">I wrote it down</button></div>' : '');
    if (U.lastCsv) {
      return '<div class="sc sc-step">' + bar + '' + pw + '<div class="sc-num">Do this now</div><div class="sc-title">Paste the new passwords into Quotient</div><div class="sc-why">Open the Quotient website, go to <b>PCR</b>, paste everything below and submit. Until you do, any round where the scorer picks a changed account is lost.</div>' +
        '<textarea id="sCsv" rows="8" readonly>' + esc(U.lastCsv) + '</textarea><div class="sc-actions"><button class="big" data-s="copy">Copy the list</button><button class="big primary" data-s="pcrdone">I pasted it into Quotient</button></div></div>';
    }
    if (i < 0) return '<div class="sc sc-done">' + bar + pw + '<div class="sc-title">&#10004; Setup is done</div><div class="sc-why">Keep this page open. If something below turns red, press its button. Check the whole server again every 20-30 minutes.</div><div class="sc-actions"><button class="big" data-s="rescan">Check everything again</button></div></div>';
    var s = list[i];
    return '<div class="sc sc-step">' + bar + pw + '<div class="sc-num">Step ' + (i + 1) + ' of ' + list.length + '</div><div class="sc-title">' + esc(s.title) + '</div><div class="sc-why">' + esc(s.why) + '</div>' +
      (s.input ? '<div class="sc-input"><label>Name for your admin <input id="sAdminName" placeholder="e.g. blue.jordan" autocomplete="off"></label></div>' : '') +
      '<div class="sc-actions">' + (preview ? '<span class="muted">Preview mode: buttons are disabled.</span>' : '<button class="big primary" data-s="step" data-i="' + i + '"' + (U.working ? ' disabled' : '') + '>' + esc(s.btn) + '</button>') + '<button class="link" data-s="skip" data-i="' + i + '">Skip this step</button></div>' +
      '<details class="sc-all"><summary>All steps</summary><ol>' + list.map(function (x, k) { return '<li class="' + (x.done ? 'ok' : k === i ? 'cur' : '') + '">' + (x.done ? '&#10004; ' : '') + esc(x.title) + '</li>'; }).join('') + '</ol></details></div>';
  }

  // ------------------------------------------------------------ what to fix now (Bulwark checks + Testimo)
  var TM = null, tmAt = 0, DS = null;
  function loadTestimo() {
    if (Date.now() - tmAt < 30000) return;
    tmAt = Date.now();
    B.api('testimo', { op: 'results' }).then(function (x) { TM = x; render(); }).catch(function () { });
    B.api('deepscan', { op: 'results' }).then(function (x) { DS = x; render(); }).catch(function () { });
  }
  var SEVP = { critical: 95, high: 75, medium: 45, low: 20 };
  var RISK = { none: ['safe', 'Safe for scoring'], low: ['safe', 'Safe for scoring'], medium: ['watch', 'Could affect scoring'], high: ['danger', 'Read first: could break scoring'] };
  function firstSentence(t) { t = String(t || ''); var m = t.match(/^.*?[.!?](\s|$)/); return (m ? m[0] : t).trim(); }
  function todoItems() {
    var out = [];
    arr(S.data && S.data.catalog).forEach(function (c) {
      var r = S.res[c.id];
      if (!r || (r.status !== 'fail' && r.status !== 'warn') || /^DRIFT-|^TESTIMO-/.test(c.id)) return;
      out.push({ src: 'Bulwark', id: c.id, title: c.title, what: r.summary, why: firstSentence(c.description), pri: (r.priority || 0) - (r.status === 'warn' ? 25 : 0),
        fix: !!(c.canFix && !c.irreversible), risk: RISK[c.scoring] || RISK.medium, sev: c.severity });
    });
    arr(TM && TM.results).forEach(function (t) {
      if (t.status !== 'fail') return;
      var linked = arr(t.bulwark).filter(function (id) { return S.cat[id]; });
      if (linked.some(function (id) { var r = S.res[id]; return r && (r.status === 'fail' || r.status === 'warn'); })) return;   // already listed through its Bulwark check
      out.push({ src: 'Testimo', id: linked[0] || null, title: t.test, what: (t.target ? t.target + ': ' : '') + (t.detail || 'failed'), why: (t.source || '') + (t.category ? ' (' + t.category + ')' : ''), pri: SEVP[t.severity] || 30,
        fix: false, risk: RISK.medium, sev: t.severity });
    });
    arr(DS && DS.findings).forEach(function (f) {
      if (f.kind === 'activity') return;   // log-hunt hits are attacks, not settings
      var linked = arr(f.bulwark).filter(function (id) { return S.cat[id]; });
      if (linked.some(function (id) { var r = S.res[id]; return r && (r.status === 'fail' || r.status === 'warn'); })) return;
      if (linked.length && linked.every(function (id) { return st(id) === 'pass'; }) && f.tool === 'PingCastle') return;   // Bulwark verified it is fixed since
      var adj = f.kind === 'attackpath' ? 8 : f.kind === 'hardening' ? -30 : f.kind === 'exposure' && f.severity === 'low' ? -40 : -5;
      out.push({ src: f.tool, id: linked[0] || null, deep: true, title: f.title, what: f.detail, why: f.fix || '', pri: (SEVP[f.severity] || 30) + adj,
        fix: false, risk: RISK.medium, sev: f.severity });
    });
    return out.sort(function (a, b) { return b.pri - a.pri; });
  }
  function deepLine() {
    var s = DS && DS.status; if (!s) return '';
    var inst = arr(s.tools).filter(function (t) { return t.installed; });
    var last = arr(s.tools).map(function (t) { return t.lastRun; }).filter(Boolean).sort().pop();
    var txt = s.state === 'running' ? '<b>Deep scan running</b> (' + esc(s.current || '') + ')… results appear here when done.' :
      !inst.length ? '<b>Deep scans are not installed.</b> PingCastle, Trawler, Autoruns, Locksmith and Hayabusa find more problems and attacks.' :
        'Deep scans (' + inst.map(function (t) { return t.title; }).join(', ') + '): ' + (last ? 'last ran ' + ago(last) : 'not run yet') + '.';
    var paths = arr(DS && DS.findings).filter(function (f) { return f.kind === 'attackpath'; });
    var adaRun = arr(s.tools).some(function (t) { return t.name === 'adalanche' && t.lastRun; });
    if (adaRun) txt += ' <b>Attack map:</b> ' + (paths.length ? '<span class="bad">' + paths.length + ' unexpected path(s) to Domain Admin or DCSync</span>' : '<span class="ok">no unexpected paths to Domain Admin</span>') + (preview ? '' : ' <button data-s="map">Open the attack map</button>');
    var btn = preview || s.state === 'running' ? '' : !inst.length ? '<button data-s="deepinstall">Install tools (needs internet)</button>' : '<button data-s="deeprun">Run deep scans (5-10 min)</button>';
    return '<div class="deepline">' + txt + ' ' + btn + '</div>';
  }
  function todo() {
    var items = todoItems();
    if (!S.data || !S.data.latest) return '<div class="sc"><div class="sc-title">What to fix now</div><div class="sc-why">Nothing checked yet: do "Check the whole server" first.</div></div>';
    if (!items.length) return '<div class="sc sc-done"><div class="sc-title">&#10004; Nothing left to fix</div><div class="sc-why">Every check passes' + (TM && arr(TM.results).length ? ' and Testimo found nothing new' : '') + '. Check again every 20-30 minutes.</div></div>';
    var top = U.showAll ? items : items.slice(0, 6), safeCount = items.filter(function (x) { return x.fix && x.risk[0] === 'safe'; }).length;
    var tmLine = TM && TM.status && TM.status.finished ? 'Testimo last ran ' + ago(TM.status.finished) + '.' : TM && TM.status && TM.status.state === 'running' ? 'Testimo is running now.' : 'Testimo has not run yet (Expert view > Testimo).';
    return '<div class="sc"><div class="todo-head"><div><div class="sc-title">What to fix now</div>' + deepLine() + '<div class="muted">' + items.length + ' thing(s) to look at. Start with ' + (items.length > 6 ? 'these 6' : 'these') + ', most dangerous first. ' + esc(tmLine) + '</div></div>' +
      (safeCount && !preview ? '<button class="big primary" data-s="fixsafe">Fix the ' + safeCount + ' safe one' + (safeCount > 1 ? 's' : '') + '</button>' : '') + '</div>' +
      top.map(function (x, i) {
        return '<div class="td"><div class="td-n">' + (i + 1) + '</div><div class="td-body"><div class="td-title"><span class="td-lbl">Goal:</span> ' + esc(x.title) + '</div><div class="td-what"><span class="td-lbl bad">Right now:</span> ' + esc(x.what) + '</div>' + (x.why ? '<div class="muted td-why">' + esc(x.why) + '</div>' : '') +
          '<div class="td-tags"><span class="tag tag-' + x.risk[0] + '">' + esc(x.risk[1]) + '</span><span class="tag">Found by ' + esc(x.src) + '</span>' + (x.sev === 'critical' || x.sev === 'high' ? '<span class="tag tag-danger">' + esc(x.sev) + '</span>' : '') + '</div></div>' +
          '<div class="td-act">' + (!preview && goFix(x) ? goFix(x) : x.fix && !preview ? '<button class="' + (x.risk[0] === 'safe' ? 'primary' : '') + '" data-s="fixone" data-id="' + esc(x.id) + '">Fix it</button>' : '') +
          (x.id ? '<button data-s="how" data-id="' + esc(x.id) + '">' + (x.fix ? 'Details' : 'Show me how') + '</button>' : '<button data-s="' + (x.deep ? 'deep' : 'tm') + '">Show me</button>') + '</div></div>';
      }).join('') + (items.length > 6 ? '<button class="link" data-s="all">' + (U.showAll ? 'Show only the top 6' : 'See all ' + items.length) + '</button>' : '') + '</div>';
  }

  // "Go fix it": findings a person fixes somewhere else get a button that goes straight there (passwords are changed right here
  // and the CSV for Quotient PCR is shown).
  var PW_IDS = /^(ID-DEFAULT-PASSWORDS|ID-WEAK-PASSWORDS|ID-PASSWORD-IN-DESCRIPTION|ID-PASSWD-NOTREQD|DEEP-WEAK-PASSWORD)$/;
  function pwUsers(id) { return arr(S.res[id] && S.res[id].items).map(function (t) { var m = /^([A-Za-z0-9._$-]+):\s/.exec(t); return m && !/\$$/.test(m[1]) ? m[1] : null; }).filter(Boolean); }
  function goFix(x) {
    if (!x.id) return '';
    if (PW_IDS.test(x.id) && pwUsers(x.id).length) return '<button class="primary" data-s="fixpw" data-id="' + esc(x.id) + '">Change these ' + pwUsers(x.id).length + ' password' + (pwUsers(x.id).length > 1 ? 's' : '') + '</button>';
    if (/^(ID-ADMIN-LOCK|ID-PRIV-GROUPS)$/.test(x.id)) return '<button class="primary" data-s="fixadmins">Remove extra admins</button>';
    if (/^GPO-/.test(x.id) && !x.fix) return '<button data-s="tab" data-tab="gpo">Open Group Policy</button>';
    if (/^SCORE-/.test(x.id) && !x.fix) return '<button data-s="tab" data-tab="scoring">Open Scoring</button>';
    return '';
  }
  function fixPasswords(id) {
    var want = pwUsers(id);
    return B.api('rotate-preview', {}).then(function (list) {
      var pol = {}; arr(list).forEach(function (u) { pol[u.user.toLowerCase()] = u; });
      var users = want.filter(function (u) { var p = pol[u.toLowerCase()]; return p && !p.blocked; });
      var skip = want.filter(function (u) { var p = pol[u.toLowerCase()]; return !p || p.blocked; });
      if (!users.length) { U.err = 'None of these can be changed from here: ' + skip.join(', ') + '. See Expert view > Passwords.'; render(); return; }
      var special = users.filter(function (u) { return pol[u.toLowerCase()].explicit; });
      return B.ask('Change ' + users.length + ' password' + (users.length > 1 ? 's' : '') + '?', users.join(', ') + (special.length ? '\n\nHeads up: ' + special.map(function (u) { return u + ' (' + pol[u.toLowerCase()].note + ')'; }).join('\n') : '') + (skip.length ? '\n\nNot changed (your own login or not allowed): ' + skip.join(', ') : '') + '\n\nThe new passwords appear right here: paste them into Quotient > PCR.', 'Change them', true).then(function (yes) {
        if (!yes) return;
        return work('Changing passwords…', function () { return B.api('rotate', { users: users, acknowledge: special, length: 16 }); }).then(function (r) {
          U.lastCsv = r.csv || null; U.err = arr(r.failed).concat(arr(r.excluded)).length ? 'Not changed: ' + arr(r.failed).concat(arr(r.excluded)).join('; ') : null;
          window.scrollTo(0, 0); return B.api('scan', { ids: [id] }).then(reload);
        });
      });
    });
  }

  // ------------------------------------------------------------ attacks in plain words
  var PLAIN = [
    [/SCORED-SERVICE/, 'A service you are scored on was stopped', 'Bulwark restarts it automatically. If it keeps happening, something planted is stopping it.'],
    [/PASSWORD-SPRAY|BRUTE-FORCE/, 'Someone is guessing passwords', 'Block the address if it is not the scorer or your team.'],
    [/FIREWALL/, 'Someone turned off or changed the firewall', 'Bulwark turns it back on. Remove whatever keeps doing it.'],
    [/C2-|NEW-LISTENER|LATERAL|INJECTION|CRED-|DCSYNC|KERBEROAST|ASREP|ZEROLOGON/, 'Attack activity on the server', 'This usually means the Red Team is in. Open the details, then use Evict red team.'],
    [/ADMIN-NTLM|NEW-LOGON/, 'Someone logged in from another computer', 'If it was not your team or the scorer, change that account\'s password.'],
    [/PRIV-GROUP|ACCOUNT-CREATED|PERSIST-ACCOUNT/, 'Someone made a new account or a new admin', 'If your team did not do it, take the admin rights away (Bulwark does this automatically every 5 minutes once admins are locked).'],
    [/ACCOUNT-DELETED/, 'A user account was deleted', 'Scoring accounts are put back automatically. Others can be restored from Expert view > Evict red team.'],
    [/TASK-|SERVICE-|WMI-|REGISTRY|IFEO|PERSIST/, 'Something was set up to run by itself', 'Malicious ones are switched off automatically. Check the rest.'],
    [/DEF-|MALWARE|ASR-|SYSMON/, 'Someone weakened the antivirus, or it caught something', 'Bulwark turns protection back on. Look at what it caught.'],
    [/LOG-CLEARED|AUDIT-POLICY/, 'Someone erased logs or turned logging off', 'Logging comes back automatically. Write this up in your incident report.'],
    [/DIRECTORY-CHANGE/, 'Someone changed Active Directory or a Group Policy', 'If your team did not do it, look at the details.'],
    [/DNS/, 'DNS records were changed', 'The scored record is repaired automatically.'],
    [/TIME-CHANGED/, 'The server clock was changed', 'A wrong clock breaks logins for every other computer. Set the right time.'],
    [/EGRESS/, 'Someone removed the outbound block rules', 'They are put back automatically.']
  ];
  function plainAlert(rule) { if (rule === 'HAYABUSA') return null; for (var i = 0; i < PLAIN.length; i++) if (PLAIN[i][0].test(rule)) return { title: PLAIN[i][1], todo: PLAIN[i][2] }; return null; }
  var OURS = /^(DIRECTORY-CHANGE|FIREWALL-RULE-ADDED|FIREWALL-RULE-DELETED|REGISTRY-PERSISTENCE|DNS-RECORD-CHANGE|AUDIT-POLICY-CHANGED|PRIV-GROUP-ADD|PRIV-GROUP-NEW-MEMBER|ACCOUNT-CREATED|PASSWORD-RESET|SERVICE-INSTALLED|SERVICE-NEW|TASK-CREATED|TASK-NEW|DEF-CONFIG-TAMPER|DC-ACCOUNT-CHANGED|SYSMON-CONFIG|EGRESS-RULES-REMOVED)$/;
  function ourWindows() {
    return arr(S.data && S.data.journal).filter(function (e) { return /^(fix|auto|response|rotate|undo|sentinel|evict)$/.test(e.type) && e.outcome !== 'noop'; })
      .map(function (e) { var t = new Date(e.time).getTime(); return [t - 240000, t + 90000, JSON.stringify([e.title, e.message, e.undo, e.log])]; });
  }
  function madeByUs(a, wins) {
    if (!OURS.test(a.rule) || /^Made by Bulwark/.test(a.response || '')) return OURS.test(a.rule) && /^Made by Bulwark/.test(a.response || '');
    var t = new Date(a.time).getTime(), d = a.details || {};
    var who = /^(ACCOUNT-CREATED|PASSWORD-RESET|PRIV-GROUP-ADD|PRIV-GROUP-NEW-MEMBER|DC-ACCOUNT-CHANGED)$/.test(a.rule) ? [d.account, d.member].filter(Boolean).map(function (x) { return String(x).split(',')[0].replace(/^CN=/, '').split('\\').pop(); }) : null;
    return wins.some(function (w) { return t >= w[0] && t <= w[1] && (!who || who.some(function (n) { return n && w[2].indexOf(n) >= 0; })); });
  }
  function attackGroups() {
    var g = {}, wins = ourWindows();
    alerts().filter(function (a) { return !a.acked && (a.severity === 'critical' || a.severity === 'high') && !/^Expected/.test(a.response || '') && !madeByUs(a, wins); }).forEach(function (a) {
      var p = plainAlert(a.rule) || (a.rule === 'HAYABUSA' ? { title: a.title, todo: 'Hayabusa matched a known attack pattern in the event logs. Open Details to see when, which account and which command.' } : { title: a.title, todo: 'Open the details in Expert view > Alerts.' });
      var k = p.title;
      if (!g[k]) g[k] = { title: p.title, todo: p.todo, list: [], handled: true, ips: {} };
      g[k].list.push(a); if (!a.response) g[k].handled = false;
      var ip = a.details && a.details.sourceIp; if (ip && ip !== '-') g[k].ips[ip] = 1;
    });
    return Object.keys(g).map(function (k) { var x = g[k]; x.last = x.list[x.list.length - 1]; return x; }).sort(function (a, b) { return (a.handled - b.handled) || (new Date(b.last.time) - new Date(a.last.time)); });
  }
  function attacks() {
    var all = lastGroups, open = all.filter(function (x) { return !x.handled; }), handled = all.filter(function (x) { return x.handled; });
    var hl = handled.length ? '<div class="sa-handledline">&#10004; Bulwark already handled ' + handled.reduce(function (n, x) { return n + x.list.length; }, 0) + ' thing(s) by itself: ' + handled.map(function (x) { return esc(x.title); }).join('; ') + '. ' +
      (preview ? '' : '<button class="link" data-s="showhandled">' + (U.showHandled ? 'Hide' : 'Show') + '</button> <button class="link" data-s="ackhandled">Clear these</button>') + '</div>' : '';
    var gs = U.showHandled ? open.concat(handled) : open;
    if (!gs.length) return hl + '<div class="sa-none">&#10004; No new attacks spotted. ' + (sentinel() && sentinel().healthy ? 'The attack watcher checks every minute.' : '<b>The attack watcher is off:</b> do the "Lock the doors" step.') + '</div>';
    return hl + gs.slice(0, 6).map(function (x) { var i = lastGroups.indexOf(x);
      var dc = (S.data.profile && S.data.profile.dc) || {};
      var ips = Object.keys(x.ips).filter(function (ip) { return ip !== dc.internalIp && ip !== dc.publicIp && !/^(127\.|::1$)/.test(ip); });
      return '<div class="sa ' + (x.handled ? 'sa-handled' : 'sa-open') + '"><div class="sa-icon">' + (x.handled ? '&#10004;' : '!') + '</div><div class="sa-body"><div class="sa-title">' + esc(x.title) + (x.list.length > 1 ? ' <span class="sa-count">x' + x.list.length + '</span>' : '') + '</div>' +
        '<div class="sa-detail">' + esc(x.last.title) + ' · ' + ago(x.last.time) + '</div><div class="sa-todo">' + (x.handled ? '<b>Already handled:</b> ' + esc(x.last.response) : esc(x.todo)) + '</div></div><div class="sa-actions">' +
        (!preview && ips.length === 1 && !x.handled ? '<button data-s="block" data-ip="' + esc(ips[0]) + '">Block ' + esc(ips[0]) + '</button>' : '') +
        '<button data-s="details">Details</button>' + (preview ? '' : '<button class="primary" data-s="ack" data-g="' + i + '">' + (x.handled ? 'OK' : 'That was us / done') + '</button>') + '</div></div>';
    }).join('') + (gs.length > 6 ? '<div class="muted">' + (gs.length - 6) + ' more kind(s): see Expert view > Alerts.</div>' : '');
  }

  // ------------------------------------------------------------ render + events
  var lastGroups = [];
  function render() {
    if (!$('tab-simple') || !S.data) return;
    preview = isPreview();
    var list = steps();
    lastGroups = attackGroups();
    $('sLight').innerHTML = light() + services() + guards();
    $('sStep').innerHTML = stepCard(list);
    if ($('sTodo')) $('sTodo').innerHTML = todo();
    loadTestimo();
    $('sAttacks').innerHTML = attacks();
    $('sClock').textContent = since() ? 'Competition clock: ' + ago(S.data.session.start).replace(' ago', '').replace('just now', '0 min') : '';
    if (!U.admins && !preview) { U.admins = {}; B.api('admins', {}).then(function (x) { U.admins = x; render(); }).catch(function () { }); }
  }
  window.BWSimple = function () { try { render(); } catch (e) { if (window.console) console.error(e); } };

  $('tab-simple').addEventListener('click', function (ev) {
    var b = ev.target.closest && ev.target.closest('[data-s]'); if (!b) return;
    var k = b.getAttribute('data-s'), i = +b.getAttribute('data-i');
    if (k === 'step') { var s = steps()[i]; if (s && s.run) { var r = s.run(); if (r && r.then) r.then(render, render); } }
    if (k === 'skip') { var sk = steps()[i]; if (sk) { sk.done = true; store.set('bw-skip-' + sk.id + '-' + since(), true); render(); } }
    if (k === 'pwok') { U.lastPw = null; render(); }
    if (k === 'errok') { U.err = null; render(); }
    if (k === 'fixsvc') { window.BW3.runFixes(b.getAttribute('data-ids').split(','), 'Fixing scoring', { log: $('sLog'), stay: true }).then(reload); }
    if (k === 'fixpw') { var fp = fixPasswords(b.getAttribute('data-id')); if (fp && fp.then) fp.then(render, function (e) { U.err = e.message; render(); }); }
    if (k === 'fixadmins') { var st2 = steps().filter(function (x) { return x.id === 'admins'; })[0]; if (st2) { window.scrollTo(0, 0); var ra = st2.run(); if (ra && ra.then) ra.then(render, render); } }
    if (k === 'tab') { setMode('expert'); B.goTab(b.getAttribute('data-tab')); }
    if (k === 'showhandled') { U.showHandled = !U.showHandled; render(); }
    if (k === 'ackhandled') { var hid = []; lastGroups.forEach(function (g) { if (g.handled) g.list.forEach(function (a) { hid.push(a.id); }); }); if (hid.length) B.api('ack', { ids: hid }).then(function () { return window.BW2.loadAlerts(true); }).then(render); }
    if (k === 'copy') { var ta = $('sCsv'); ta.select(); try { document.execCommand('copy'); B.toast('Copied. Now paste it into Quotient > PCR.'); } catch (e) { B.toast('Select the text and press Ctrl+C.'); } }
    if (k === 'pcrdone') { store.set('bw-pcr-done-' + since(), true); U.lastCsv = null; B.toast('Good. If a WinRM round goes down later, check the PCR page took every line.'); render(); }
    if (k === 'rescan') { work('Checking everything (about a minute)…', function () { return B.api('scan', {}); }).then(reload); }
    if (k === 'fixscoring') fixScoring();
    if (k === 'fixone') { var id = b.getAttribute('data-id');
      window.BW3.runFixes([id], 'Fixing', { log: $('sLog'), stay: true }).then(reload); }
    if (k === 'fixsafe') { var ids = todoItems().filter(function (x) { return x.fix && x.risk[0] === 'safe'; }).map(function (x) { return x.id; });
      window.BW3.runFixes(ids, 'Fixing', { log: $('sLog'), stay: true }).then(reload); }
    if (k === 'how') { setMode('expert'); B.openDrawer(b.getAttribute('data-id')); }
    if (k === 'tm') { setMode('expert'); B.goTab('testimo'); }
    if (k === 'deep') { setMode('expert'); B.goTab('deep'); }
    if (k === 'map') { var w = window.open('about:blank', '_blank'); B.api('deepscan', { op: 'map' }).then(function (r) { if (w) w.location = r.url; else location.href = r.url; }, function (e) { if (w) w.close(); B.toast(e.message, 9000); }); }
    if (k === 'deeprun') { B.api('deepscan', { op: 'run' }).then(function (x) { DS = DS || {}; DS.status = x; tmAt = 0; render(); B.toast('Deep scan started. Results show up in "What to fix now" when done.'); }, function (e) { B.toast(e.message, 9000); }); }
    if (k === 'deepinstall') { work('Downloading and verifying the tools (about 140 MB)…', function () { return B.api('deepscan', { op: 'install' }); }).then(function (r) { var bad = arr(r).filter(function (x) { return !x.ok; }); B.toast(bad.length ? 'Some tools failed: ' + bad.map(function (x) { return x.name + ' (' + x.error + ')'; }).join('; ') : 'All tools installed and verified.', 9000); tmAt = 0; render(); }); }
    if (k === 'all') { U.showAll = !U.showAll; render(); }
    if (k === 'details') { setMode('expert'); B.goTab('alerts'); }
    if (k === 'ack') { var g = lastGroups[+b.getAttribute('data-g')]; if (g) B.api('ack', { ids: g.list.map(function (a) { return a.id; }) }).then(function () { return window.BW2.loadAlerts(true); }).then(render); }
    if (k === 'block') { var ip = b.getAttribute('data-ip'); B.api('respond', { op: 'block', ip: ip, reason: 'Blocked from Simple view' }).then(function () { B.toast(ip + ' blocked. Undo: Expert view > Changes.'); }, function (e) { B.toast(e.message, 9000); }); }
  });

  // skipped steps stay skipped for this competition
  var baseSteps = steps;
  steps = function () { return baseSteps().map(function (s) { if (!s.done && store.get('bw-skip-' + s.id + '-' + since())) s.done = true; return s; }); };

  setMode(store.get('bw-mode') || 'simple');
  setInterval(function () { if (document.body.classList.contains('simple') && !document.hidden) { B.runProbes(true); } }, 60000);
  setInterval(window.BWSimple, 10000);
})();
