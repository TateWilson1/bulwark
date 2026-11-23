(function () {
  'use strict';
  var B = window.BW; if (!B) return;
  var $ = function (id) { return document.getElementById(id); };
  var esc = B.esc, arr = B.arr, fmt = B.fmtTime, S = B.S;
  var SEV = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  var OPEN = B.OPEN;
  var store = { get: function (k) { try { return JSON.parse(localStorage.getItem(k) || 'null'); } catch (e) { return null; } }, set: function (k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { } } };
  var PROBE_CHECK = [[/^dns-/, 'SCORE-DNS-RECORDS'], [/^fw-/, 'SCORE-FIREWALL-EXPOSURE'], [/^winrm-/, 'SCORE-WINRM'], [/^acct-/, 'SCORE-ACCOUNTS'], [/^(svc|core)-/, 'SCORE-SERVICES']];
  var LOCK_STEPS = ['BW-INTEGRITY', 'FW-SERVICES', 'FW-TAMPER-PERSISTENCE', 'SCORE-FIREWALL-EXPOSURE', 'FW-PROFILES', 'GPO-BULWARK-DC', 'AV-ASR-RULES', 'LOG-SYSMON', 'EDR-SENTINEL'];
  var BACKDOOR = /^(PERSIST-|ID-PRIV-GROUPS|ID-DCSYNC-ACL|ID-ADMINSDHOLDER-ACL|ID-RBCD|FW-TAMPER|GPO-DANGEROUS|GPO-EDIT-RIGHTS|DNS-PLUGIN-DLL|PROTO-WINLOGON|PROTO-LSA-PACKAGES|PROTO-APPINIT)/;

  function res(id) { return S.res[id] || null; }
  function st(id) { var r = res(id); return r ? r.status : null; }
  function ago(t) { if (!t) return 'never'; var s = (Date.now() - new Date(t).getTime()) / 1000; if (s < 90) return Math.round(s) + ' s ago'; if (s < 5400) return Math.round(s / 60) + ' min ago'; return Math.round(s / 3600) + ' h ago'; }
  function alerts() { return window.BW2 ? window.BW2.alerts() : []; }
  function sentinel() { return window.BW2 ? window.BW2.sentinel() : null; }
  function hot() { return alerts().filter(function (a) { return !a.acked && SEV[a.severity] >= 3; }); }

  function safeFixes() {
    return arr(S.data && S.data.catalog).filter(function (c) {
      var r = S.res[c.id];
      return r && r.status === 'fail' && c.canFix && (c.scoring === 'none' || c.scoring === 'low') && !c.irreversible && !c.review;
    }).sort(function (a, b) { return (S.res[b.id].priority || 0) - (S.res[a.id].priority || 0); });
  }

  // ---------------------------------------------------------------- tiles
  function tiles() {
    var t = [];
    var p = S.probes, q = S.quotient;
    if (!p) t.push({ key: 'scoring', lvl: 'unk', title: 'Scoring', big: '…', text: 'Checking scored services…', btn: ['Open Scoring', function () { B.goTab('scoring'); }] });
    else {
      var bad = arr(p.probes).filter(function (x) { return !x.ok; });
      var qtxt = q && q.connected && !q.error ? ' Quotient round ' + q.round + ': ' + arr(q.services).filter(function (s) { return s.up; }).length + '/' + arr(q.services).length + ' up.' : '';
      t.push(bad.length ? { key: 'scoring', lvl: 'bad', title: 'Scoring', big: p.passed + '/' + p.total, text: 'Broken: ' + bad.slice(0, 2).map(function (x) { return x.name; }).join('; ') + (bad.length > 2 ? ' +' + (bad.length - 2) + ' more' : '') + '.' + qtxt, btn: ['Fix scoring', function () { B.openDrawer(probeCheck(bad[0].id)); }] }
        : { key: 'scoring', lvl: 'ok', title: 'Scoring', big: p.passed + '/' + p.total, text: 'DNS, WinRM and ICMP pass every local check.' + qtxt, btn: ['Details', function () { B.goTab('scoring'); }] });
    }
    var fw = st('FW-PROFILES'), tamper = st('FW-TAMPER-PERSISTENCE'), gpo = st('GPO-BULWARK-DC');
    if (fw === 'fail') t.push({ key: 'fw', lvl: 'bad', title: 'Firewall', big: 'OFF', text: 'The Windows firewall is off. Turn it on safely: Bulwark opens the scored ports first.', btn: ['Turn it on safely', function () { B.openDrawer('FW-PROFILES'); }] });
    else if (tamper === 'fail') t.push({ key: 'fw', lvl: 'bad', title: 'Firewall', big: 'Tampered', text: 'Something is planted that keeps turning the firewall off.', btn: ['Remove it', function () { B.openDrawer('FW-TAMPER-PERSISTENCE'); }] });
    else if (gpo && gpo !== 'pass') t.push({ key: 'fw', lvl: 'warn', title: 'Firewall', big: 'On', text: 'On, but not locked by Group Policy, so a "firewall off" command would work.', btn: ['Lock it', function () { lockFirewall(); }] });
    else if (fw === 'pass') t.push({ key: 'fw', lvl: 'ok', title: 'Firewall', big: 'Locked', text: 'On, default-deny, enforced by the Bulwark GPO.', btn: ['Details', function () { B.openDrawer('GPO-BULWARK-DC'); }] });
    else t.push({ key: 'fw', lvl: 'unk', title: 'Firewall', big: '?', text: 'Not checked yet.', btn: ['Scan', function () { $('btnScan').click(); }] });
    var av = st('AV-DEFENDER-ON'), ex = st('AV-EXCLUSIONS');
    t.push(av === 'fail' ? { key: 'av', lvl: 'bad', title: 'Defender', big: 'OFF', text: 'Real-time protection is disabled.', btn: ['Turn it on', function () { B.openDrawer('AV-DEFENDER-ON'); }] }
      : ex === 'fail' ? { key: 'av', lvl: 'bad', title: 'Defender', big: 'Excluded', text: 'Exclusions hide files from Defender.', btn: ['Remove exclusions', function () { B.openDrawer('AV-EXCLUSIONS'); }] }
        : av === 'pass' ? { key: 'av', lvl: 'ok', title: 'Defender', big: 'On', text: 'Real-time protection on, no exclusions.', btn: null } : { key: 'av', lvl: 'unk', title: 'Defender', big: '?', text: 'Not checked yet.', btn: null });
    var sn = sentinel();
    t.push(!sn ? { key: 'edr', lvl: 'unk', title: 'EDR (Sentinel)', big: '…', text: 'Loading…', btn: null }
      : sn.healthy ? { key: 'edr', lvl: 'ok', title: 'EDR (Sentinel)', big: 'Watching', text: 'Last check ' + sn.ageSeconds + ' s ago. Auto-reverts firewall/Defender tampering.', btn: ['Alerts', function () { B.goTab('alerts'); }] }
        : { key: 'edr', lvl: 'bad', title: 'EDR (Sentinel)', big: sn.installed ? 'Stopped' : 'Off', text: sn.installed ? 'The watchdog task is not running – it may have been disabled.' : 'Nothing is watching for attacks yet.', btn: [sn.installed ? 'Repair' : 'Turn on', function () { B.openDrawer('EDR-SENTINEL'); }] });
    var h = hot();
    t.push(h.length ? { key: 'alerts', lvl: 'bad', title: 'Alerts', big: h.length, text: 'New: ' + esc(h[h.length - 1].title), btn: ['Review alerts', function () { B.goTab('alerts'); }] }
      : { key: 'alerts', lvl: 'ok', title: 'Alerts', big: '0', text: 'No new high or critical alerts.', btn: ['History', function () { B.goTab('alerts'); }] });
    var list = arr(S.data && S.data.catalog).map(function (c) { return S.res[c.id]; }).filter(function (r) { return r && (r.status === 'pass' || r.status === 'fail' || r.status === 'warn'); });
    var ok = list.filter(function (r) { return r.status === 'pass'; }).length;
    var p1 = list.filter(function (r) { return OPEN[r.status] && r.priority >= 90; }).length;
    t.push({ key: 'progress', lvl: p1 ? 'warn' : list.length ? 'ok' : 'unk', title: 'Hardening', big: list.length ? Math.round(100 * ok / list.length) + '%' : '–', text: list.length ? p1 + ' urgent (P1) item(s) open. ' + ok + ' of ' + list.length + ' checks verified OK.' : 'Run a scan to start.', btn: ['Open Fix list', function () { B.goTab('priorities'); }] });
    return t;
  }
  function probeCheck(id) { for (var i = 0; i < PROBE_CHECK.length; i++) if (PROBE_CHECK[i][0].test(id)) return PROBE_CHECK[i][1]; return 'SCORE-SERVICES'; }

  // ---------------------------------------------------------------- do this next
  function nextActions() {
    var out = [];
    hot().slice(-3).reverse().forEach(function (a) { out.push({ lvl: 'bad', what: 'Investigate alert: ' + a.title, why: (a.response ? 'Auto-response: ' + a.response + '. ' : '') + 'Detected ' + ago(a.time) + '.', btn: ['View', function () { B.goTab('alerts'); }] }); });
    if (S.probes) arr(S.probes.probes).filter(function (x) { return !x.ok; }).slice(0, 2).forEach(function (x) { var id = probeCheck(x.id); out.push({ lvl: 'bad', what: 'Scoring is broken: ' + x.name, why: x.detail + ' – you lose points every round until this is fixed.', btn: ['Fix', function () { B.openDrawer(id); }] }); });
    var open = arr(S.data && S.data.catalog).map(function (c) { return { c: c, r: S.res[c.id] }; }).filter(function (x) { return x.r && x.r.status === 'fail'; }).sort(function (a, b) { return b.r.priority - a.r.priority; });
    open.slice(0, Math.max(0, 7 - out.length)).forEach(function (x) {
      out.push({ lvl: x.r.priority >= 90 ? 'bad' : 'warn', pri: B.pLabel(x.r.priority), what: x.c.title, why: x.r.summary, btn: [x.c.canFix ? 'Fix' : 'How to fix', function () { B.openDrawer(x.c.id); }] });
    });
    return out;
  }

  // ---------------------------------------------------------------- playbook
  function playbook() {
    var d = S.data || {}, sess = d.session || {};
    var start = sess.start ? new Date(sess.start).getTime() : 0;
    var scanned = d.latest && new Date(d.latest.time).getTime() >= start;
    var phase0 = arr(d.catalog).filter(function (c) { return c.phase === 0; });
    var allP0 = scanned && phase0.every(function (c) { return st(c.id) === 'pass'; });
    var backdoors = arr(d.catalog).filter(function (c) { return BACKDOOR.test(c.id); });
    var noBackdoor = scanned && backdoors.every(function (c) { return st(c.id) !== 'fail'; });
    var baseline = arr(d.baselines).some(function (b) { return new Date(b.time).getTime() >= start; });
    return [
      { done: /drop flag/i.test(sess.note || ''), what: 'Mark the drop flag', why: 'Tells Bulwark when the competition started, so it knows which passwords are still the published defaults.', btn: ['Mark now', function () { $('btnDrop').click(); }] },
      { done: !!scanned, what: 'Run a full scan', why: 'About 20 seconds. Finds everything below.', btn: ['Scan all', function () { $('btnScan').click(); }] },
      { done: st('DNS-BACKUP') === 'pass', what: 'Back up DNS', why: 'DNS is scored. With a backup Bulwark restores deleted records or zones in seconds.', btn: ['Back up now', function () { $('btnDnsBackup').click(); }] },
      { done: allP0, what: 'Make sure you are scoring', why: 'Scored DNS record, ports open to everyone, services and WinRM must all be OK.', btn: ['Show me', function () { B.goTab('checklist'); }] },
      { done: ['GPO-BULWARK-DC', 'EDR-SENTINEL', 'FW-PROFILES', 'LOG-SYSMON', 'AV-ASR-RULES'].every(function (id) { return st(id) === 'pass'; }), what: 'Lock down: firewall, EDR, Sysmon, ASR', why: 'Checks Bulwark itself is untampered, removes firewall-off persistence, enforces the firewall by Group Policy, turns on Defender ASR rules, installs Sysmon and starts Sentinel. Scored ports stay open.', btn: ['Lock it', function () { lockFirewall(); }] },
      { done: st('ID-DEFAULT-PASSWORDS') === 'pass', what: 'Change the default passwords', why: 'Everyone knows the packet passwords. Rotate, then submit scored accounts on Quotient PCR.', btn: ['Passwords', function () { B.goTab('passwords'); }] },
      { done: noBackdoor, what: 'Remove backdoors and persistence', why: 'Rogue admins, malicious tasks/services/GPOs, sticky keys, DCSync rights.', btn: ['Fix list', function () { $('filterText').value = ''; B.goTab('priorities'); }] },
      { done: scanned && !safeFixes().length, what: 'Apply all safe fixes', why: 'One click; each fix is guarded and undoable.', btn: ['Fix all safe', function () { fixAllSafe(); }] },
      { done: baseline, what: 'Save a baseline', why: 'From then on every new admin, task, service, port, GPO or DNS change is flagged.', btn: ['Save', function () { $('btnBaseline').click(); }] },
      { done: !!(S.quotient && S.quotient.connected && !S.quotient.error), what: 'Connect to the scoreboard', why: 'Shows real scoring rounds so you can confirm fixes did not cost points.', btn: ['Connect', function () { B.goTab('scoring'); }] }
    ];
  }

  // ---------------------------------------------------------------- render
  var handlers = {};
  function btn(key, spec, cls) { if (!spec) return ''; handlers[key] = spec[1]; return '<button class="' + (cls || '') + '" data-h="' + key + '">' + esc(spec[0]) + '</button>'; }
  function render() {
    if (!S.data) return;
    handlers = {};
    var t = tiles();
    var reds = t.filter(function (x) { return x.lvl === 'bad'; }), ambers = t.filter(function (x) { return x.lvl === 'warn'; });
    var sess = (S.data.session || {}).start;
    $('hero').className = 'hero ' + (reds.length ? 'h-bad' : ambers.length ? 'h-warn' : 'h-ok');
    $('hero').innerHTML = '<div class="hero-main"><div class="hero-title">' + (reds.length ? 'Action needed: ' + reds.length + ' problem' + (reds.length > 1 ? 's' : '') + ' right now' : ambers.length ? 'Mostly good – ' + ambers.length + ' thing' + (ambers.length > 1 ? 's' : '') + ' to tighten' : 'All clear') + '</div>' +
      '<div class="hero-sub">' + (reds.length ? 'Start with: ' + reds.map(function (x) { return x.title; }).join(', ') + '. Each tile below has the button to fix it.' : ambers.length ? 'Nothing is broken. Work through "Do this next".' : 'Scoring is up, defenses are on and nothing new was detected. Re-scan every 15–30 minutes.') + '</div></div>' +
      '<div class="hero-meta">Competition clock: ' + (sess ? ago(sess).replace(' ago', '') + ' since drop flag' : '–') + '<br>Last full scan: ' + (S.data.latest ? ago(S.data.latest.time) : 'never') + '</div>';
    $('tiles').innerHTML = t.map(function (x, i) {
      return '<div class="tile t-' + x.lvl + '"><div class="tile-title">' + esc(x.title) + '</div><div class="tile-big">' + esc(x.big) + '</div><div class="tile-text">' + x.text + '</div>' + btn('tile' + i, x.btn, x.lvl === 'bad' ? 'primary' : '') + '</div>';
    }).join('');
    var n = nextActions();
    $('nextList').innerHTML = n.length ? n.map(function (x, i) {
      return '<div class="next n-' + x.lvl + '">' + (x.pri ? '<span class="pri ' + x.pri + '">' + x.pri + '</span>' : '<span class="pri P1">!</span>') + '<div class="next-body"><div class="next-what">' + esc(x.what) + '</div><div class="muted">' + esc(x.why || '') + '</div></div>' + btn('next' + i, x.btn, i === 0 ? 'primary' : '') + '</div>';
    }).join('') : '<p class="ok">Nothing urgent. Keep the Alerts page open and re-scan regularly.</p>';
    var pb = playbook(), done = pb.filter(function (x) { return x.done; }).length;
    $('playProgress').textContent = done + ' of ' + pb.length + ' done';
    var firstTodo = -1; pb.forEach(function (x, i) { if (!x.done && firstTodo < 0) firstTodo = i; });
    $('playbook').innerHTML = pb.map(function (x, i) {
      return '<div class="play' + (x.done ? ' done' : '') + (i === firstTodo ? ' current' : '') + '"><span class="box">' + (x.done ? '✓' : i + 1) + '</span><div class="next-body"><div class="next-what">' + esc(x.what) + '</div>' + (x.done ? '' : '<div class="muted">' + esc(x.why) + '</div>') + '</div>' + (x.done ? '' : btn('play' + i, x.btn, i === firstTodo ? 'primary' : '')) + '</div>';
    }).join('');
    var sf = safeFixes();
    $('fixSafeText').innerHTML = sf.length ? sf.length + ' problem(s) have a one-click fix that is safe for scoring: ' + sf.slice(0, 6).map(function (c) { return esc(c.title); }).join('; ') + (sf.length > 6 ? '; …' : '') + '. Each runs behind the scoring guard and can be undone from Changes.' : 'No safe automatic fixes are pending.';
    $('btnFixSafe').disabled = !sf.length;
    renderChrome(t);
  }
  function renderChrome(t) {
    t = t || tiles();
    $('pills').innerHTML = t.filter(function (x) { return x.key !== 'progress'; }).map(function (x, i) { return '<button class="pill p-' + x.lvl + '" data-h="pill' + i + '" title="' + esc(x.text.replace(/<[^>]+>/g, '')) + '"><span class="dot"></span>' + esc(x.title) + ': ' + esc(x.big) + '</button>'; }).join('');
    t.filter(function (x) { return x.key !== 'progress'; }).forEach(function (x, i) { handlers['pill' + i] = function () { B.goTab('home'); }; });
    var h = hot();
    document.title = (h.length ? '(' + h.length + ') ' : '') + 'Bulwark';
    var openFails = Object.keys(S.res).filter(function (k) { return S.res[k].status === 'fail'; }).length;
    $('navFix').textContent = openFails; $('navFix').classList.toggle('hidden', !openFails);
    var seen = store.get('bw-bar-seen') || [];
    var crit = alerts().filter(function (a) { return !a.acked && a.severity === 'critical' && seen.indexOf(a.id) < 0; });
    $('alertBar').classList.toggle('hidden', !crit.length);
    var known = store.get('bw-beeped') || [], fresh = crit.filter(function (a) { return known.indexOf(a.id) < 0; });
    if (fresh.length) { if ($('alertSound').checked) beep(); store.set('bw-beeped', known.concat(fresh.map(function (a) { return a.id; })).slice(-500)); }
    if (crit.length) $('alertBarText').textContent = crit.length + ' new critical alert' + (crit.length > 1 ? 's' : '') + ': ' + crit[crit.length - 1].title + (crit[crit.length - 1].response ? ' (auto-fixed: ' + crit[crit.length - 1].response + ')' : '');
  }
  document.addEventListener('click', function (ev) { var k = ev.target.closest && ev.target.closest('[data-h]'); if (k && handlers[k.getAttribute('data-h')]) handlers[k.getAttribute('data-h')](); });
  $('alertBarView').onclick = function () { B.goTab('alerts'); markBarSeen(); };
  $('alertBarAck').onclick = markBarSeen;
  function markBarSeen() { var seen = store.get('bw-bar-seen') || []; alerts().forEach(function (a) { if (a.severity === 'critical') seen.push(a.id); }); store.set('bw-bar-seen', seen.slice(-500)); renderChrome(); }

  // ---------------------------------------------------------------- multi-fix runners
  function runFixes(ids, title, opts) {
    opts = opts || {};
    var log = opts.log || $('fixSafeLog'); if (!opts.stay) B.goTab('home');
    var results = [];
    log.innerHTML = '<p class="muted">' + esc(title) + '…</p>';
    var chain = Promise.resolve();
    ids.forEach(function (id, i) {
      chain = chain.then(function () {
        var c = S.cat[id];
        $('busy').classList.remove('hidden'); $('busyText').textContent = title + ' ' + (i + 1) + '/' + ids.length + ': ' + c.title;
        return B.api('fix', { id: id }).then(function (e) { results.push({ c: c, e: e }); }, function (err) { results.push({ c: c, e: { outcome: 'error', message: err.message } }); })
          .then(function () {
            log.innerHTML = results.map(function (x) { var o = x.e.outcome; return '<div class="fixlog ' + (o === 'verified' || o === 'mitigated' || o === 'noop' ? 'ok' : /^roll|error|regression/.test(o) ? 'bad' : '') + '">' + esc(o === 'verified' ? '✓ fixed' : o === 'noop' ? '✓ already OK' : o === 'mitigated' ? '✓ neutralised' : o === 'rolled-back' ? '↶ rolled back (would have broken scoring)' : o === 'rollback-failed' ? '✗ ROLLBACK FAILED: changes still in place' : o === 'rolled-back-still-broken' ? '↶ rolled back, scoring still failing' : o) + ' – ' + esc(x.c.title) + ' <span class="muted">' + esc(x.e.message || '') + '</span></div>'; }).join('');
          });
      });
    });
    return chain.then(function () {
      $('busy').classList.add('hidden');
      var good = results.filter(function (x) { return /verified|mitigated|noop/.test(x.e.outcome); }).length;
      B.toast(good + ' of ' + results.length + ' fixed and verified.' + (results.length - good ? ' Check the log on Start here.' : ''), 9000);
      return B.load().then(function () { return B.runProbes(true); });
    });
  }
  function fixAllSafe() {
    var sf = safeFixes(); if (!sf.length) return B.toast('No safe automatic fixes pending.');
    if (!confirm('Apply ' + sf.length + ' safe fix(es) one at a time?\n\n' + sf.map(function (c) { return '• ' + c.title; }).join('\n') + '\n\nEach is tested against scoring before and after and rolled back automatically if it breaks anything.')) return;
    runFixes(sf.map(function (c) { return c.id; }), 'Fixing');
  }
  function lockFirewall() {
    var ids = LOCK_STEPS.filter(function (id) { return S.cat[id] && st(id) !== 'pass' && !(st(id) === 'warn' && id === 'FW-TAMPER-PERSISTENCE'); });
    if (!ids.length) return B.toast('Firewall is already locked and Sentinel is running.');
    if (!confirm('Lock the firewall?\n\n' + ids.map(function (id) { return '• ' + S.cat[id].title; }).join('\n') + '\n\nScored DNS, WinRM and ICMP stay open to everyone. Each step is guarded by the scoring probes.')) return;
    runFixes(ids, 'Locking firewall');
  }
  $('btnFixSafe').onclick = fixAllSafe;
  $('btnIrCopy').onclick = function () { var ta = $('irText'); ta.select(); try { document.execCommand('copy'); B.toast('Report copied.'); } catch (e) { B.toast('Select the text and press Ctrl+C.'); } };
  $('btnQuick').onclick = function () {
    var ids = arr(S.data && S.data.catalog).filter(function (c) { return c.phase === 0; }).map(function (c) { return c.id; }).concat(['FW-PROFILES', 'FW-TAMPER-PERSISTENCE', 'AV-DEFENDER-ON', 'AV-EXCLUSIONS', 'EDR-SENTINEL', 'GPO-BULWARK-DC', 'ID-PRIV-GROUPS']);
    B.run('Quick re-check…', function () { return B.api('scan', { ids: ids }); }).then(function () { return B.load(); }).then(function () { B.runProbes(true); if (window.BW2) window.BW2.loadAlerts(true); B.toast('Quick re-check done.'); });
  };

  function beep() {
    try { var C = window.AudioContext || window.webkitAudioContext; var ctx = new C(); [0, 0.25, 0.5].forEach(function (t) { var o = ctx.createOscillator(), g = ctx.createGain(); o.frequency.value = 880; o.connect(g); g.connect(ctx.destination); g.gain.setValueAtTime(0.2, ctx.currentTime + t); o.start(ctx.currentTime + t); o.stop(ctx.currentTime + t + 0.15); }); } catch (e) { }
  }
  $('alertSound').checked = store.get('bw-sound') !== false;
  $('alertSound').onchange = function () { store.set('bw-sound', $('alertSound').checked); if ($('alertSound').checked) beep(); };
  // ---------------------------------------------------------------- DNS backups
  function dnsList() {
    return B.api('dns', { op: 'list' }).then(function (l) {
      l = arr(l);
      $('dnsInfo').innerHTML = l.length ? '<table><tr><th>Backup</th><th>Zones (records)</th></tr>' + l.slice(0, 8).map(function (b) { return '<tr><td>' + fmt(b.time) + '</td><td>' + arr(b.zones).map(function (z) { return esc(z.zone) + ' (' + z.records + ')'; }).join(', ') + '</td></tr>'; }).join('') + '</table>' : '<p class="bad">No DNS backup yet.</p>';
    }).catch(function () { });
  }
  $('btnDnsBackup').onclick = function () { B.run('Backing up DNS…', function () { return B.api('dns', { op: 'backup' }); }).then(function (b) { B.toast('DNS backup ' + b.id + ' saved.'); dnsList(); B.api('scan', { ids: ['DNS-BACKUP'] }).then(B.load); }); };
  $('btnDnsCompare').onclick = function () {
    B.run('Comparing with the last backup…', function () { return B.api('dns', { op: 'compare' }); }).then(function (c) {
      $('dnsInfo').innerHTML = '<p>Compared with backup from ' + fmt(c.time) + ':</p>' + (arr(c.zonesGone).length ? '<div class="notice bad">Zone(s) deleted: ' + arr(c.zonesGone).map(esc).join(', ') + '</div>' : '') +
        (arr(c.missing).length ? '<h4 class="bad">Missing (' + arr(c.missing).length + ')</h4>' + arr(c.missing).map(function (m) { return '<div class="rem">− ' + esc(m.zone + ' ' + m.name + ' ' + m.type + ' ' + m.data) + '</div>'; }).join('') : '<p class="ok">Nothing missing.</p>') +
        (arr(c.extra).length ? '<h4>New since backup (review)</h4>' + arr(c.extra).map(function (m) { return '<div class="add">+ ' + esc(m.zone + ' ' + m.name + ' ' + m.type + ' ' + m.data) + '</div>'; }).join('') : '');
    });
  };
  $('btnDnsRestore').onclick = function () {
    if (!confirm('Restore every DNS record (and zone) that is missing compared with the latest backup?\nExtra records are not touched.')) return;
    B.run('Restoring DNS…', function () { return B.api('dns', { op: 'restore' }); }).then(function (e) { B.toast(e.message, 9000); $('dnsInfo').innerHTML = '<pre>' + esc(arr(e.log).join('\n')) + '</pre>'; B.runProbes(true); });
  };

  // ---------------------------------------------------------------- incident report builder
  function renderIrAlerts() {
    var list = alerts().filter(function (a) { return SEV[a.severity] >= 2; }).slice().reverse();
    $('irAlerts').innerHTML = list.length ? list.slice(0, 40).map(function (a) { return '<label class="irpick"><input type="checkbox" value="' + esc(a.id) + '"' + (!a.acked && SEV[a.severity] >= 3 ? ' checked' : '') + '> <span class="sevtag">' + esc(a.severity) + '</span> ' + esc(a.title) + ' <span class="muted">' + fmt(a.time) + '</span></label>'; }).join('') : '<p class="muted">No medium-or-higher alerts yet.</p>';
  }
  $('btnIrHtml').onclick = function () {
    var ids = Array.prototype.map.call(document.querySelectorAll('#irAlerts input:checked'), function (i) { return i.value; });
    if (!ids.length) return B.toast('Tick at least one alert.');
    window.open('/api/export?fmt=ir&ids=' + encodeURIComponent(ids.join(',')) + '&t=' + encodeURIComponent(document.body.getAttribute('data-token')), '_blank');
  };
  var prevTab = window.BWTab;
  window.BWTab = function (t) { if (prevTab) prevTab(t); if (t === 'changes') dnsList(); if (t === 'export') renderIrAlerts(); };

  window.BW3 = { runFixes: runFixes, fixAllSafe: fixAllSafe, lockFirewall: lockFirewall, safeFixes: safeFixes, LOCK_STEPS: LOCK_STEPS, probeCheck: probeCheck };
  window.BWHome = function () { try { render(); } catch (e) { if (window.console) console.error(e); } if (window.BWSimple) window.BWSimple(); };
  window.BWChrome = function () { try { renderChrome(); } catch (e) { } };
  setInterval(function () { window.BWHome(); }, 15000);
  window.BWHome();
})();
