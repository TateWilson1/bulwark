(function () {
  'use strict';
  var TOKEN = document.body.getAttribute('data-token');
  var S = { data: null, cat: {}, res: {}, probes: null, quotient: null, watch: null, openId: null };
  var PHASES = { 0: 'Phase 0 – Keep scoring', 1: 'Phase 1 – First 15 minutes', 2: 'Phase 2 – First hour', 3: 'Phase 3 – Ongoing hardening', 4: 'Continuous – Detect & respond (re-scan every 15–30 min)' };
  var $ = function (id) { return document.getElementById(id); };
  var arr = function (x) { return x == null ? [] : (Array.isArray(x) ? x : [x]); };
  var esc = function (s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
  var fmtTime = function (t) { if (!t) return ''; var d = new Date(t); return isNaN(d) ? t : d.toLocaleString(); };
  var OPEN = { fail: 1, warn: 1, error: 1 };

  function rawApi(path, body) {
    var opt = { method: body ? 'POST' : 'GET', headers: { 'X-Bulwark-Token': TOKEN, 'Content-Type': 'application/json' } };
    if (body) opt.body = JSON.stringify(body);
    return fetch('/api/' + path, opt).then(function (r) {
      return r.json().then(function (j) { if ((!r.ok && r.status !== 202) || (j && j.error && !('connected' in j))) throw new Error((j && j.error) || r.statusText); return j; });
    });
  }
  // Long actions run in the console's background worker: the server answers 202 with an operation id, and this polls for the
  // result, so every caller still gets the final result from one promise.
  function api(path, body) {
    return rawApi(path, body).then(function poll(j) {
      if (!j || !j.__pending) return j;
      if (j.seconds != null && $('busyText') && !$('busy').classList.contains('hidden')) $('busyText').setAttribute('data-elapsed', j.seconds);
      return new Promise(function (res) { setTimeout(res, 900); }).then(function () { return rawApi('op?id=' + encodeURIComponent(j.__pending)); }).then(poll);
    });
  }
  // In-page confirmation (no browser pop-up). Resolves true/false. Used only where a click cannot be taken back.
  function ask(title, body, okLabel, danger) {
    return new Promise(function (resolve) {
      var o = document.createElement('div'); o.className = 'askov';
      o.innerHTML = '<div class="askbox"><div class="asktitle">' + esc(title) + '</div><div class="askbody">' + String(body || '').split('\n').map(esc).join('<br>') + '</div>' +
        '<div class="askact"><button class="askno">Cancel</button><button class="askyes ' + (danger ? 'danger-fill' : 'primary') + '">' + esc(okLabel || 'Do it') + '</button></div></div>';
      document.body.appendChild(o);
      var done = function (v) { o.remove(); document.removeEventListener('keydown', key); resolve(v); };
      var key = function (e) { if (e.key === 'Escape') done(false); if (e.key === 'Enter') done(true); };
      o.querySelector('.askno').onclick = function () { done(false); };
      o.querySelector('.askyes').onclick = function () { done(true); };
      o.onclick = function (e) { if (e.target === o) done(false); };
      document.addEventListener('keydown', key);
      o.querySelector('.askyes').focus();
    });
  }
  function busy(on, text) { $('busy').classList.toggle('hidden', !on); if (text) $('busyText').textContent = text; }
  function toast(msg, ms) { var t = $('toast'); t.textContent = msg; t.classList.remove('hidden'); clearTimeout(toast.h); toast.h = setTimeout(function () { t.classList.add('hidden'); }, ms || 6000); }
  function run(text, fn) { busy(true, text); return fn().then(function (x) { busy(false); return x; }, function (e) { busy(false); toast('Error: ' + e.message, 9000); throw e; }); }
  function pLabel(p) { return p >= 90 ? 'P1' : p >= 60 ? 'P2' : p >= 30 ? 'P3' : 'P4'; }
  var LABELS = { fail: 'Fix', warn: 'Review', pass: 'OK', info: 'Info', skip: 'N/A', error: 'Error', unscanned: 'Not checked' };
  function label(st) { return LABELS[st] || st; }
  var RISK = {
    none: ['safe', 'Safe for scoring'], low: ['safe', 'Safe for scoring (guarded)'],
    medium: ['watch', 'Could affect scoring – watch the Scoring page after'], high: ['danger', 'Likely affects scoring – read the note first']
  };

  // ------------------------------------------------------------ state
  function load() {
    return api('state').then(function (d) {
      S.data = d; S.cat = {}; S.res = {};
      arr(d.catalog).forEach(function (c) { S.cat[c.id] = c; });
      if (d.latest) arr(d.latest.results).forEach(function (r) { S.res[r.id] = r; });
      if (!S.probes && d.probes) S.probes = d.probes;
      renderAll();
    });
  }
  function mergeResult(r) { if (r && r.id) { S.res[r.id] = r; } }

  function renderAll() {
    var d = S.data;
    var preview = document.body.getAttribute('data-preview') === '1';
    $('hostLabel').textContent = (preview ? 'PREVIEW (read-only) · ' : '') + (d.latest && d.latest.host || d.host) + ' · ' + (d.profile && d.profile.name || '');
    var results = Object.keys(S.res).map(function (k) { return S.res[k]; });
    var counted = results.filter(function (r) { return r.status === 'pass' || r.status === 'fail' || r.status === 'warn'; });
    var pass = counted.filter(function (r) { return r.status === 'pass'; }).length;
    $('kpiPosture').textContent = counted.length ? Math.round(100 * pass / counted.length) + '%' : 'scan';
    $('kpiP1').textContent = results.filter(function (r) { return OPEN[r.status] && r.priority >= 90; }).length;
    $('scanTime').textContent = d.latest ? 'Last full scan ' + fmtTime(d.latest.time) + (d.latest.updated ? ' · updated ' + fmtTime(d.latest.updated) : '') : 'No scan yet – press Scan all.';
    var cats = {}; arr(d.catalog).forEach(function (c) { cats[c.category] = 1; });
    var sel = $('filterCat'), cur = sel.value;
    sel.innerHTML = '<option value="">All categories</option>' + Object.keys(cats).sort().map(function (c) { return '<option>' + esc(c) + '</option>'; }).join('');
    sel.value = cur;
    renderFindings(); renderChecklist(); renderJournal(); renderBaselines(); renderIrPick();
    if (S.openId) openDrawer(S.openId);
    if (window.BWHome) window.BWHome();
  }

  // ------------------------------------------------------------ priorities
  function renderFindings() {
    var q = $('filterText').value.toLowerCase(), cat = $('filterCat').value, showPass = $('showPassing').checked;
    var rows = arr(S.data.catalog).map(function (c) { return { c: c, r: S.res[c.id] }; }).filter(function (x) {
      if (!x.r) return showPass;
      if (!showPass && !OPEN[x.r.status]) return false;
      if (cat && x.c.category !== cat) return false;
      if (q && (x.c.title + ' ' + x.c.id + ' ' + x.r.summary + ' ' + arr(x.r.items).join(' ')).toLowerCase().indexOf(q) < 0) return false;
      return true;
    });
    rows.sort(function (a, b) { return ((b.r && b.r.priority) || 0) - ((a.r && a.r.priority) || 0) || a.c.phase - b.c.phase; });
    $('findings').innerHTML = rows.length ? rows.map(function (x) {
      var st = x.r ? x.r.status : 'unscanned', open = x.r && OPEN[st];
      return '<div class="item" data-id="' + esc(x.c.id) + '">' +
        '<div class="pri ' + (open ? pLabel(x.r.priority) : 'P4') + '">' + (open ? pLabel(x.r.priority) : '–') + '</div>' +
        '<div class="status s-' + esc(st) + '">' + esc(label(st)) + '</div>' +
        '<div><div class="title">' + esc(x.c.title) + '</div><div class="sub">' + esc(x.r ? x.r.summary : 'Not scanned') + '</div></div>' +
        '<div class="chips"><span class="chip">' + esc(x.c.category) + '</span><span class="chip">' + esc(x.c.severity) + '</span>' +
        (x.c.canFix ? '<span class="chip fix">auto-fix</span>' : '<span class="chip">guided</span>') +
        (x.c.scoring === 'medium' || x.c.scoring === 'high' ? '<span class="chip risk-' + x.c.scoring + '">' + (x.c.scoring === 'high' ? 'likely affects scoring' : 'may affect scoring') + '</span>' : '') + '</div></div>';
    }).join('') : '<div class="card">' + (S.data.latest ? 'Nothing open. Every scanned control passes.' : 'Press <b>Scan all</b> to discover issues.') + '</div>';
  }

  // ------------------------------------------------------------ checklist
  function renderChecklist() {
    var by = {}; arr(S.data.catalog).forEach(function (c) { (by[c.phase] = by[c.phase] || []).push(c); });
    $('phases').innerHTML = Object.keys(by).sort().map(function (ph) {
      var list = by[ph].filter(function (c) { var r = S.res[c.id]; return !r || (r.status !== 'info' && r.status !== 'skip'); });
      var done = list.filter(function (c) { return S.res[c.id] && S.res[c.id].status === 'pass'; }).length;
      var pct = list.length ? Math.round(100 * done / list.length) : 0;
      return '<div class="phase card"><h3><span>' + esc(PHASES[ph] || ('Phase ' + ph)) + '</span><span class="muted">' + done + ' / ' + list.length + ' verified</span></h3>' +
        '<div class="bar"><span style="width:' + pct + '%"></span></div>' +
        list.sort(function (a, b) { return ((S.res[b.id] || {}).priority || 0) - ((S.res[a.id] || {}).priority || 0); }).map(function (c) {
          var r = S.res[c.id], ok = r && r.status === 'pass';
          return '<div class="check' + (ok ? ' done' : '') + '" data-id="' + esc(c.id) + '"><span class="box">' + (ok ? '✓' : '') + '</span><span class="t">' + esc(c.title) +
            '</span><span class="status s-' + esc(r ? r.status : 'skip') + '" style="width:72px">' + esc(r ? label(r.status) : 'To do') + '</span></div>';
        }).join('') + '</div>';
    }).join('') + '<p class="muted">Items tick only when a live system check passes. Use Verify in an item to re-test it after a manual change.</p>';
  }

  // ------------------------------------------------------------ detail drawer
  function lastFixFor(id) {
    var j = arr(S.data.journal), undone = {};
    j.forEach(function (e) { if (e.type === 'undo' && e.outcome !== 'partial') undone[e.target] = 1; });
    for (var i = j.length - 1; i >= 0; i--) {
      var e = j[i];
      if (e.type === 'fix' && e.checkId === id) return (!undone[e.journalId] && !e.undone && arr(e.undo).length) ? e : null;
    }
    return null;
  }
  function openDrawer(id) {
    var c = S.cat[id], r = S.res[id] || {}; if (!c) return;
    S.openId = id;
    var undo = lastFixFor(id);
    var risk = c.scoring === 'medium' || c.scoring === 'high';
    var rk = RISK[c.scoring] || RISK.low;
    var st = r.status || 'unscanned';
    var todo = c.canFix && OPEN[st] ? 'Press <b>' + esc(c.fixLabel || 'Apply fix') + '</b>. Bulwark tests scoring before and after and undoes the change by itself if anything scored breaks. It then re-checks this item and marks it OK only if the problem is really gone.' + (c.manual ? ' If you prefer to do it by hand, follow the steps below.' : '')
      : OPEN[st] ? 'There is no one-click fix for this. Follow the steps below, then press <b>Verify now</b>.' : st === 'pass' ? 'Nothing to do. This was verified by a live check' + (r.time ? ' at ' + fmtTime(r.time) : '') + '.' : 'Press <b>Verify now</b> to check it.';
    var html = '<div class="card-head"><h2>' + esc(c.title) + '</h2><button id="dClose">Close</button></div>' +
      '<div class="muted">' + esc(c.category) + ' · ' + esc(c.severity) + ' severity · ' + esc(PHASES[c.phase] || '') + ' · ' + esc(c.id) + '</div>' +
      '<div class="notice ' + (st === 'pass' ? 'good' : OPEN[st] ? 'bad' : '') + '"><b>' + esc(label(st).toUpperCase()) + '</b> – ' + esc(r.summary || 'Not checked yet') + (r.time ? ' <span class="muted">(checked ' + fmtTime(r.time) + ')</span>' : '') + '</div>' +
      '<div class="dsec"><h4>1. What’s wrong</h4>' + (arr(r.items).length ? '<pre>' + esc(arr(r.items).join('\n')) + '</pre>' : '<p class="muted">' + esc(r.summary || 'No evidence recorded.') + '</p>') + '</div>' +
      '<div class="dsec"><h4>2. Why it matters</h4><p>' + esc(c.description) + '</p>' + (arr(c.attack).length ? '<p class="muted">Attack techniques (MITRE ATT&amp;CK): ' + arr(c.attack).map(esc).join(', ') + '</p>' : '') + '</div>' +
      '<div class="dsec"><h4>3. What to do</h4><p>' + todo + '</p>' +
      '<div class="btns">' + (c.canFix && OPEN[st] ? '<button id="dFix" class="primary big">' + esc(c.fixLabel || 'Apply fix') + '</button>' : '') + '<button id="dVerify">Verify now</button>' +
      (undo ? '<button id="dUndo" class="danger">Undo my last fix (' + fmtTime(undo.time) + ')</button>' : '') + '</div>' +
      (c.manual ? '<details' + (c.canFix ? '' : ' open') + '><summary>Manual steps</summary><pre>' + esc(c.manual) + '</pre></details>' : '') + '</div>' +
      '<div class="dsec"><h4>4. Effect on scoring</h4><div class="riskline r-' + rk[0] + '">' + esc(rk[1]) + '</div>' + (c.scoringNote ? '<p>' + esc(c.scoringNote) + '</p>' : '') +
      (c.irreversible ? '<div class="notice risk">This fix cannot be undone automatically.</div>' : '') +
      (c.reboot ? '<div class="notice risk">Needs a reboot for full effect. Reboot between scoring rounds: DNS and WinRM are down for 1–2 minutes.</div>' : '') + '</div>';
    $('drawerBody').innerHTML = html;
    $('drawer').classList.remove('hidden');
    $('dClose').onclick = closeDrawer;
    $('dVerify').onclick = function () { verify([id]); };
    if ($('dFix')) $('dFix').onclick = function () { fix(c); };
    if ($('dUndo')) $('dUndo').onclick = function () { undoFix(undo); };
  }
  function closeDrawer() { S.openId = null; $('drawer').classList.add('hidden'); }

  // ------------------------------------------------------------ actions
  function verify(ids) {
    return run('Verifying…', function () { return api('scan', { ids: ids }); }).then(function (x) { arr(x.results).forEach(mergeResult); renderAll(); toast('Verified: ' + arr(x.results).map(function (r) { return r.id + ' ' + r.status; }).join(', ')); });
  }
  function fix(c) {
    var msg = 'Apply "' + c.fixLabel + '" for ' + c.title + '?\n\nScoring risk: ' + c.scoring + (c.scoringNote ? '\n' + c.scoringNote : '') + (c.irreversible ? '\n\nThis cannot be undone automatically.' : '\n\nThe scoring guard rolls back automatically if a probe regresses.');
    (c.irreversible ? ask('Apply this fix?', msg, 'Apply', true) : Promise.resolve(true)).then(function (yes) { if (!yes) return;
    var round = S.quotient && S.quotient.connected && S.quotient.round;
    run('Applying fix with scoring guard…', function () { return api('fix', { id: c.id }); }).then(function (e) {
      if (e.result) mergeResult(e.result);
      var kind = e.outcome === 'verified' ? 'Verified fixed' : e.outcome === 'rolled-back' ? 'ROLLED BACK by scoring guard' : e.outcome === 'rollback-failed' ? 'ROLLBACK FAILED (changes still in place)' : e.outcome === 'rolled-back-still-broken' ? 'Rolled back, but scoring still failing' : e.outcome;
      toast(kind + ': ' + (e.message || ''), 12000);
      if (round && !/^rolled-back/.test(e.outcome) && e.outcome !== 'noop') { addWatch(window.BWWatch.startWatch(e.journalId, c.title, round, S.quotient.services)); }
      return load();
    }); });
  }
  function undoFix(e) {
    run('Undoing…', function () { return api('undo', { journalId: e.journalId }); }).then(function (u) { toast('Undo ' + u.outcome + ': ' + arr(u.log).join('; '), 10000); return load(); });
  }
  $('btnScan').onclick = function () { run('Scanning (about 30–60 s)…', function () { return api('scan', {}); }).then(function () { return load(); }).then(function () { toast('Scan complete.'); }); };
  $('btnBaseline').onclick = function () {
    var n = 'After hardening ' + new Date().toLocaleTimeString();
    run('Saving baseline…', function () { return api('baseline', { name: n }); }).then(function (b) { toast('Baseline saved: ' + b.name); return load(); });
  };
  $('btnDrop').onclick = function () {
    run('Saving…', function () { return api('session', {}); }).then(function () { return verify(['ID-DEFAULT-PASSWORDS']); });
  };

  // ------------------------------------------------------------ scoring
  function runProbes(quiet) {
    var p = api('probe', {}).then(function (x) { S.probes = x; renderProbes(); });
    return quiet ? p.catch(function () { }) : run('Running scoring probes…', function () { return p; });
  }
  function renderProbes() {
    var x = S.probes; if (!x) return;
    if (window.BWHome) window.BWHome();
    $('kpiProbes').innerHTML = '<span class="' + (x.ok ? 'ok' : 'bad') + '">' + x.passed + '/' + x.total + '</span>';
    $('probes').innerHTML = '<p class="muted">Run ' + fmtTime(x.time) + ((Date.now() - new Date(x.time).getTime()) > 300000 ? ' <b class="bad">(STALE: over 5 minutes old)</b>' : '') + '. Local checks on this DC with your credentials: they are not the scorer. Actual scoring is the Quotient panel.' + (x.missing ? ' <b class="bad">' + x.missing + ' expected probe(s) MISSING.</b>' : '') + (x.unknown ? ' ' + x.unknown + ' UNKNOWN.' : '') + '</p><table><tr><th></th><th>Service</th><th>Probe</th><th>Detail</th></tr>' + arr(x.probes).map(function (p) {
      return '<tr><td class="' + (p.ok ? 'ok' : 'bad') + '">' + (p.ok ? 'OK' : String(p.state || 'fail').toUpperCase()) + '</td><td>' + esc(p.service) + '</td><td>' + esc(p.name) + '</td><td class="muted">' + esc(p.detail) + '</td></tr>';
    }).join('') + '</table>';
  }
  $('btnProbe').onclick = function () { runProbes(false); };
  setInterval(function () { if ($('autoProbe').checked) runProbes(true); }, 60000);

  function snapshotQ() { var m = {}; if (S.quotient) arr(S.quotient.services).forEach(function (s) { m[s.name] = s.up; }); return m; }
  function refreshQ() { return api('quotient').then(function (q) { S.quotient = q; renderQ(); renderWatch(); }).catch(function () { }); }
  function renderQ() {
    var q = S.quotient;
    if (window.BWHome) window.BWHome();
    if (!q || !q.connected) { $('kpiQuotient').textContent = 'off'; $('quotient').innerHTML = ''; $('qForm').classList.remove('hidden'); return; }
    $('qForm').classList.add('hidden');
    if (q.error) { $('quotient').innerHTML = '<div class="notice bad">' + esc(q.error) + '</div>'; $('kpiQuotient').textContent = 'error'; return; }
    var f = (q.filter || '').toLowerCase();
    var svc = arr(q.services);
    var mine = svc.filter(function (s) { return !f || s.name.toLowerCase().indexOf(f) >= 0; });
    var down = mine.filter(function (s) { return s.up === false; }).length;
    $('kpiQuotient').innerHTML = '<span class="' + (down ? 'bad' : 'ok') + '">' + (mine.length - down) + '/' + mine.length + ' up</span> <span class="muted" style="font-size:12px">r' + q.round + '</span>';
    $('quotient').innerHTML = '<p class="muted">' + esc(q.team) + ' at ' + esc(q.url) + ' · round ' + q.round + ' · highlighted: services matching "' + esc(q.filter) + '" <button id="qOff">Disconnect</button></p>' +
      '<table><tr><th>Service</th><th>Now</th><th>Uptime</th><th>SLA</th><th>Last rounds</th></tr>' + svc.map(function (s) {
        var hl = !f || s.name.toLowerCase().indexOf(f) >= 0;
        return '<tr style="' + (hl ? 'font-weight:600' : 'opacity:.7') + '"><td>' + esc(s.name) + '</td><td class="' + (s.up ? 'ok' : s.up === false ? 'bad' : '') + '">' + (s.up ? 'UP' : s.up === false ? 'DOWN' : '?') + '</td><td>' + s.uptime + '%</td><td>' + esc(s.slas) + '</td><td><div class="dots">' +
          arr(s.history).slice().sort(function (a, b) { return a.round - b.round; }).map(function (h) { return '<span class="dot ' + (h.up ? 'up' : h.up === false ? 'down' : '') + '" title="round ' + h.round + '"></span>'; }).join('') + '</div></td></tr>';
      }).join('') + '</table>';
    $('qOff').onclick = function () { api('quotient/disconnect', {}).then(function (x) { S.quotient = x; renderQ(); }); };
  }
  // Change watches are kept per journal entry in localStorage, so a page refresh or a later change does not lose them, and
  // every round observed since the change is remembered (a DOWN in an intervening round stays visible).
  var WKEY = 'bw-watches';
  function loadWatches() { try { return JSON.parse(localStorage.getItem(WKEY) || '[]'); } catch (e) { return []; } }
  function saveWatches(l) { try { localStorage.setItem(WKEY, JSON.stringify(l)); } catch (e) { } }
  function addWatch(w) { var l = loadWatches().filter(function (x) { return x.journalId !== w.journalId; }); l.push(w); saveWatches(l.slice(-10)); renderWatch(); }
  function renderWatch() {
    var q = S.quotient, l = loadWatches();
    if (!l.length) { $('watch').innerHTML = ''; return; }
    var live = q && q.connected && !q.error;
    var html = l.map(function (w) {
      var ev = live ? window.BWWatch.evalWatch(w, q.services) : null;
      var cls = !ev ? 'risk' : ev.state === 'broke' ? 'bad' : ev.state === 'settled' ? 'good' : 'risk';
      return '<div class="notice ' + cls + '"><b>Change watch:</b> ' + esc(w.title) + ' (journal ' + esc(w.journalId) + ') applied during round ' + w.round + '. ' +
        (ev ? esc(window.BWWatch.describe(w, ev)) + (q.round ? ' Latest round ' + q.round + '.' : '') : 'Quotient not connected: cannot evaluate.') +
        ' <button data-wclear="' + esc(w.journalId) + '">Dismiss</button></div>';
    }).join('');
    if (live) saveWatches(l);   // keep the rounds observed so far
    $('watch').innerHTML = html;
  }
  $('watch').onclick = function (ev) { var id = ev.target.getAttribute && ev.target.getAttribute('data-wclear'); if (!id) return; saveWatches(loadWatches().filter(function (x) { return x.journalId !== id; })); renderWatch(); };
  $('qForm').onsubmit = function (ev) {
    ev.preventDefault();
    run('Connecting to scoring engine…', function () { return api('quotient/connect', { url: $('qUrl').value || $('qUrl').placeholder, username: $('qUser').value, password: $('qPass').value }); })
      .then(function (q) { $('qPass').value = ''; S.quotient = q; if (q.error) toast(q.error, 9000); renderQ(); });
  };
  $('btnQRefresh').onclick = refreshQ;
  setInterval(function () { if (S.quotient && S.quotient.connected) refreshQ(); }, 20000);

  // ------------------------------------------------------------ changes
  function renderJournal() {
    var undone = {}; arr(S.data.journal).forEach(function (e) { if (e.type === 'undo' && e.outcome !== 'partial') undone[e.target] = 1; });
    var j = arr(S.data.journal).slice().reverse();
    $('journal').innerHTML = j.length ? j.map(function (e) {
      var canUndo = e.type === 'fix' && !undone[e.journalId] && !e.undone && arr(e.undo).length;
      return '<div class="jrow"><div><b>' + esc(e.type) + '</b> ' + esc(e.title || e.checkId) + ' – <span class="' + (e.outcome === 'verified' || e.outcome === 'undone' || e.outcome === 'saved' ? 'ok' : /^roll|error|regression|partial/.test(e.outcome) ? 'bad' : '') + '">' + esc(e.outcome) + '</span>' +
        (undone[e.journalId] ? ' <span class="chip">undone</span>' : '') + (canUndo ? ' <button data-undo="' + esc(e.journalId) + '">Undo</button>' : '') + '</div>' +
        '<div class="sub">' + fmtTime(e.time) + ' · ' + esc(e.user) + (e.preProbes ? ' · probes ' + esc(e.preProbes) + ' → ' + esc(e.postProbes) : '') + '</div>' +
        (e.message ? '<div class="sub">' + esc(e.message) + '</div>' : '') + (arr(e.log).length ? '<div class="sub">' + esc(arr(e.log).join('; ')) + '</div>' : '') + '</div>';
    }).join('') : '<p class="muted">No changes recorded yet.</p>';
  }
  $('journal').onclick = function (ev) {
    var id = ev.target.getAttribute && ev.target.getAttribute('data-undo'); if (!id) return;
    var e = arr(S.data.journal).filter(function (x) { return x.journalId === id; })[0]; if (e) undoFix(e);
  };
  function renderBaselines() {
    var b = arr(S.data.baselines);
    var opts = b.map(function (x) { return '<option value="' + esc(x.id) + '">' + esc(x.name) + ' (' + fmtTime(x.time) + ')</option>'; }).join('');
    var f = $('diffFrom').value, t = $('diffTo').value;
    $('diffFrom').innerHTML = opts; $('diffTo').innerHTML = '<option value="live">Live system (now)</option>' + opts;
    if (f) $('diffFrom').value = f; if (t) $('diffTo').value = t;
    $('baselines').innerHTML = b.length ? b.length + ' baseline(s) saved. Drift checks compare against the newest one.' : 'No baselines yet. Save one right after your first hardening pass; drift checks then flag every new admin, task, service, port, GPO and DNS change.';
  }
  $('btnDiff').onclick = function () {
    if (!$('diffFrom').value) return toast('Save a baseline first.');
    run('Comparing…', function () { return api('diff', { from: $('diffFrom').value, to: $('diffTo').value }); }).then(function (d) {
      var secs = d.sections || {};
      $('diff').innerHTML = '<p><b>' + d.changes + '</b> change(s) from ' + esc(d.from.name) + ' to ' + esc(d.to.name) + '</p>' + Object.keys(secs).map(function (k) {
        var s = secs[k], a = arr(s.added), r = arr(s.removed), c = arr(s.changed);
        if (!a.length && !r.length && !c.length) return '';
        return '<div class="diffsec"><h4>' + esc(k) + '</h4>' + a.map(function (e) { return '<div class="add">+ ' + esc(e.k) + (e.v && e.v !== e.k ? ' <span class="muted">' + esc(e.v) + '</span>' : '') + '</div>'; }).join('') +
          r.map(function (e) { return '<div class="rem">− ' + esc(e.k) + '</div>'; }).join('') +
          c.map(function (e) { return '<div class="chg">~ ' + esc(e.k) + ': <span class="muted">' + esc(e.old) + '</span> → ' + esc(e.new) + '</div>'; }).join('') + '</div>';
      }).join('');
    });
  };

  // ------------------------------------------------------------ export + IR starter
  Array.prototype.forEach.call(document.querySelectorAll('[data-fmt]'), function (a) {
    a.onclick = function (ev) { ev.preventDefault(); window.open('/api/export?fmt=' + a.getAttribute('data-fmt') + '&t=' + encodeURIComponent(TOKEN), '_blank'); };
  });
  function renderIrPick() {
    var open = arr(S.data.catalog).filter(function (c) { var r = S.res[c.id]; return r && OPEN[r.status] && /Drift|Persistence|Accounts/.test(c.category); });
    $('irPick').innerHTML = open.length ? open.map(function (c) { return '<label class="irpick"><input type="checkbox" value="' + esc(c.id) + '"> ' + esc(c.title) + '</label>'; }).join('') : '<p class="muted">No open detection or persistence findings.</p>';
    $('irPick').onchange = buildIr;
  }
  function buildIr() {
    var ids = Array.prototype.map.call(document.querySelectorAll('#irPick input:checked'), function (i) { return i.value; });
    var host = (S.data.latest && S.data.latest.host) || S.data.host, p = S.data.profile || {}, dc = p.dc || {};
    var lines = ['INCIDENT REPORT – Team ' + (p.team || '?'), 'Prepared: ' + new Date().toLocaleString(), '', '1. SUMMARY', '<one paragraph: what happened>', '',
      '2. AFFECTED SYSTEM', host + ' (' + dc.internalIp + ' / public ' + dc.publicIp + '), domain ' + dc.domain, '',
      '3. TIMELINE (CST) AND INDICATORS', 'Source IP(s): <from Security 4624/4625, firewall log>', 'Destination: ' + dc.internalIp];
    ids.forEach(function (id) { var c = S.cat[id], r = S.res[id]; lines.push('- [' + fmtTime(r.time) + '] ' + c.title + ': ' + r.summary); arr(r.items).slice(0, 15).forEach(function (i) { lines.push('    ' + i); }); lines.push('    ATT&CK: ' + arr(c.attack).join(', ')); });
    var al = window.BWAlertsForIr ? window.BWAlertsForIr() : [];
    if (al.length) {
      lines.push('', 'Sentinel detections (unacknowledged, medium+):');
      al.slice(-25).forEach(function (a) {
        var d = a.details || {};
        lines.push('- [' + fmtTime(a.time) + '] ' + a.severity.toUpperCase() + ' ' + a.title + ' (' + a.attack + ')' + (d.sourceIp ? ' source ' + d.sourceIp : '') + (d.user || d.by ? ' by ' + (d.user || d.by) : '') + (a.response ? ' -> auto-response: ' + a.response : ''));
        if (d.commandLine) lines.push('    cmd: ' + d.commandLine);
      });
    }
    lines.push('', '4. ACCOUNTS / PASSWORDS COMPROMISED', '<list>', '', '5. IMPACT', '<services affected, data accessed, scoring impact>', '', '6. REMEDIATION PERFORMED');
    arr(S.data.journal).filter(function (e) { return e.type === 'fix' && ids.indexOf(e.checkId) >= 0; }).forEach(function (e) { lines.push('- ' + fmtTime(e.time) + ' ' + e.title + ': ' + e.outcome + ' – ' + (e.message || '')); });
    lines.push('', '7. FURTHER PLAN', '<monitoring, password rotation, follow-up>');
    $('irText').value = lines.join('\n');
  }
  window.BWIrFromAlert = function (a) {
    var p = S.data.profile || {}, dc = p.dc || {}, d = a.details || {};
    var det = Object.keys(d).map(function (k) { return '    ' + k + ': ' + (typeof d[k] === 'object' ? JSON.stringify(d[k]) : d[k]); });
    var related = arr(S.data.journal).filter(function (e) { return (e.type === 'auto' || e.type === 'fix' || e.type === 'response') && new Date(e.time) >= new Date(a.time); }).slice(0, 10);
    var lines = ['INCIDENT REPORT – Team ' + (p.team || '?'), 'Prepared: ' + new Date().toLocaleString(), '', '1. SUMMARY',
      a.title + ' (' + a.attack + ') was detected on ' + ((S.data.latest && S.data.latest.host) || S.data.host) + ' at ' + fmtTime(a.time) + '. <add what you found>', '',
      '2. AFFECTED SYSTEM', ((S.data.latest && S.data.latest.host) || S.data.host) + ' (' + dc.internalIp + ' / public ' + dc.publicIp + '), domain ' + dc.domain, '',
      '3. TIMELINE (CST) AND INDICATORS', '- ' + fmtTime(a.time) + ' ' + a.severity.toUpperCase() + ': ' + a.title + ' [' + a.rule + ', MITRE ' + a.attack + ']'].concat(det)
      .concat(['    Source IP: ' + (d.sourceIp || '<from Security 4624/4625 or firewall log>'), '    Destination: ' + dc.internalIp, '', '4. ACCOUNTS / PASSWORDS COMPROMISED', (d.user || d.by || d.account || '<list>'), '', '5. IMPACT', '<services affected, data accessed, scoring impact>', '', '6. REMEDIATION PERFORMED'])
      .concat(a.response ? ['- ' + fmtTime(a.detected) + ' Bulwark Sentinel auto-response: ' + a.response] : [])
      .concat(related.map(function (e) { return '- ' + fmtTime(e.time) + ' ' + (e.title || e.checkId) + ': ' + e.outcome + (e.message ? ' – ' + e.message : ''); }))
      .concat(['', '7. FURTHER PLAN', '<monitoring, password rotation, follow-up>']);
    $('irText').value = lines.join('\n');
    $('irText').scrollIntoView();
  };

  // ------------------------------------------------------------ wiring
  function goTab(t) {
    var btn = document.querySelector('.tabs button[data-tab="' + t + '"]'); if (!btn) return;
    Array.prototype.forEach.call(document.querySelectorAll('.tabs button'), function (b) { b.classList.toggle('active', b === btn); });
    Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (s) { s.classList.toggle('hidden', s.id !== 'tab-' + t); });
    window.scrollTo(0, 0);
    if (t === 'scoring' && !S.probes) runProbes(false);
    if (window.BWTab) window.BWTab(t);
  }
  $('tabs').onclick = function (ev) { var b = ev.target.closest && ev.target.closest('button[data-tab]'); if (b) goTab(b.getAttribute('data-tab')); };
  ['filterText', 'filterCat', 'showPassing'].forEach(function (id) { $(id).oninput = renderFindings; $(id).onchange = renderFindings; });
  document.addEventListener('click', function (ev) {
    var el = ev.target.closest && ev.target.closest('.item, .check'); if (el && !ev.target.closest('.drawer')) openDrawer(el.getAttribute('data-id'));
  });
  $('drawer').onclick = function (ev) { if (ev.target === $('drawer')) closeDrawer(); };
  document.addEventListener('keydown', function (ev) { if (ev.key === 'Escape') closeDrawer(); });

  window.BW = { ask: ask, api: api, run: run, toast: toast, esc: esc, arr: arr, fmtTime: fmtTime, S: S, load: load, openDrawer: openDrawer, OPEN: OPEN, goTab: goTab, runProbes: runProbes, refreshQ: refreshQ, label: label, pLabel: pLabel, renderAll: renderAll };
  run('Loading…', load).then(function () { if (S.data.profile && S.data.profile.quotient) $('qUrl').placeholder = S.data.profile.quotient.competitionUrl || ''; runProbes(true); refreshQ(); });
})();
