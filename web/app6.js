// Expert view: Deep scans page (PingCastle, Locksmith, Autoruns, Trawler, Hayabusa).
(function () {
  'use strict';
  var B = window.BW; if (!B) return;
  var $ = function (id) { return document.getElementById(id); };
  var esc = B.esc, arr = B.arr, fmt = B.fmtTime;
  var SEV = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  var X = null, timer = null;

  function load(quiet) {
    var p = B.api('deepscan', { op: 'results' }).then(function (x) { X = x; render(); });
    return quiet ? p.catch(function () { }) : B.run('Loading deep-scan results…', function () { return p; });
  }
  function render() {
    var s = (X && X.status) || {};
    $('deepState').innerHTML = s.state === 'running' ? '<span class="spinner"></span> running: ' + esc(s.current || '') : s.finished ? 'last finished ' + fmt(s.finished) : '';
    $('deepTools').innerHTML = '<table><tr><th>Tool</th><th>Installed</th><th>Last run</th><th>Time</th><th>Findings</th><th>Note</th><th></th></tr>' + arr(s.tools).map(function (t) {
      return '<tr><td><b>' + esc(t.title) + '</b></td><td class="' + (t.installed ? 'ok' : 'bad') + '">' + (t.installed ? 'yes ' + esc(t.version || '') : t.staged ? 'downloaded, not unpacked' : 'no') + '</td><td>' + esc(t.lastRun ? fmt(t.lastRun) : '–') + '</td><td>' + (t.seconds != null ? t.seconds + ' s' : '') + '</td><td>' + (t.lastRun ? t.findings : '') + '</td><td class="muted">' + (t.status ? '<b class="' + (t.status === 'clean' || t.status === 'findings' ? 'ok' : 'bad') + '">' + esc({ clean: 'completed, 0 findings', findings: 'completed', partial: 'PARTIAL', failed: 'FAILED', timeout: 'TIMED OUT' }[t.status] || t.status) + '</b> ' : '') + esc(t.error ? 'ERROR: ' + t.error : t.note || '') + (t.lastGood && t.status !== 'clean' && t.status !== 'findings' ? ' · last successful run ' + esc(fmt(t.lastGood.time)) + ' (' + t.lastGood.findings + ' finding(s), shown below)' : '') + '</td><td>' +
        (t.installed && s.state !== 'running' ? '<button data-run="' + esc(t.name) + '">Run</button>' : '') + '</td></tr>';
    }).join('') + '</table>' + '<h4>Hand tools (Sysinternals)</h4><p class="muted">For looking around yourself. Opens on this server\'s desktop.</p><div class="toolbar">' + arr(s.hand).map(function (h) { return '<button data-launch="' + esc(h.name) + '" title="' + esc(h.title) + '">' + esc((h.title || h.name).split(' (')[0].split(' - ')[0]) + '</button>'; }).join('') + '</div>' + (X && X.pingcastleScores ? '<p>PingCastle score (lower is better): <b>' + X.pingcastleScores.global + '</b>/100 · stale objects ' + X.pingcastleScores.stale + ' · privileged accounts ' + X.pingcastleScores.privileged + ' · trusts ' + X.pingcastleScores.trust + ' · anomalies ' + X.pingcastleScores.anomaly + '</p>' : '');
    var by = {};
    arr(X && X.findings).forEach(function (f) { (by[f.tool] = by[f.tool] || []).push(f); });
    $('deepFindings').innerHTML = Object.keys(by).map(function (tool) {
      var list = by[tool].sort(function (a, b) { return (SEV[b.severity] || 0) - (SEV[a.severity] || 0); });
      return '<div class="card"><h3>' + esc(tool) + ' <span class="muted">' + list.length + ' finding(s)</span></h3><table><tr><th></th><th>Finding</th><th>Detail</th><th>Bulwark check</th></tr>' + list.map(function (f) {
        return '<tr><td><span class="sevtag sev-' + esc(f.severity) + '">' + esc(f.severity) + '</span>' + (f.isNew ? ' <span class="chip risk-high">new</span>' : '') + '</td><td><b>' + esc(f.title) + '</b>' + (f.count ? ' <span class="muted">x' + f.count + (f.last ? ', last ' + esc(f.last) : '') + '</span>' : '') + '</td><td class="cmd">' + esc(f.detail) + (f.fix ? '<div class="muted">Fix: ' + esc(f.fix) + '</div>' : '') + '</td><td>' +
          arr(f.bulwark).map(function (id) { return '<button data-open="' + esc(id) + '">' + esc(id) + '</button>'; }).join(' ') + '</td></tr>';
      }).join('') + '</table></div>';
    }).join('') || '<div class="card muted">No deep-scan results yet. Install the tools, then Run all.</div>';
    clearTimeout(timer); if (s.state === 'running') timer = setTimeout(function () { load(true); }, 15000);
  }
  $('deepTools').addEventListener('click', function (ev) { var h = ev.target.getAttribute('data-launch'); if (h) B.run('Opening ' + h + '…', function () { return B.api('deepscan', { op: 'launch', name: h }); }).then(function () { B.toast('Opened on the server desktop.'); }); });
  $('deepTools').onclick = function (ev) { var n = ev.target.getAttribute('data-run'); if (n) B.run('Starting ' + n + '…', function () { return B.api('deepscan', { op: 'run', tools: [n] }); }).then(function () { return load(true); }); };
  $('deepFindings').onclick = function (ev) { var id = ev.target.getAttribute('data-open'); if (id) B.openDrawer(id); };
  $('btnDeepRefresh').onclick = function () { load(false); };
  $('btnDeepMap').onclick = function () { var w = window.open('about:blank', '_blank'); B.api('deepscan', { op: 'map' }).then(function (r) { if (w) w.location = r.url; }, function (e) { if (w) w.close(); B.toast(e.message, 9000); }); };
  $('btnDeepRun').onclick = function () { B.run('Starting deep scans…', function () { return B.api('deepscan', { op: 'run' }); }).then(function () { B.toast('Deep scans started in the background (5-10 minutes).'); return load(true); }); };
  $('btnDeepInstall').onclick = function () {
    B.ask('Download the deep-scan tools?', 'Download and verify PingCastle, Locksmith, Autoruns, Trawler and Hayabusa (about 140 MB from GitHub and Microsoft)?', 'Download', false).then(function (yes) { if (!yes) return;
    B.run('Downloading and verifying tools…', function () { return B.api('deepscan', { op: 'install' }); }).then(function (r) { B.toast(arr(r).map(function (x) { return x.name + ': ' + (x.ok ? 'OK' : x.error); }).join(' · '), 12000); return load(true); }); });
  };
  var prev = window.BWTab;
  window.BWTab = function (t) { if (prev) prev(t); if (t === 'deep') load(false); };
})();
