// First-screen status bar: which machine/domain/profile this is and whether changes are allowed, the last ACTUAL scoring
// recovery work pending in the change journal, and Sentinel collection health.
(function () {
  'use strict';
  var B = window.BW; if (!B) return;
  var esc = B.esc, arr = B.arr;
  var bar = document.createElement('div');
  bar.id = 'targetBar'; bar.className = 'targetbar';
  var shell = document.querySelector('.shell'); shell.parentNode.insertBefore(bar, shell);
  var sentinel = null;

  function ago(t) { if (!t) return ''; var s = Math.round((Date.now() - new Date(t).getTime()) / 1000); return isNaN(s) ? '' : s < 120 ? s + ' s ago' : s < 7200 ? Math.round(s / 60) + ' min ago' : Math.round(s / 3600) + ' h ago'; }

  function render() {
    var d = B.S.data; if (!d) return;
    var t = d.target || {}, rec = d.recovery || {}, parts = [];
    var cls = t.canChange ? 'good' : 'bad';
    parts.push('<span class="tb ' + cls + '"><b>' + esc(t.host) + '</b> / ' + esc(t.domain || '?') + ' · profile “' + esc(t.profile) + '”' +
      (t.match ? '' : t.accepted ? ' (accepted for ' + esc(t.profileHost) + ' / ' + esc(t.profileDomain) + ')' : ' expects <b>' + esc(t.profileHost) + ' / ' + esc(t.profileDomain) + '</b>') +
      ' · changes ' + (t.canChange ? 'allowed' : '<b>BLOCKED</b>') + '</span>');
    if (!t.canChange) parts.push('<span class="tb bad">' + arr(t.problems).map(esc).join(' ') + (t.isDC && !t.match && !t.accepted ? ' <button id="tbAccept">This is the right DC: accept it</button>' : '') + '</span>');
    var att = arr(rec.attention);
    parts.push('<span class="tb ' + (rec.ok ? 'good' : 'bad') + '">Recovery: ' + (rec.ok ? 'nothing pending' : att.length + ' change(s) need attention (' + att.map(function (a) { return esc(a.title) + ': ' + esc(a.outcome); }).slice(0, 3).join('; ') + ')' + (arr(rec.partialUndo).length ? ', ' + arr(rec.partialUndo).length + ' partial undo(s) to retry' : '') + (rec.inflight ? ', ' + rec.inflight + ' fix(es) in progress' : '')) + ' · ' + (rec.undoable || 0) + ' undoable in Changes</span>');
    if (sentinel) parts.push('<span class="tb ' + (sentinel.healthy && sentinel.collectionHealthy ? 'good' : sentinel.healthy ? 'risk' : 'bad') + '">Sentinel: ' + (sentinel.healthy ? 'running' : 'not running') + (sentinel.healthy && !sentinel.collectionHealthy ? ', but collection INCOMPLETE: ' + arr(sentinel.collectionIssues).slice(0, 2).map(esc).join('; ') : '') + '</span>');
    // Dashboard: only what is wrong (gray when fine). Other pages show every pill.
    if (!document.getElementById('tab-simple').classList.contains('hidden')) parts = parts.filter(function (p) { return !/class="tb (good|muted)/.test(p); });
    bar.innerHTML = parts.join('');
    bar.classList.toggle('hidden', !parts.length);
    var acc = document.getElementById('tbAccept');
    if (acc) acc.onclick = function () {
      B.ask('Accept this DC?', 'Accept ' + t.host + ' / ' + t.domain + ' as the domain controller for profile "' + t.profile + '"?\n\nThe profile expects ' + t.profileHost + ' / ' + t.profileDomain + '. Only accept if this IS your competition DC; otherwise fix config\\profile.json.', 'Accept', false).then(function (yes) { if (!yes) return;
      B.run('Saving…', function () { return B.api('accept-target', {}); }).then(function () { return B.load(); }); });
    };
  }
  function pollSentinel() { B.api('alerts').then(function (x) { sentinel = x && x.sentinel; render(); }).catch(function () { }); }
  var prev = window.BWHome;
  window.BWHome = function () { if (prev) prev(); render(); };
  setInterval(render, 15000);
  setInterval(pollSentinel, 60000); pollSentinel();
})();
