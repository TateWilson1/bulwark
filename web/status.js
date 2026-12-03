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
    // Only problems, one plain sentence each with the button that deals with it; the technical detail is in the hover text.
    var tip = function (x) { return ' title="' + esc(x) + '"'; };
    if (!t.canChange) {
      var detail = arr(t.problems).join(' ');
      var msg = !t.isDC ? 'This computer is not a domain controller, so Bulwark only looks and changes nothing here.'
        : (!t.match && !t.accepted) ? 'This DC (' + t.host + ') is not the one named in the profile (' + t.profileHost + '), so Bulwark changes nothing until you confirm it.'
        : 'Bulwark is not allowed to change this server right now.';
      parts.push('<span class="tb bad"' + tip(detail) + '>' + esc(msg) + (t.isDC && !t.match && !t.accepted ? ' <button id="tbAccept">This is our DC: allow changes</button>' : '') + '</span>');
    }
    var att = arr(rec.attention);
    if (!rec.ok) parts.push('<span class="tb bad"' + tip(att.map(function (a) { return a.title + ': ' + a.outcome; }).join('; ')) + '>' + (att.length || arr(rec.partialUndo).length || rec.inflight || 1) + ' earlier change(s) did not finish cleanly. <button data-goto="changes">Open the change log</button></span>');
    // On the dashboard the attack watcher already has its own line (Red Team box and protections line): no repeat here.
    var onDash = !document.getElementById('tab-simple').classList.contains('hidden');
    if (onDash) { }
    else if (sentinel && sentinel.starting) { /* first pass in progress: not a problem, the dashboard says "starting" */ }
    else if (sentinel && !sentinel.healthy) parts.push('<span class="tb bad">The attack watcher is ' + (!sentinel.installed ? 'not installed' : /disabled/i.test(sentinel.state || '') ? 'turned off' : 'stalled (not reporting)') + ', so new attacks are not being noticed. <button data-goto="simple">Turn it on (Lock the doors)</button></span>');
    else if (sentinel && !sentinel.collectionHealthy) parts.push('<span class="tb risk"' + tip(arr(sentinel.collectionIssues).join('; ')) + '>The attack watcher cannot read some logs, so it may miss things. <button data-goto="alerts">See which</button></span>');
    bar.innerHTML = parts.join('');
    bar.classList.toggle('hidden', !parts.length);
    Array.prototype.forEach.call(bar.querySelectorAll('[data-goto]'), function (x) { x.onclick = function () { B.goTab(x.getAttribute('data-goto')); }; });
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
