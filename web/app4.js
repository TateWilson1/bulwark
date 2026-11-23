// Evict red team + restore deleted accounts.
(function () {
  'use strict';
  var B = window.BW; if (!B) return;
  var $ = function (id) { return document.getElementById(id); };
  var esc = B.esc, arr = B.arr;
  var P = null;

  function checked(cls) { return Array.prototype.filter.call(document.querySelectorAll('.' + cls), function (c) { return c.checked; }); }
  function stepBox(id, label, on) { return '<label style="display:block;margin:6px 0"><input type="checkbox" class="evStep" value="' + id + '"' + (on ? ' checked' : '') + '> <b>' + label + '</b></label>'; }

  function render() {
    var p = P;
    var procs = arr(p.processes), sess = arr(p.sessions), pers = arr(p.persistence), acc = arr(p.accounts);
    var h = '';
    h += '<div class="card"><h3>Scoring safety</h3><ul>' + arr(p.scoring).map(function (s) { return '<li>' + esc(s) + '</li>'; }).join('') + '</ul></div>';
    h += '<div class="card">' + stepBox('processes', 'Kill suspicious processes (' + procs.length + ')', procs.length > 0) +
      (procs.length ? '<table><tr><th></th><th>Process</th><th>Why</th></tr>' + procs.map(function (x) { return '<tr><td><input type="checkbox" class="evPid" value="' + x.pid + '" checked></td><td>' + esc(x.name) + ' <span class="muted">pid ' + x.pid + '</span><div class="cmd">' + esc(x.cmd || x.path) + '</div></td><td>' + esc(x.why) + '</td></tr>'; }).join('') + '</table>' : '<p class="muted">None flagged.</p>') + '</div>';
    h += '<div class="card">' + stepBox('sessions', 'Close other sessions (' + sess.filter(function (s) { return s.close; }).length + ')', sess.some(function (s) { return s.close; })) +
      (sess.length ? '<table><tr><th></th><th>Kind</th><th>User</th><th>Detail</th></tr>' + sess.map(function (s, i) { return '<tr><td>' + (s.skip ? '<span class="chip">kept: ' + esc(s.skip) + '</span>' : '<input type="checkbox" class="evSess" data-i="' + i + '" checked>') + '</td><td>' + esc(s.kind) + '</td><td>' + esc(s.user) + '</td><td class="muted">' + esc(s.detail) + '</td></tr>'; }).join('') + '</table>' : '<p class="muted">No sessions.</p>') + '</div>';
    h += '<div class="card">' + stepBox('persistence', 'Remove persistence and repair (' + pers.length + ' check(s) failing)', pers.length > 0) +
      (pers.length ? pers.map(function (c) { return '<label style="display:block;margin:4px 0 4px 18px"><input type="checkbox" class="evChk" value="' + esc(c.id) + '"' + (c.review ? '' : ' checked') + '> ' + esc(c.title) + (c.review ? ' <span class="chip risk-medium">review first</span>' : '') + ' <span class="muted">– ' + esc(c.summary) + '</span></label>'; }).join('') : '<p class="muted">Nothing to remove: every persistence check passes.</p>') +
      '<p class="muted">Each fix uses the scoring guard: if a scoring probe breaks, that fix is rolled back automatically.</p></div>';
    h += '<div class="card">' + stepBox('passwords', 'New passwords for every account (' + acc.filter(function (a) { return a.default; }).length + ' selected)', true) +
      '<table><tr><th><input type="checkbox" id="evAccAll"></th><th>Account</th><th>Type</th><th>Why not by default / note</th></tr>' + acc.map(function (a) {
        return '<tr><td><input type="checkbox" class="evAcc" value="' + esc(a.user) + '"' + (a.default ? ' checked' : '') + (a.current ? ' disabled' : '') + '></td><td>' + esc(a.user) + (a.privileged ? ' <span class="chip risk-medium">admin</span>' : '') + '</td><td>' +
          (a.kind === 'new' ? '<span class="chip risk-high">NEW</span>' : a.kind === 'scoring' ? '<span class="chip risk-high">SCORING</span>' : a.kind === 'service' ? '<span class="chip">service</span>' : a.kind === 'team' ? '<span class="chip fix">team</span>' : 'user') + '</td><td class="muted">' + esc(a.note) + '</td></tr>';
      }).join('') + '</table></div>';
    var fresh = acc.filter(function (a) { return a.isNew; });
    h += '<div class="card">' + stepBox('disable', 'Disable accounts created after drop flag (' + fresh.length + ')', false) +
      (fresh.length ? '<p class="muted">Red teams add backdoor accounts, often named like service accounts. Tick only accounts your team did not create (injects sometimes ask for new users). Undo is in the change journal.</p>' + fresh.map(function (a) { return '<label style="display:block;margin:4px 0 4px 18px"><input type="checkbox" class="evDis" value="' + esc(a.user) + '"> ' + esc(a.user) + ' <span class="muted">created ' + esc(a.created) + '</span></label>'; }).join('') : '<p class="muted">No accounts were created after drop flag (Bulwark session start).</p>') + '</div>';
    h += '<div class="card">' + stepBox('krbtgt', 'Reset krbtgt twice', true) + '<p class="muted">Last set ' + esc(p.krbtgt.lastSet) + ' · DCs: ' + arr(p.krbtgt.dcs).map(esc).join(', ') + '. Invalidates golden tickets and every Kerberos ticket the Red Team holds. The second reset waits until the first has replicated. Domain members usually get new tickets on their own, but services on other boxes that use Kerberos (SQL, IIS, mail) can fail until they re-authenticate or restart: check their scored checks right after. Scoring WinRM on this DC uses NTLM and is not affected.</p>' +
      stepBox('dcmachine', 'Reset this DC\'s machine account password', true) + '<p class="muted">' + esc(p.dcMachine.name) + ' last set ' + esc(p.dcMachine.lastSet) + '. Invalidates silver tickets forged with the DC key (DCSync and ZeroLogon expose it).</p></div>';
    $('evPlan').innerHTML = h;
    $('evAccAll').onchange = function () { Array.prototype.forEach.call(document.querySelectorAll('.evAcc'), function (c) { if (!c.disabled) c.checked = $('evAccAll').checked; }); };
    $('btnEvRun').disabled = false;
  }

  $('btnEvPlan').onclick = function () {
    B.run('Building the eviction plan (scanning persistence)…', function () { return B.api('evict', {}); }).then(function (x) {
      P = x; $('evState').textContent = 'Plan built ' + B.fmtTime(x.time) + '. Review, then Evict now.'; $('evResult').innerHTML = ''; render();
    });
  };

  $('btnEvRun').onclick = function () {
    if (!P) return;
    var steps = checked('evStep').map(function (c) { return c.value; });
    var users = checked('evAcc').map(function (c) { return c.value; });
    var scoring = arr(P.accounts).filter(function (a) { return a.kind === 'scoring' && users.indexOf(a.user) >= 0; }).map(function (a) { return a.user; });
    var body = {
      op: 'run', steps: steps, users: users, includeScoring: scoring.length > 0,
      pids: checked('evPid').map(function (c) { return +c.value; }),
      sessions: checked('evSess').map(function (c) { return arr(P.sessions)[+c.getAttribute('data-i')]; }),
      checks: checked('evChk').map(function (c) { return c.value; }),
      disable: checked('evDis').map(function (c) { return c.value; })
    };
    var msg = 'Evict now?\n\nSteps: ' + steps.join(', ') + '\nAccounts getting new passwords: ' + (steps.indexOf('passwords') >= 0 ? users.length : 0) +
      (scoring.length ? '\n\nSCORING accounts selected (' + scoring.join(', ') + '): you must submit the CSV on Quotient > PCR immediately or those checks fail.' : '\n\nKnown scoring accounts are kept.') + '\n\nThe scorer may pick ANY domain user at random: submit the whole CSV on Quotient > PCR right after this.' +
      (steps.indexOf('krbtgt') >= 0 ? '\n\nkrbtgt reset cannot be undone (that is the point).' : '') + '\n\nPasswords are shown once and saved to C:\\ProgramData\\Bulwark\\secrets.';
    if (!confirm(msg)) return;
    B.run('Evicting (this takes a minute or two)…', function () { return B.api('evict', body); }).then(function (r) {
      var h = '<div class="card"><h3>Result</h3><div class="notice ' + (r.ok ? 'good' : 'bad') + '">Scoring probes: ' + esc(r.preProbes) + ' before, ' + esc(r.postProbes) + ' after.' +
        (arr(r.regressions).length ? ' <b>Regressed:</b> ' + arr(r.regressions).map(function (x) { return esc(x.name + ': ' + x.detail); }).join('; ') : ' Scoring intact.') + '</div>';
      Object.keys(r.steps || {}).forEach(function (k) { h += '<h4>' + esc(k) + '</h4><ul>' + arr(r.steps[k]).map(function (l) { return '<li>' + esc(l) + '</li>'; }).join('') + '</ul>'; });
      if (r.passwords && r.passwords.csv) h += '<div class="notice bad"><b>Now: paste this whole CSV into Quotient &gt; PCR.</b> The scorer picks accounts at random, so any of these may be scored; until PCR has the new password, that round fails. Quotient skips rows that are not on its list.</div><h4>New passwords (write them down)</h4><textarea rows="10" style="width:100%" readonly>' + esc(r.passwords.csv) + '</textarea>' +
        (arr(r.passwords.scored).length ? '<div class="notice bad"><b>Submit now on Quotient PCR:</b> ' + arr(r.passwords.scored).map(esc).join(', ') + '</div>' : '');
      h += '<p class="muted">Next: Sentinel keeps watching. Acknowledge the expected alerts (password resets, krbtgt). If a red team session comes back, the foothold is somewhere Bulwark does not check yet: look at Live response.</p></div>';
      $('evResult').innerHTML = h; $('evPlan').innerHTML = ''; $('btnEvRun').disabled = true; P = null; $('evState').textContent = 'Done.';
      return B.load();
    });
  };

  function loadScorers() {
    return B.run('Reading WinRM logins…', function () { return B.api('admins', { op: 'scorers' }); }).then(renderScorers);
  }
  function renderScorers(x) {
    var u = arr(x.users);
    $('scState').textContent = 'Scorer address: ' + (arr(x.scorerIps).length ? arr(x.scorerIps).join(', ') : 'not seen yet') + ' · configured: ' + arr(x.configured).join(', ');
    $('scList').innerHTML = u.length ? '<table><tr><th>Scorer?</th><th>Account</th><th>Logins</th><th>From</th><th>Last seen</th><th>Problem</th></tr>' + u.map(function (r) {
      return '<tr><td><input type="checkbox" class="scSel" value="' + esc(r.user) + '"' + (r.scorer ? ' checked' : '') + '></td><td>' + esc(r.user) + (r.candidate ? ' <span class="chip risk-medium">candidate: tick to confirm</span>' : '') + '</td><td>' + r.count + '</td><td class="muted">' + arr(r.ips).map(esc).join(', ') + '</td><td>' + esc(B.fmtTime(r.last)) + '</td><td>' + (r.gap ? '<span class="bad">' + esc(r.gap) + '</span>' : '<span class="ok">OK</span>') + '</td></tr>';
    }).join('') + '</table><p class="muted">Tick an account only if you know it is on the scorer&rsquo;s credential list (packet, Quotient, or white team). A Red Team WinRM login can look the same as the scorer&rsquo;s, so unticked candidates are only kept out of default password rotation; they are never re-enabled, unlocked or given WinRM. For ticked accounts, a problem here means their rounds fail: fix it with the <b>SCORE-SCORER-ACCESS</b> check.</p>' : '<p class="muted">No WinRM logins recorded yet. The scorer logs in every round; check back in a few minutes.</p>';
  }
  $('btnScLoad').onclick = loadScorers;
  $('scList').onchange = function (ev) {
    var c = ev.target; if (!c.classList.contains('scSel')) return;
    B.api('admins', { op: 'scorers', user: c.value, rejected: !c.checked }).then(renderScorers);
  };
  var prevTab4 = window.BWTab;
  window.BWTab = function (t) { if (prevTab4) prevTab4(t); if (t === 'passwords') loadScorers().catch(function () { }); };

  function loadDeleted() {
    return B.run('Reading the AD Recycle Bin…', function () { return B.api('admins', { op: 'deleted' }); }).then(function (x) {
      var u = arr(x.users);
      $('delList').innerHTML = (x.recycleBin ? '' : '<div class="notice bad">The AD Recycle Bin is OFF: deleted accounts lose their groups and password. Turn it on (check ID-RECYCLE-BIN).</div>') +
        (u.length ? '<table><tr><th>Account</th><th>Deleted</th><th>Was in</th><th></th></tr>' + u.map(function (d) { return '<tr><td>' + esc(d.user) + '</td><td>' + esc(d.deleted) + '</td><td class="muted">' + esc(d.parent) + '</td><td><button data-restore="' + esc(d.guid) + '">Restore</button></td></tr>'; }).join('') + '</table>' : '<p class="muted">No deleted user accounts.</p>');
    });
  }
  $('btnDelLoad').onclick = loadDeleted;
  $('delList').onclick = function (ev) {
    var g = ev.target.getAttribute('data-restore'); if (!g) return;
    B.run('Restoring…', function () { return B.api('admins', { op: 'restore', guid: g }); }).then(function (r) { B.toast('Restored ' + r.restored + '.'); return loadDeleted(); });
  };
})();
