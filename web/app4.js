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
        return '<tr><td><input type="checkbox" class="evAcc" value="' + esc(a.user) + '"' + (a.default ? ' checked' : '') + (a.blocked ? ' disabled' : '') + '></td><td>' + esc(a.user) + (a.privileged ? ' <span class="chip risk-medium">admin</span>' : '') + '</td><td>' +
          (a.kind === 'new' ? '<span class="chip risk-high">NEW</span>' : a.kind === 'scoring' ? '<span class="chip risk-high">SCORING</span>' : a.kind === 'candidate' ? '<span class="chip risk-high">candidate scorer</span>' : a.kind === 'service' ? '<span class="chip">service</span>' : a.kind === 'team' ? '<span class="chip fix">team</span>' : 'user') + (a.explicit ? ' <span class="chip risk-medium">explicit only</span>' : '') + '</td><td class="muted">' + esc(a.note) + '</td></tr>';
      }).join('') + '</table></div>';
    // Accounts created after drop flag are ticked by default (Red Teams name backdoors like service accounts, e.g. svc-backup);
    // scoring accounts and scorer candidates are never pre-ticked. Untick any account an inject asked you to create.
    var fresh = acc.filter(function (a) { return a.isNew; });
    var freshOn = function (a) { return !(a.scored || a.candidate || a.kind === 'scoring' || a.kind === 'candidate'); };
    h += '<div class="card">' + stepBox('disable', 'Disable accounts created after drop flag (' + fresh.filter(freshOn).length + ' ticked)', fresh.some(freshOn)) +
      (fresh.length ? '<p class="muted">Red teams add backdoor accounts, often named like service accounts. <b>Untick any account your team created</b> (injects sometimes ask for new users). Undo is in the change journal.</p>' + fresh.map(function (a) { return '<label style="display:block;margin:4px 0 4px 18px"><input type="checkbox" class="evDis" value="' + esc(a.user) + '"' + (freshOn(a) ? ' checked' : '') + '> ' + esc(a.user) + ' <span class="muted">created ' + esc(a.created) + '</span></label>'; }).join('') : '<p class="muted">No accounts were created after drop flag (Bulwark session start).</p>') + '</div>';
    var kw = (p.krbtgt && p.krbtgt.workflow) || {}, kp = kw.policy || {};
    h += '<div class="card"><h3>Recovery actions (off by default)</h3><p class="muted">Choose these only when you believe the domain keys were stolen (DCSync, NTDS.dit copy, ZeroLogon). They cannot be undone.</p>' +
      stepBox('krbtgt', 'krbtgt recovery workflow: next step', false) + '<p class="muted">Last set ' + esc(p.krbtgt.lastSet) + ' · DCs: ' + arr(p.krbtgt.dcs).map(esc).join(', ') + '. <b>Status:</b> ' + esc(kw.note || '') + ' Each run does ONE step: reset 1, confirm it reached every DC, then reset 2 after the domain ticket lifetime (' + esc(kp.maxTicketHours) + ' h). A retry never resets again while a reset is still replicating.</p>' +
      '<label style="display:block;margin:4px 0 8px 18px"><input type="checkbox" id="evAccel"> <b>Accelerated invalidation (incident decision)</b> <span class="muted">– run reset 2 now instead of waiting ' + esc(kp.maxTicketHours) + ' h. Every Kerberos ticket issued before reset 1 stops working immediately: users and services on member servers (SQL, IIS, mail, file shares) may fail authentication until they log on again or restart, which can fail scored checks on other boxes for a round. NTLM logons (WinRM scoring on this DC) are not affected.</span></label>' +
      stepBox('dcmachine', 'Reset this DC\'s machine account password', false) + '<p class="muted">' + esc(p.dcMachine.name) + ' last set ' + esc(p.dcMachine.lastSet) + '. Invalidates silver tickets forged with the DC key (DCSync and ZeroLogon expose it). Confirmed only when every DC shows the new value; a retry re-checks instead of resetting again.</p></div>';
    $('evPlan').innerHTML = h;
    $('evAccAll').onchange = function () { Array.prototype.forEach.call(document.querySelectorAll('.evAcc'), function (c) { if (!c.disabled) c.checked = $('evAccAll').checked; }); };
    $('btnEvRun').disabled = false;
  }

  // Status line next to the buttons: always says what happened last, so a click never looks like it did nothing.
  function state(text, cls) { var s = $('evState'); s.textContent = text; s.className = cls || 'muted'; }
  function buildPlan() {
    state('Building the plan (about 20 s)…');
    return B.run('Building the eviction plan (scanning persistence)…', function () { return B.api('evict', {}); }).then(function (x) {
      P = x; $('evResult').innerHTML = ''; render();
      state('Plan built ' + B.fmtTime(x.time) + '. Review the ticked items below, then press 2. Evict now.', 'ok');
      return x;
    }, function (e) { state('Could not build the plan: ' + e.message, 'bad'); throw e; });
  }
  $('btnEvPlan').onclick = buildPlan;
  // The dashboard's "Kick out all of it" opens this page and builds the plan straight away.
  window.BW4 = { openWithPlan: function () { B.goTab('evict'); if (!P) buildPlan().catch(function () { }); } };

  $('btnEvRun').disabled = false;
  $('btnEvRun').onclick = function () {
    // No plan yet: build it first and let the operator review it (never evict blind).
    if (!P) { buildPlan().then(function () { $('evPlan').scrollIntoView({ behavior: 'smooth', block: 'start' }); }).catch(function () { }); return; }
    var steps = checked('evStep').map(function (c) { return c.value; });
    var users = checked('evAcc').map(function (c) { return c.value; });
    var expl = arr(P.accounts).filter(function (a) { return a.explicit && users.indexOf(a.user) >= 0; });
    var accel = steps.indexOf('krbtgt') >= 0 && $('evAccel') && $('evAccel').checked;
    var scoring = arr(P.accounts).filter(function (a) { return (a.kind === 'scoring' || a.kind === 'candidate') && users.indexOf(a.user) >= 0; }).map(function (a) { return a.user; });
    var body = {
      op: 'run', steps: steps, users: users, acknowledge: expl.map(function (a) { return a.user; }), krbtgtAccelerated: !!accel,
      pids: checked('evPid').map(function (c) { return +c.value; }),
      sessions: checked('evSess').map(function (c) { return arr(P.sessions)[+c.getAttribute('data-i')]; }),
      checks: checked('evChk').map(function (c) { return c.value; }),
      disable: checked('evDis').map(function (c) { return c.value; })
    };
    var msg = 'Evict now?\n\nSteps: ' + steps.join(', ') + '\nAccounts getting new passwords: ' + (steps.indexOf('passwords') >= 0 ? users.length : 0) +
      (scoring.length ? '\n\nSCORING accounts selected (' + scoring.join(', ') + '): you must submit the CSV on Quotient > PCR immediately or those checks fail.' : '\n\nKnown scoring accounts are kept.') + '\n\nThe scorer may pick ANY domain user at random: submit the whole CSV on Quotient > PCR right after this.' +
      (expl.length && steps.indexOf('passwords') >= 0 ? '\n\nYou explicitly selected accounts excluded by default:\n' + expl.map(function (a) { return '- ' + a.user + ': ' + a.note; }).join('\n') : '') +
      (steps.indexOf('krbtgt') >= 0 ? '\n\nkrbtgt: runs the next workflow step and cannot be undone.' + (accel ? ' ACCELERATED: tickets issued before reset 1 stop working now; Kerberos services on other boxes may fail until they re-authenticate.' : '') : '') + (steps.indexOf('dcmachine') >= 0 ? '\n\nDC machine password reset cannot be undone.' : '') + '\n\nPasswords are shown once and saved to C:\\ProgramData\\Bulwark\\secrets.';
    B.ask('Evict now?', msg, 'Evict', true).then(function (yes) { if (!yes) { state('Cancelled: nothing was changed. Press 2. Evict now again when ready.'); return; }
    state('Evicting since ' + new Date().toLocaleTimeString() + ' (a minute or two)…', 'bad');
    B.run('Evicting (this takes a minute or two)…', function () { return B.api('evict', body); }).then(function (r) {
      var ST = { done: 'ok', skipped: 'muted', partial: 'bad', failed: 'bad' };
      var h = '<div class="card"><h3>Result: ' + esc(r.outcome) + '</h3><div class="notice ' + (r.scoringOk ? 'good' : 'bad') + '"><b>Scoring (local probes):</b> ' + esc(r.preProbes) + ' before, ' + esc(r.postProbes) + ' after.' +
        (arr(r.regressions).length ? ' <b>Regressed:</b> ' + arr(r.regressions).map(function (x) { return esc(x.name + ': ' + x.detail); }).join('; ') : '') + (arr(r.postFailing).length ? ' <b>Failing now:</b> ' + arr(r.postFailing).map(esc).join('; ') + (arr(r.preFailing).length ? ' (already failing before: ' + arr(r.preFailing).map(esc).join('; ') + ')' : '') : ' All passing.') + ' Check the Quotient panel for actual scoring.</div>' +
        '<div class="notice ' + (r.actionsOk ? 'good' : 'bad') + '"><b>Actions:</b> ' + Object.keys(r.status || {}).map(function (k) { return '<span class="' + (ST[r.status[k]] || '') + '">' + esc(k) + ': ' + esc(r.status[k]) + '</span>'; }).join(' · ') + '</div>';
      if (r.serviceRepair) h += '<p class="muted">Scored service repair: ' + esc(r.serviceRepair) + '</p>';
      Object.keys(r.steps || {}).forEach(function (k) { h += '<h4>' + esc(k) + '</h4><ul>' + arr(r.steps[k]).map(function (l) { return '<li>' + esc(l) + '</li>'; }).join('') + '</ul>'; });
      if (r.passwords && r.passwords.csv) h += '<div class="notice bad"><b>Now: paste this whole CSV into Quotient &gt; PCR.</b> The scorer picks accounts at random, so any of these may be scored; until PCR has the new password, that round fails. Quotient skips rows that are not on its list.</div><h4>New passwords (write them down)</h4><textarea rows="10" style="width:100%" readonly>' + esc(r.passwords.csv) + '</textarea>' +
        (arr(r.passwords.scored).length ? '<div class="notice bad"><b>Submit now on Quotient PCR:</b> ' + arr(r.passwords.scored).map(esc).join(', ') + '</div>' : '');
      h += '<p class="muted">Next: Sentinel keeps watching. Acknowledge the expected alerts (password resets, krbtgt). If a red team session comes back, the foothold is somewhere Bulwark does not check yet: look at Live response.</p></div>';
      $('evResult').innerHTML = h; $('evPlan').innerHTML = ''; P = null;
      state('Done at ' + new Date().toLocaleTimeString() + ': ' + r.outcome + '. The result is below. Press 1. Build plan to check what is left.', r.actionsOk ? 'ok' : 'bad');
      $('evResult').scrollIntoView({ behavior: 'smooth', block: 'start' });
      return B.load();
    }, function (e) { state('Evict failed: ' + e.message + '. Nothing after the failing step ran; see Change log for what did.', 'bad'); }); });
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
