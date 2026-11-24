// Quotient change watch: did anything that was up when a change was applied go down in the following scoring rounds?
// Pure logic (no DOM), shared by the console and tests/watch.test.js. Every intervening round is evaluated from history and a
// failure, once observed, stays recorded even if the service is up again later. Rounds not reported yet are "pending".
(function (root) {
  'use strict';
  var ROUNDS = 2;

  function arr(x) { return x == null ? [] : (Array.isArray(x) ? x : [x]); }

  // Start a watch for a journal entry. services: Quotient services list (name, up, history[{round, up}]).
  function startWatch(journalId, title, round, services) {
    var before = {};
    arr(services).forEach(function (s) {
      var at = arr(s.history).filter(function (h) { return +h.round === +round; })[0];
      before[s.name] = at && at.up != null ? at.up : s.up;
    });
    return { journalId: journalId, title: title, round: +round, time: new Date().toISOString(), before: before, seen: {} };
  }

  // Merge the latest history into the watch (mutates w.seen) and summarise.
  function evalWatch(w, services) {
    var byName = {};
    arr(services).forEach(function (s) { byName[s.name] = s; });
    var broke = [], pending = [], watched = Object.keys(w.before || {}).filter(function (k) { return w.before[k] === true; });
    w.seen = w.seen || {};
    watched.forEach(function (name) {
      var seen = w.seen[name] = w.seen[name] || {};
      var s = byName[name];
      if (s) arr(s.history).forEach(function (h) {
        var r = +h.round;
        if (r > w.round && h.up != null) {
          // A failure is sticky: a later "up" for the same round never erases an observed "down".
          if (seen[r] !== false) seen[r] = !!h.up;
        }
      });
      var downRounds = Object.keys(seen).filter(function (r) { return seen[r] === false; }).map(Number).sort(function (a, b) { return a - b; });
      if (downRounds.length) broke.push({ name: name, rounds: downRounds, upAgain: Object.keys(seen).some(function (r) { return +r > downRounds[downRounds.length - 1] && seen[r] === true; }) });
      for (var r = w.round + 1; r <= w.round + ROUNDS; r++) { if (seen[r] === undefined) { pending.push({ name: name, round: r }); } }
    });
    var state = broke.length ? 'broke' : pending.length ? 'pending' : 'settled';
    return { state: state, broke: broke, pending: pending, watched: watched };
  }

  function describe(w, ev) {
    if (ev.state === 'broke') {
      return 'Went DOWN after the change: ' + ev.broke.map(function (b) { return b.name + ' (round ' + b.rounds.join(', ') + (b.upAgain ? '; up again later' : '') + ')'; }).join('; ') + '. Consider Undo.';
    }
    if (ev.state === 'pending') {
      var rs = {}; ev.pending.forEach(function (p) { rs[p.round] = 1; });
      return 'Waiting for round(s) ' + Object.keys(rs).join(', ') + ' (not reported yet).';
    }
    return ROUNDS + ' scoring rounds later, nothing that was up went down.';
  }

  var api = { startWatch: startWatch, evalWatch: evalWatch, describe: describe, ROUNDS: ROUNDS };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.BWWatch = api;
})(this);
