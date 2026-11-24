// Portable test for the Quotient change watch (node tests/watch.test.js).
'use strict';
var W = require('../web/watch.js');
var fails = 0;
function t(name, ok, extra) { console.log((ok ? 'PASS ' : 'FAIL ') + name + (ok ? '' : ' :: ' + JSON.stringify(extra))); if (!ok) fails++; }
function svc(name, hist) { return { name: name, up: hist[hist.length - 1][1], history: hist.map(function (h) { return { round: h[0], up: h[1] }; }) }; }

// Reproduced case from the review: WinRM up at the change in round 10, down in round 11, up in round 12.
var w = W.startWatch('j1', 'Some fix', 10, [svc('AD-WinRM', [[9, true], [10, true]]), svc('DNS', [[10, true]])]);
var ev = W.evalWatch(w, [svc('AD-WinRM', [[10, true], [11, false]]), svc('DNS', [[10, true], [11, true]])]);
t('round 11 down is reported', ev.state === 'broke' && ev.broke[0].name === 'AD-WinRM' && ev.broke[0].rounds[0] === 11, ev);
ev = W.evalWatch(w, [svc('AD-WinRM', [[10, true], [11, false], [12, true]]), svc('DNS', [[10, true], [11, true], [12, true]])]);
t('round 11 down stays visible after round 12 is up', ev.state === 'broke' && ev.broke[0].upAgain === true, ev);
t('description names the down round', /round 11/.test(W.describe(w, ev)), W.describe(w, ev));

// History only ever shows the last rounds: once round 11 scrolls out of the window, the remembered failure must stay.
var persisted = JSON.parse(JSON.stringify(w));
ev = W.evalWatch(persisted, [svc('AD-WinRM', [[12, true], [13, true]]), svc('DNS', [[12, true], [13, true]])]);
t('failure survives a refresh (persisted watch) after history moved on', ev.state === 'broke', ev);

// Missing rounds are pending, never "settled".
var w2 = W.startWatch('j2', 'Fix 2', 20, [svc('DNS', [[20, true]])]);
ev = W.evalWatch(w2, [svc('DNS', [[20, true], [22, true]])]);
t('missing round 21 is pending, not settled', ev.state === 'pending' && ev.pending.some(function (p) { return p.round === 21; }), ev);
ev = W.evalWatch(w2, [svc('DNS', [[20, true], [21, true], [22, true]])]);
t('both rounds up = settled', ev.state === 'settled', ev);

// A service that was already down at the change is not blamed on it.
var w3 = W.startWatch('j3', 'Fix 3', 5, [svc('ICMP', [[5, false]])]);
ev = W.evalWatch(w3, [svc('ICMP', [[5, false], [6, false], [7, false]])]);
t('already-down service is not counted', ev.state === 'settled', ev);

console.log('SUMMARY fail=' + fails);
process.exit(fails ? 1 : 0);
