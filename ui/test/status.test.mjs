import assert from 'node:assert/strict';
import test from 'node:test';
import { auditLabel, auditOk, fleetRouteCounts, routeHealth } from '../src/lib/util.ts';

test('a missing probe never reports upstream success', () => {
  assert.equal(routeHealth({ enabled: true }), 'unknown');
  assert.equal(routeHealth({ enabled: false, reachable: true }), 'disabled');
  assert.equal(routeHealth({ enabled: true, reachable: false }), 'down');
});

test('configuration actions show their outcome, generation and target', () => {
  const edit = { action: 'PUT /api/routes/{name}', route: 'photos', generation: 3, closeReason: 'configuration', status: 200 };
  assert.equal(auditLabel(edit), 'PUT /api/routes/photos · generation 3');
  assert.equal(auditOk(edit), true);
  assert.equal(auditOk({ ...edit, status: 403 }), false);
  assert.equal(auditOk({ status: 200, closeReason: 'aborted' }), false);
  assert.equal(auditOk({ closeReason: 'closed' }), true);
  assert.equal(auditLabel({ action: 'SIGHUP', route: '' }), 'SIGHUP · generation 0');
  assert.match(auditLabel({ ...edit, action: 'POST /api/routes' }), /photos/);
});

test('mixed fleets separate observed and configured routes', () => {
  const counts = fleetRouteCounts([
    { routesActive: 2, routesTotal: 3 },
    { configOnly: true, routesConfigured: 4, routesTotal: 5 },
  ]);
  assert.deepEqual(counts, { active: 2, liveTotal: 3, configured: 4, configuredTotal: 5, mixed: true, configOnly: false });
  assert.equal(fleetRouteCounts([]).configOnly, false);
});
