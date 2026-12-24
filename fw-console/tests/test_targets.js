const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

// Exercise the real login handler and task request body without a browser or a server.
async function login(allowed_envs) {
  const requests = [];
  const nodes = new Map();
  const classList = { add() {}, remove() {}, toggle() {} };
  const document = {
    body: { classList },
    querySelectorAll: () => [],
    getElementById(id) {
      if (!nodes.has(id)) nodes.set(id, {
        classList, value: '',
        addEventListener(event, handler) { this[event] = handler; },
      });
      return nodes.get(id);
    },
  };
  const ctx = vm.createContext({
    document, confirm: () => true,
    async fetch(url, opts) {
      if (url === '/api/auth/me') return { status: 401 };
      if (url === '/api/tasks/run') requests.push(JSON.parse(opts.body));
      return { ok: true, json: async () => ({ role: 'operator', allowed_envs }) };
    },
  });
  await vm.runInContext(fs.readFileSync(path.join(__dirname, '../static/app.js'), 'utf8'), ctx);
  ctx.loadAll = async () => {};
  ctx.openLogDrawer = () => {};
  await nodes.get('login-form').submit({ preventDefault() {} });
  const state = vm.runInContext('state', ctx);
  state.hosts = [{ name: 'test-app-01', env_code: 'test', needs_apply: true }];
  state.syncSummary = { pending_host_names: ['test-app-01'] };
  return { ctx, nodes, requests, state };
}

test('first login: pending apply, check and change request use exactly the displayed hosts', async () => {
  for (const scope of [['test'], undefined, [], ['*']]) {
    const { ctx, nodes, requests } = await login(scope);
    ctx.applyAllPendingHosts();
    ctx.checkAllPendingHosts();
    ctx.openChangeModal();
    assert.deepEqual(requests.map(r => [r.action, r.target]), [
      ['apply', 'test-app-01'], ['check', 'test-app-01'],
    ]);
    const options = nodes.get('change-target').innerHTML;
    assert.match(options, /^<option value="test-app-01">/);
    if (!scope?.includes('*')) {
      assert.doesNotMatch(options, /value="all"/);
      assert.equal(ctx.currentHostTarget(), 'test-app-01');
    }
  }
});

test('pending filter excludes synced machines and expired warnings on an open page', async () => {
  const { ctx, state } = await login(['*']);
  state.hosts.push({ name: 'prod-db-01', env_code: 'prod', needs_apply: false });
  state.hostSync['test-app-01'] = {
    active_block_ips: ['192.0.2.1', '192.0.2.2'],
    block_expires_at: { '192.0.2.1': 1, '192.0.2.2': Date.now() / 1000 + 3600 },
  };
  state.hostSyncFilter = 'pending';
  assert.equal(ctx.currentHostTarget(), 'test-app-01');
  assert.deepEqual([...ctx._collectTargetActiveBlocks(ctx.currentHostTarget())], ['192.0.2.2']);
  state.hosts[0].needs_apply = false;
  assert.equal(ctx.currentHostTarget(), '');
});
