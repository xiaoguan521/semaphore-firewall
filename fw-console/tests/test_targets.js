const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

// Exercise the real login handler and task request body without a browser or a server.
async function login(allowed_envs) {
  const requests = [];
  const confirmations = [];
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
    document, clearInterval,
    confirm(message) { confirmations.push(message); return true; },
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
  return { ctx, nodes, requests, confirmations, state };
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

test('selected, environment pending and global pending actions have distinct targets', async () => {
  const { ctx, state, nodes, requests, confirmations } = await login(['*']);
  state.hosts.push(
    { name: 'test-app-02', env_code: 'test', needs_apply: true },
    { name: 'test-app-03', env_code: 'test', needs_apply: false },
    { name: 'prod-db-01', env_code: 'prod', needs_apply: true },
  );
  const pending = ['test-app-01', 'test-app-02', 'prod-db-01'];
  state.syncSummary = { pending_host_names: pending, pending_hosts_count: pending.length, pending_policies: 1 };
  state.activeEnvFilter = 'test';
  state.hostSyncFilter = 'pending';
  ctx.document.querySelectorAll = selector => selector === '.host-cb:checked' ? [{ value: 'test-app-01' }] : [];
  ctx.renderGlobalSyncBanner();
  ctx.updateScopedButtons();
  assert.equal(nodes.get('nav-badge-hosts').textContent, '3');
  assert.equal(nodes.get('nav-badge-policies').textContent, '1');
  assert.match(nodes.get('btn-scoped-apply').textContent, /下发选中.*1/);
  assert.match(nodes.get('btn-apply-pending-hosts').textContent, /下发本环境待同步.*2/);
  assert.match(nodes.get('btn-global-apply-pending').textContent, /下发全部待同步.*3/);
  ctx.confirmApply(ctx.currentHostTarget());
  ctx.applyScopedPendingHosts();
  ctx.applyAllPendingHosts();
  assert.deepEqual(requests.map(r => r.target), ['test-app-01', 'test-app-01,test-app-02', pending.join(',')]);
  assert.doesNotMatch(confirmations[1], /prod/);
  assert.match(confirmations[2], /test 2 台、prod 1 台/);
});

test('a production target beyond the five-host preview is visible before confirmation', async () => {
  const { ctx, state, requests } = await login(['*']);
  state.hosts = Array.from({ length: 5 }, (_, i) => ({ name: 'test-' + i, env_code: 'test' }));
  state.hosts.push({ name: 'db-01', env_code: 'prod' });
  state.syncSummary.pending_host_names = state.hosts.map(h => h.name);
  state.settings.fw_rollback_seconds = '90';
  let prompt;
  ctx.confirm = message => { prompt = message; return false; };
  ctx.applyAllPendingHosts();
  assert.match(prompt, /共 6 台.*test 5 台、prod 1 台/);
  assert.match(prompt, /自动回滚超时：90 秒/);
  assert.equal(requests.length, 0);
});
