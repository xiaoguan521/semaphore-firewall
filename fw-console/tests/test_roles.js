const { test } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const chrome = [
  process.env.CHROME_BIN, '/usr/bin/google-chrome', '/usr/bin/chromium',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
].find(p => p && fs.existsSync(p));

// Runs inside the real page with local fixtures. Check computed visibility so
// missing classes on either static controls or dynamically rendered rows fail.
function checkRoles() {
  const failures = [];
  function check(selector, expected) {
    const el = document.querySelector(selector);
    if (!el || (el.getClientRects().length > 0 && !el.disabled) !== expected) {
      failures.push(state.user.role + ' ' + selector + ' expected available=' + expected);
    }
  }
  state.envs = [{ code: 'test', name: 'Test' }];
  state.hosts = [{ id: 1, name: 'app', env_code: 'test', needs_apply: true }];
  state.zones = [{ name: 'mgmt_net', label: 'Management' }, { name: 'office', label: 'Office' }];
  state.policies = [{ id: 2, proto: 'tcp', enabled: true, deploy_status: { pending_count: 1 } }];
  state.changes = [{ id: 3, status: 'pending' }, { id: 4, status: 'approved' }];
  state.snapshots = [{ id: 5 }];
  state.tasks = [{ id: 6, status: 'running' }];
  state.blockHistory = [{ ip: '192.0.2.10', task_id: 7 }];
  state.users = [{ id: 8, username: 'another' }];

  for (const role of ['admin', 'operator', 'viewer', 'auditor', 'admin']) {
    const admin = role === 'admin';
    const write = admin || role === 'operator';
    showApp({ role, username: role, allowed_envs: ['*'] });
    renderHosts(); renderEnvs(); renderZones(); renderPolicies();
    renderChangesAndSnaps(); renderTasksPage(); renderBlockPage(); renderAuditPage();
    const page = (name, readActions, writeActions, adminActions) => {
      navigateToPage(name);
      for (const [actions, allowed] of [[readActions, true], [writeActions, write], [adminActions, admin]]) {
        for (const fn of actions) check('#page-' + name + ' [onclick^="' + fn + '("]', allowed);
      }
    };
    page('hosts', ['openHostPreview', 'exportHosts'], ['openHostModal', 'openImportModal'], ['deleteHost', 'confirmRemove']);
    check('#hosts-tbody [onclick^="openHostModal"]', write);
    check('#host-check-all', write);
    toggleHostPendingFilter();
    check('#btn-scoped-apply', false);
    check('#btn-apply-pending-hosts', write);
    if (write) {
      document.querySelector('.host-cb').click();
      check('#btn-scoped-apply', true);
    }
    toggleHostPendingFilter();
    openDiscoveredModal();
    check('#probe-ports-input', admin);
    check('[onclick^="promoteSelectedLinks"]', write);
    closeModal('disc-modal');
    page('envs', [], ['openEnvModal'], ['deleteEnv']);
    check('#envs-grid [onclick^="openEnvModal"]', write);
    page('zones', [], ['openZoneModal', 'fillMyIp'], ['deleteZone']);
    check('#zones-grid [onclick^="openZoneModal"]', write);
    if (document.querySelector('.zone-mgmt [onclick^="deleteZone"]')) failures.push('mgmt_net delete');
    page('policies', ['openPolicyDeployModal'], ['openPolicyModal', 'openZoneModal', 'deletePolicy'], []);
    check('[onchange^="togglePolicy"]', write);
    check('#fw-default-policy-select', admin);
    page('changes', ['viewSnapDiff'], ['openChangeModal', 'createManualSnapshot'],
      ['approveChange', 'rejectChange', 'applyChange', 'rollbackSnap', 'saveSecuritySettings']);
    check('#sec-req-approval', admin);
    page('tasks', ['openLogDrawer'], ['stopTask', 'runTask'], ['saveSettings']);
    check('#sched-enabled', admin);
    page('block', ['openLogDrawer'], ['setBlockHours'], []);
    check('#block-form button[type="submit"]', write);
    page('audit', [], [], ['openUserModal', 'deleteUser']);
    openDiscoveredModal();
    showLogin();
    if (!document.getElementById('disc-modal').classList.contains('hidden')) failures.push('modal after logout');
  }
  document.body.textContent = failures.length ? failures.join('\n') : 'roles passed';
}

function runPage(t, script, expected) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fw-roles-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 }));
  const assets = path.resolve(__dirname, '../static');
  const html = fs.readFileSync(path.join(assets, 'index.html'), 'utf8')
    .replaceAll('"/static/', '"' + pathToFileURL(assets + path.sep).href)
    .replace('<head>', '<head><script>window.fetch = () => new Promise(() => {});</script>')
    .replace('</body>', () => '<script>' + script + '</script></body>');
  const file = path.join(dir, 'roles.html');
  fs.writeFileSync(file, html);
  const dom = execFileSync(chrome, [
    '--headless', '--no-first-run', '--disable-background-networking', '--disable-extensions',
    '--user-data-dir=' + path.join(dir, 'profile'), '--virtual-time-budget=2000', '--dump-dom', pathToFileURL(file).href,
  ], { encoding: 'utf8', timeout: 30000, stdio: ['ignore', 'pipe', 'pipe'] });
  const body = dom.match(/<body[^>]*>([\s\S]*?)<\/body>/)?.[1];
  assert.equal(body?.trim().slice(0, 2000), expected);
}

test('role changes preserve read access and hide unauthorized actions', { skip: !chrome && 'Chrome not installed' }, t => {
  runPage(t, '(' + checkRoles.toString() + ')()', 'roles passed');
});

async function checkDiagnostics(guides) {
  const el = id => document.getElementById('diag-' + id);
  const check = (condition, label) => { if (!condition) throw Error(label); };
  const requests = [];
  let verdict = 'DEFAULT_DROP';
  window.fetch = async (url, opts) => {
    requests.push([url, opts.body]);
    const body = url === '/api/trace' ? { verdict, reason: 'reason' } : { items: guides };
    return { ok: true, json: async () => body };
  };
  showApp({ username: 'reader', role: 'viewer', allowed_envs: ['test'] });
  state.hosts = [{ name: 'web', ip: '192.0.2.1', env_code: 'test' }, { name: 'db', ip: '192.0.2.2', env_code: 'test' }];
  state.hostSync = { db: { sync_status: 'drift', diff_summary: '缺少 forward 链', applied_task_id: 23 } };
  renderHosts();
  document.querySelector(`#hosts-tbody [onclick^="troubleshooter.openHost('db'"]`).click();
  await new Promise(resolve => setTimeout(resolve, 0));
  check(el('list').children.length === 8, 'guide count');
  check(el('status').textContent.includes('forward') && el('log').textContent.includes('#23'), 'host context');
  check(el('host').options.length === 3 && el('host').value === 'db', 'selected target');
  el('src').value = 'web';
  el('port').value = '443';
  el('expect').value = 'DENY';
  await el('trace').onsubmit(new Event('submit'));
  check(el('verdict').textContent.includes('阻断，符合预期'), 'default drop');
  check(JSON.parse(requests.at(-1)[1]).dst_ip === 'db', 'simulation target');
  verdict = 'UNKNOWN';
  await el('trace').onsubmit(new Event('submit'));
  check(el('verdict').textContent.includes('无法判断'), 'unknown verdict');
  el('port').dispatchEvent(new Event('input', { bubbles: true }));
  check(el('verdict').classList.contains('hidden'), 'stale result');
  el('search').value = '403';
  el('search').dispatchEvent(new Event('input'));
  check(el('guide').textContent.includes('403'), 'error search');
  el('search').value = 'docker';
  el('search').dispatchEvent(new Event('input'));
  check(el('guide').querySelector('h3').textContent.startsWith('Docker'), 'prefer title over mentions');
  el('emergency').click();
  check(el('guide').textContent.includes('fw-rollback.timer') && !el('context').getClientRects().length, 'rescue');
  const file = async data => {
    const dt = new DataTransfer();
    dt.items.add(new File([JSON.stringify(data)], 'report.json'));
    el('file').files = dt.files;
    await el('file').onchange();
  };
  await file({schema: 'other'});
  check(el('report').textContent.includes('无法读取'), 'invalid file');
  await file({schema: 'fw-diagnose/v1', mode: 'host', partial: true, time: new Date().toISOString(),
    checks: [{ item: '日志', status: 'unknown', detail: '<img src=x>', next: '权限不足' }]});
  check(!el('report').querySelector('img') && el('report').textContent.includes('<img src=x>'), 'only text');
  check(el('report').textContent.includes('无法核实 1 项'), 'partial report');
  check(requests.map(r => r[0]).join() === '/api/troubleshoot/guides,/api/trace,/api/trace', 'unexpected request');
  showLogin();
  check(!el('result').textContent && !el('host').options.length && !el('download').hasAttribute('href'), 'logout reset');
  document.body.textContent = 'diagnostics passed';
}

test('viewer can diagnose a host and read a report locally', { skip: !chrome && 'Chrome not installed' }, t => {
  const guides = execFileSync('python3', ['-B', '-c', 'import json,troubleshoot;print(json.dumps(troubleshoot.guides()))'],
    { cwd: path.resolve(__dirname, '..'), encoding: 'utf8' });
  runPage(t, '(' + checkDiagnostics.toString() + ')(' + guides.replaceAll('<', '\\u003c') +
    ').catch(err => { document.body.textContent = err.message; })', 'diagnostics passed');
});

async function checkCommandsAndRemote() {
  const el = id => document.getElementById(id);
  const check = (ok, msg) => { if (!ok) throw Error(msg); };
  const calls = [];
  const tick = () => new Promise(resolve => setTimeout(resolve, 0));
  let fail = false;
  window.fetch = async (url, opts) => {
    const params = opts.body ? JSON.parse(opts.body) : {};
    calls.push([url, params]);
    let data;
    if (url === '/api/policies/commands') {
      data = { temporary: !params.host_id, target: params.host_id ? state.hosts[0] : params,
        content: 'flush table inet fw_managed\n# <img src=x>', policies: [], management: ['192.0.2.1/32'], default_policy: 'drop' };
    } else if (url === '/api/troubleshoot/guides') {
      data = { items: [{ id: 'connectivity', title: '业务不通', sections: [] }] };
    } else if (url === '/api/tasks/run') {
      data = { task_id: 42 };
    } else if (url === '/api/tasks/42') {
      data = { id: 42, target: 'db', action: 'diagnose', status: fail ? 'failed' : 'success', summary: fail ? 'SSH 不通' : '成功' };
    } else if (url === '/api/tasks/42/report') {
      data = { schema: 'fw-diagnose/v1', mode: 'host', time: new Date().toISOString(),
        checks: [{status: 'warn', item: 'forward', detail: '缺少链', next: '核对规则'}] };
    } else throw Error('unexpected URL ' + url);
    return { ok: true, json: async () => data };
  };
  showApp({ role: 'viewer', allowed_envs: ['test'] });
  state.envs = [{ code: 'test', name: '测试环境' }];
  navigateToPage('policies');
  document.querySelector('#page-policies [onclick="policyCommands.open()"]').click();
  check(el('commands-host').options.length === 1 && !el('commands-temp').disabled, 'no inventory needed');
  el('commands-env').value = 'test';
  el('commands-ip').value = '192.0.2.5';
  el('commands-port').value = '2222';
  el('commands-tags').value = 'web,api';
  el('commands-form').requestSubmit();
  await tick();
  check(calls.length === 1 && calls[0][0] === '/api/policies/commands', 'only preview called');
  check(calls[0][1].ssh_port === 2222 && calls[0][1].tags.join(',') === 'web,api', 'temporary host fields');
  check(el('commands-summary').textContent.includes('临时预览'), 'temporary host');
  check(el('commands-code').textContent.includes('flush table') && !el('commands-code').querySelector('img'), 'safe text');
  el('commands-ip').dispatchEvent(new Event('input', { bubbles: true }));
  check(!el('commands-code').textContent && !el('commands-result').getClientRects().length, 'invalidate old commands');
  policyCommands.close();
  state.hosts = [{ name: 'db', id: 3, endpoint_version: 4, ip: '192.0.2.2', env_code: 'test', ssh_port: 2222, ssh_status: 'offline' }];
  troubleshooter.openHost('db');
  await tick();
  check(el('diag-run').disabled && !el('diag-run').getClientRects().length, 'viewer must not launch');
  el('diag-policy').click();
  await tick();
  check(calls.at(-1)[1].host_id === 3 && calls.at(-1)[1].endpoint_version === 4, 'offline host preview');
  check(el('commands-temp').disabled && el('commands-summary').textContent.includes('当前草稿'), 'managed host rendering');
  policyCommands.close();
  showApp({ role: 'operator', allowed_envs: ['test'] });
  await troubleshooter.refresh();
  check(!el('diag-run').disabled, 'operator can diagnose');
  el('diag-source').value = '192.0.2.4';
  el('diag-filter-port').value = '443';
  await el('diag-collect').onsubmit(new Event('submit'));
  const task = calls.find(c => c[0] === '/api/tasks/run')[1];
  check(task.action === 'diagnose' && task.target === 'db' && task.host_id === 3 && task.params.port === 443, 'task parameters');
  check(el('diag-result').textContent.includes('缺少链'), 'online report');
  check(el('diag-download').getAttribute('href') === '/api/tasks/42/report', 'report download');
  check(el('tasks-tbody').querySelector('[download]'), 'history download');
  fail = true;
  await el('diag-collect').onsubmit(new Event('submit'));
  check(el('diag-progress').textContent.includes('SSH 不通') && el('diag-instructions').open, 'unreachable fallback');
  check(!el('diag-download').hasAttribute('href'), 'old report removed');
  showLogin();
  check(!el('commands-code').textContent && !el('diag-source').value, 'session reset');
  document.body.textContent = 'commands and online diagnosis passed';
}

test('offline policy preview, scoped online collection and report download',
  { skip: !chrome && 'Chrome not installed' }, t => {
    runPage(t, '(' + checkCommandsAndRemote.toString() + ')().catch(err => { document.body.textContent = err.message; })',
      'commands and online diagnosis passed');
  });

async function checkVerification() {
  const el = name => document.getElementById('vf-' + name);
  const wait = () => new Promise(resolve => setTimeout(resolve, 0));
  const check = (condition, label) => { if (!condition) throw Error(label); };
  const requests = [];
  let plan;
  const totals = { total: 4, allow: 2, deny: 2, pass: 2, fail: 1, unknown: 1, pairs: 4, tcp: 4, udp: 0, ready: 4 };
  const task = { id: 43, action: 'verify', status: 'success', params: { mode: 'environment' }, created_at: 9999 };
  window.fetch = async (url, opts) => {
    const params = JSON.parse(opts.body || '{}');
    requests.push([url, params]);
    if (url === '/api/verification/preview') plan = {
      mode: params.mode, options: params, plan_id: 'a'.repeat(64), counts: totals, ports: [443],
      environments: { prod: '生产', test: '测试' }, warnings: [], deployment_id: params.mode === 'incremental' ? 42 : null,
      matrix: [{ src: 'test', dst: 'prod', ...totals }],
    };
    const report = {
      ...plan, task_id: 43, schema: 'fw-verification/v1', finished_at: 10000,
      hosts: { t1: { ip: '192.0.2.11' }, t2: { ip: '192.0.2.12' }, p1: { ip: '192.0.2.1' }, p2: { ip: '192.0.2.2' } },
      details: ['pass','pass','fail','unknown'].map((status, i) => ({
        src: 't' + (1 + Math.floor(i / 2)), dst: 'p' + (1 + i % 2), src_env: 'test', dst_env: 'prod',
        status, policy_id: 4, policy_name: '<b>example</b>', rule: 'p4-web', proto: 'tcp', port: 443,
        expected: i > 1 ? 'deny' : 'allow', observed: i === 3 ? 'unconfirmed' : 'allow', evidence: 'evidence',
      })),
    };
    const body = url.endsWith('/preview') ? plan : url.endsWith('/run') ? { task_id: 43 } : url.endsWith('/report') ? report : task;
    return { ok: true, json: async () => body };
  };
  showApp({ role: 'operator', username: 'op', allowed_envs: ['prod', 'test'] });
  state.envs = [{ code: 'test', name: '测试' }, { code: 'prod', name: '生产' }];
  state.policies = [{ id: 4, name: 'web', enabled: true }, { id: 5, name: 'off', enabled: false }];
  navigateToPage('verification');
  await wait();
  check(plan.mode === 'incremental' && el('title').textContent.includes('#42'), 'initial preview');
  policyVerification.forPolicy(4);
  await wait();
  check(plan.options.policy_id === 4 && el('policy').options.length === 2, 'selected policy');
  document.querySelector('#vf-form [value="full"]').click();
  await wait();
  check(plan.mode === 'full' && !plan.options.policy_id, 'full');
  document.querySelector('#vf-form [value="environment"]').click();
  el('both').click();
  el('ports').value = '443';
  el('ports').dispatchEvent(new Event('input'));
  check(el('run').disabled, 'invalidated preview');
  el('preview').click();
  await wait();
  check(plan.mode === 'environment' && plan.options.src_env === 'test' && plan.options.dst_env === 'prod' &&
    plan.options.both && plan.options.ports[0] === 443, 'directed selection');
  check(!requests.some(([url]) => url.endsWith('/run')), 'preview did not run');
  el('run').click();
  await wait();
  check(requests.some(([url, body]) => url.endsWith('/run') && body.plan_id === plan.plan_id), 'frozen plan');
  check(el('matrix').querySelector('.vf-fail') && el('rows').children.length === 4 && !el('rows').querySelector('b'), 'matrix and escaping');
  el('matrix').querySelector('.vf-cell').click();
  check(el('detail-title').textContent === '测试 → 生产', 'matrix drill down');
  el('summary').querySelector('[data-status=fail]').click();
  check(el('rows').children.length === 1 && el('rows').textContent.includes('192.0.2.12'), 'failure filter');
  check(el('csv').href.endsWith('/43/report?format=csv') && el('json').href.endsWith('/43/report'), 'downloads');
  check(document.querySelector('#tasks-tbody a[download]'), 'history download');
  el('new').click();
  await wait();
  check(plan.mode === 'incremental' && !el('rows').children.length, 'new verification');
  showLogin();
  check(!el('json').hasAttribute('href') && !el('matrix').children.length, 'reset on logout');
  showApp({ role: 'viewer', username: 'reader', allowed_envs: ['prod', 'test'] });
  navigateToPage('verification');
  await wait();
  check(el('run').disabled && !el('run').getClientRects().length, 'viewer read only');
  policyVerification.view(43);
  await wait();
  check(el('csv').getClientRects().length, 'viewer report');
  document.body.textContent = 'verification passed';
}

test('verification scope preview, directional matrix, details, reports and roles', { skip: !chrome && 'Chrome not installed' }, t => {
  runPage(t, '(' + checkVerification.toString() + ')().catch(e => document.body.textContent = e.stack)', 'verification passed');
});
