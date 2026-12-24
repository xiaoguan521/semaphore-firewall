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
  check(!el('report').textContent && !el('host').options.length, 'logout reset');
  document.body.textContent = 'diagnostics passed';
}

test('viewer can diagnose a host and read a report locally', { skip: !chrome && 'Chrome not installed' }, t => {
  const guides = execFileSync('python3', ['-B', '-c', 'import json,troubleshoot;print(json.dumps(troubleshoot.guides()))'],
    { cwd: path.resolve(__dirname, '..'), encoding: 'utf8' });
  runPage(t, '(' + checkDiagnostics.toString() + ')(' + guides.replaceAll('<', '\\u003c') +
    ').catch(err => { document.body.textContent = err.message; })', 'diagnostics passed');
});
