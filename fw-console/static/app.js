const state = {
  user: null,
  envs: [],
  hosts: [],
  policies: [],
  baselineSsh: {},
  hostSync: {},
  syncSummary: {},
  analysis: { issues: [], counts: {} },
  zones: [],
  tasks: [],
  blockHistory: [],
  settings: {},
  dashboard: null,
  changes: [],
  snapshots: [],
  discoveredLinks: [],
  users: [],
  auditLogs: [],
  matrix: {},
  matrixDeny: {},
  defaultPolicy: 'accept',
  hostPreview: {},
  topology: { envs: [], nodes: [], edges: [] },
  activeEnvFilter: 'all',
  hostSyncFilter: 'all', // all | pending
  policySyncFilter: 'all', // all | pending | synced | disabled
  activeTopoTab: 'all',
  topoMode: 'host', // host | tier
  topoZoom: 1,
  selectedTopoNode: null,
  selectedTopoEdge: null,
  traceOverlay: null, // { src, dst, verdict, reason }
  logPollTimer: null,
};

const ACTION_LABELS = {
  verify: '策略验证',
  diagnose: '只读诊断',
  discover: '🔍 摸底探测', check: '📋 检查预览(diff)', apply: '🚀 下发规则',
  audit: '🔎 规则审计', block_ip: '🚫 应急封 IP', reconcile: '🔄 纠偏重载',
  probe_topo: '📡 自探测互通', remove: '↩️ 撤回规则表',
};
const STATUS_LABELS = { running: '执行中...', success: '成功', failed: '失败' };
const HEALTH_LABELS = { online: '在线正常', offline: '失联离线', drift: '规则漂移', unknown: '未检测' };
const SYNC_LABELS = {
  synced: '✅ 已同步',
  outdated: '⏳ 有变更待下发',
  never_applied: '⚠️ 未下发',
  drift: '⚠️ 规则漂移',
  unknown_baseline: '❓ 需建立基线',
};
const POLICY_HOST_STATUS_LABELS = {
  synced: '✅ 已生效',
  outdated: '⏳ 规则已变更待下发',
  not_applied: '⚠️ 未下发',
  drift: '⚠️ 主机规则漂移',
  unknown_baseline: '❓ 升级前基线未知',
  pending_disable: '⚠️ 已停用但主机仍生效',
  pending_remove: '⚠️ 已缩减范围但主机仍生效',
};
const POLICY_ROLE_LABELS = {
  dst: '目标端',
  src_rev: '源端 (双向)',
  both: '双端 (双向)',
  stale_active: '已停用待同步',
  stale_remove: '范围外待撤除',
};
const RULE_SYNC_LABELS = {
  synced: '已生效',
  added: '🆕 待新增',
  modified: '✏️ 已变更',
  not_applied: '⚠️ 未下发',
  drift: '⚠️ 漂移',
  unknown_baseline: '❓ 基线未知',
};
const CR_LABELS = { pending: '待审批', approved: '已批准待下发', rejected: '已驳回', applied: '已下发生效' };
const OBJ_TYPE_LABELS = { env: '环境', host: '主机', tag: '标签', zone: '地址簿', any: '任意来源' };

async function api(path, opts = {}) {
  const res = await fetch(path, {
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  });
  if (res.status === 401) {
    showLogin();
    throw new Error('未登录');
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail || `请求失败 (${res.status})`);
  return data;
}

function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => el.classList.add('hidden'), 3200);
}

function fmtTime(ts) {
  if (!ts) return '-';
  const d = new Date(ts * 1000);
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// Safe escaping for single-quoted JS string literals embedded inside HTML onclick="..." attributes
function escJs(str) {
  return esc(
    String(str ?? '')
      .replace(/\\/g, '\\\\')
      .replace(/'/g, "\\'")
      .replace(/\r/g, '\\r')
      .replace(/\n/g, '\\n')
  );
}

function showLogin() {
  state.user = null;
  if (typeof policyVerification !== 'undefined') policyVerification.reset();
  if (typeof policyCommands !== 'undefined') policyCommands.close();
  if (typeof troubleshooter !== 'undefined') troubleshooter.reset();
  document.body.classList.add('role-readonly', 'role-nonadmin');
  document.querySelectorAll('.modal').forEach((el) => el.classList.add('hidden'));
  closeLogDrawer();
  document.getElementById('app-view').classList.add('hidden');
  document.getElementById('login-view').classList.remove('hidden');
}

function canWrite() {
  return state.user?.role === 'admin' || state.user?.role === 'operator';
}

function showApp(user) {
  state.user = user;
  const role = user.role || 'viewer';
  document.body.classList.toggle('role-readonly', !canWrite());
  document.body.classList.toggle('role-nonadmin', role !== 'admin');
  document.querySelectorAll('.admin-settings input, .admin-settings select').forEach((field) => {
    field.disabled = role !== 'admin';
  });
  document.getElementById('current-user').textContent = user.display_name || user.username || 'admin';
  document.getElementById('current-role').textContent = `角色: ${role}`;
  document.getElementById('login-view').classList.add('hidden');
  document.getElementById('app-view').classList.remove('hidden');
}

function envBadge(code) {
  const e = state.envs.find((x) => x.code === code);
  return `<span class="env-badge" style="background:${esc(e ? e.color : '#64748b')}">${esc(e ? e.name : code)}</span>`;
}

function fmtObj(type, val) {
  if (type === 'any') return '<span class="tag tag-gray">任意来源 (any)</span>';
  const label = OBJ_TYPE_LABELS[type] || type;
  const cls = type === 'env' ? 'tag' : (type === 'host' ? 'tag tag-purple' : 'tag tag-gray');
  return `<span class="${cls}">${esc(label)}: ${esc(val)}</span>`;
}

async function loadAll() {
  const [envs, hosts, policies, analysis, zones, tasks, blockHistory, settings, matrixData, dash, changes, snaps, disc] = await Promise.all([
    api('/api/environments'), api('/api/hosts'), api('/api/policies'), api('/api/policies/analyze'),
    api('/api/zones'), api('/api/tasks'), api('/api/block-history'), api('/api/settings'),
    api('/api/matrix'), api('/api/dashboard'), api('/api/changes'), api('/api/snapshots'),
    api('/api/discovered-links'),
  ]);
  state.envs = envs.items || [];
  state.hosts = hosts.items || [];
  state.policies = policies.items || [];
  state.baselineSsh = policies.baseline_ssh || {};
  state.analysis = analysis || { issues: [], counts: {} };
  state.zones = zones.items || [];
  state.tasks = tasks.items || [];
  state.blockHistory = blockHistory.items || [];
  state.settings = settings || {};
  state.matrix = matrixData.matrix || {};
  state.matrixDeny = matrixData.matrix_deny || {};
  state.defaultPolicy = matrixData.default_policy || state.settings.fw_default_policy || 'accept';
  state.hostPreview = matrixData.host_preview || {};
  state.hostSync = matrixData.host_sync || {};
  state.syncSummary = matrixData.sync_summary || policies.sync_summary || {};
  state.topology = matrixData.topology || { envs: [], nodes: [], edges: [] };
  state.dashboard = dash;
  state.changes = changes.items || [];
  state.snapshots = snaps.items || [];
  state.discoveredLinks = disc.items || [];
  const cntEl = document.getElementById('disc-count');
  if (cntEl) cntEl.textContent = state.discoveredLinks.filter((x) => x.status === 'suggested').length;

  // Optional RBAC & Audit (only admin/auditor allowed)
  if (state.user && (state.user.role === 'admin' || state.user.role === 'auditor')) {
    try {
      const [u, a] = await Promise.all([api('/api/users'), api('/api/audit-logs')]);
      state.users = u.items || [];
      state.auditLogs = a.items || [];
    } catch {}
  } else {
    state.users = [];
    state.auditLogs = [];
  }

  renderGlobalSyncBanner();
  renderDashboard();
  renderHostFilters();
  renderHosts();
  renderHostDatalist();
  renderTopoTabs();
  renderTopology();
  renderEnvs();
  renderMatrix();
  renderPolicies();
  renderChangesAndSnaps();
  renderZones();
  renderBlockPage();
  renderTasksPage();
  renderAuditPage();
  if (typeof troubleshooter !== 'undefined' && !document.getElementById('page-troubleshoot').classList.contains('hidden')) {
    troubleshooter.refresh();
  }
}

function navigateToPage(page, options) {
  document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.page === page));
  document.querySelectorAll('.page').forEach((p) => p.classList.toggle('hidden', p.id !== `page-${page}`));
  if (page === 'troubleshoot') troubleshooter.refresh();
  if (page === 'verification') policyVerification.open(options);
}

function jumpToPendingHosts() {
  state.activeEnvFilter = 'all';
  state.hostSyncFilter = 'pending';
  renderHostFilters();
  renderHosts();
  navigateToPage('hosts');
}

function formatHostListLabel(hostNames, prefix = '待同步主机') {
  if (!hostNames || !hostNames.length) return '';
  const preview = hostNames.slice(0, 5).join(', ');
  const targets = new Set(hostNames);
  const counts = new Map();
  for (const h of state.hosts) {
    if (targets.has(h.name)) counts.set(h.env_code, (counts.get(h.env_code) || 0) + 1);
  }
  // Surface every environment even when the host preview is truncated.
  const envs = Array.from(counts, ([code, count]) => `${code} ${count} 台`).join('、');
  return `${prefix}（共 ${hostNames.length} 台${envs ? '，' + envs : ''}）\n主机：${preview}${hostNames.length > 5 ? ' 等' : ''}`;
}

function _hasGlobalEnvScope() {
  const envs = state.user && state.user.allowed_envs;
  return Array.isArray(envs) && envs.includes('*');
}

function allHostsTarget() {
  return _hasGlobalEnvScope() ? 'all' : state.hosts.map((h) => h.name).join(',');
}

function applyPendingHosts(hostNames, prefix = '待同步主机') {
  const uniq = Array.from(new Set(hostNames || [])).filter(Boolean);
  if (!uniq.length) return toast('当前所有目标主机均已同步，无需下发');
  confirmApply(uniq.join(','), formatHostListLabel(uniq, prefix));
}

function checkPendingHosts(hostNames) {
  const uniq = Array.from(new Set(hostNames || [])).filter(Boolean);
  if (!uniq.length) return toast('当前没有待同步主机');
  runTask('check', uniq.join(','));
}

function applyAllPendingHosts() {
  const names = (state.syncSummary && state.syncSummary.pending_host_names) || state.hosts.filter((h) => h.needs_apply).map((h) => h.name);
  applyPendingHosts(names, '全部授权环境的待同步主机');
}

function checkAllPendingHosts() {
  const names = (state.syncSummary && state.syncSummary.pending_host_names) || state.hosts.filter((h) => h.needs_apply).map((h) => h.name);
  checkPendingHosts(names);
}

function applyScopedPendingHosts() {
  const visible = state.activeEnvFilter === 'all' ? state.hosts : state.hosts.filter((h) => h.env_code === state.activeEnvFilter);
  const names = visible.filter((h) => h.needs_apply).map((h) => h.name);
  applyPendingHosts(names, state.activeEnvFilter === 'all' ? '全部授权环境的待同步主机' : `环境 ${state.activeEnvFilter} 待同步主机`);
}

function renderGlobalSyncBanner() {
  const s = state.syncSummary || {};
  const pendingHosts = s.pending_hosts_count || 0;
  const pendingPolicies = s.pending_policies || 0;
  const totalHosts = s.total_hosts || state.hosts.length;

  const hBadge = document.getElementById('nav-badge-hosts');
  if (hBadge) {
    hBadge.textContent = String(pendingHosts);
    hBadge.classList.toggle('hidden', pendingHosts === 0);
  }
  const pBadge = document.getElementById('nav-badge-policies');
  if (pBadge) {
    pBadge.textContent = String(pendingPolicies);
    pBadge.classList.toggle('hidden', pendingPolicies === 0);
  }

  const banner = document.getElementById('global-sync-banner');
  if (banner) {
    if (pendingHosts > 0) {
      const parts = [];
      if (s.never_applied_hosts) parts.push(`未下发 ${s.never_applied_hosts} 台`);
      if (s.outdated_hosts) parts.push(`有变更待下发 ${s.outdated_hosts} 台`);
      if (s.drift_hosts) parts.push(`漂移 ${s.drift_hosts} 台`);
      if (s.unknown_baseline_hosts) parts.push(`需建立基线 ${s.unknown_baseline_hosts} 台`);
      document.getElementById('global-sync-text').textContent = `共 ${pendingHosts}/${totalHosts} 台待同步（${parts.join(' · ') || '存在差异'}），涉及 ${pendingPolicies} 条未完全同步策略`;
      const btn = document.getElementById('btn-global-apply-pending');
      if (btn) btn.textContent = `🚀 下发全部待同步 (${pendingHosts} 台)`;
      banner.classList.remove('hidden');
    } else {
      banner.classList.add('hidden');
    }
  }

  const polBtn = document.getElementById('btn-policies-apply-pending');
  if (polBtn) {
    if (pendingHosts > 0) {
      polBtn.textContent = `🚀 下发全部待同步 (${pendingHosts} 台)`;
      polBtn.className = 'btn btn-danger write-action';
      polBtn.disabled = false;
    } else {
      polBtn.textContent = totalHosts > 0 ? `✅ 全部已同步 (${totalHosts} 台)` : '🚀 下发全部待同步';
      polBtn.className = 'btn btn-default write-action';
      polBtn.disabled = true;
    }
  }
}

// --- Dashboard ---
function renderDashboard() {
  const d = state.dashboard;
  if (!d) return;
  const k = d.kpi;
  const pendingHosts = k.pending_hosts ?? 0;
  const syncedHosts = k.synced_hosts ?? 0;
  const pendingPols = k.pending_policies ?? 0;
  document.getElementById('dash-kpis').innerHTML = `
    <div class="kpi-card"><div class="kpi-label">纳管服务器</div><div class="kpi-value">${k.total_hosts}</div><div class="kpi-sub">在线 ${k.online_hosts} 台</div></div>
    <div class="kpi-card kpi-clickable ${pendingHosts ? 'kpi-warn' : 'kpi-ok'}" onclick="jumpToPendingHosts()" title="点击查看待同步主机清单"><div class="kpi-label">策略同步状态</div><div class="kpi-value">${syncedHosts} / ${k.total_hosts}</div><div class="kpi-sub">${pendingHosts ? `待下发 ${pendingHosts} 台 · 未同步策略 ${pendingPols} 条` : '✅ 全部主机已同步最新策略'}</div></div>
    <div class="kpi-card ${k.drift_hosts || k.offline_hosts ? 'kpi-danger' : 'kpi-ok'}"><div class="kpi-label">漂移 / 失联主机</div><div class="kpi-value">${k.drift_hosts + k.offline_hosts}</div><div class="kpi-sub">漂移 ${k.drift_hosts} · 失联 ${k.offline_hosts}</div></div>
    <div class="kpi-card"><div class="kpi-label">访问策略总数</div><div class="kpi-value">${k.total_policies}</div><div class="kpi-sub">显式 DENY ${k.deny_policies} 条</div></div>
    <div class="kpi-card ${k.conflict_count ? 'kpi-warn' : 'kpi-ok'}"><div class="kpi-label">冲突 / 重复 / 孤儿</div><div class="kpi-value">${k.conflict_count + k.orphan_count}</div><div class="kpi-sub">零命中(僵尸) ${k.zombie_count} 条</div></div>
    <div class="kpi-card ${k.drops_24h ? 'kpi-danger' : ''}"><div class="kpi-label">24h 拦截次数</div><div class="kpi-value">${k.drops_24h}</div><div class="kpi-sub">来自 DROP 日志聚合</div></div>
    <div class="kpi-card ${k.pending_changes ? 'kpi-warn' : ''}"><div class="kpi-label">待审批变更单</div><div class="kpi-value">${k.pending_changes}</div><div class="kpi-sub">风控双人复核</div></div>
  `;

  const pl = d.pending_list || [];
  const dashPendingBtn = document.getElementById('dash-btn-apply-pending');
  if (dashPendingBtn) {
    dashPendingBtn.classList.toggle('hidden', pl.length === 0);
    dashPendingBtn.textContent = `🚀 下发全部待同步 (${pendingHosts} 台)`;
  }
  const morePendingNote = pendingHosts > pl.length
    ? `<div class="muted" style="padding:8px 2px 0; text-align:right;">仅展示前 ${pl.length} 台，共 ${pendingHosts} 台待同步，点击「<button class="link-btn" onclick="jumpToPendingHosts()">前往服务器页</button>」查看全部</div>`
    : '';
  document.getElementById('dash-pending-list').innerHTML = pl.length
    ? pl.map((h) => `
      <div class="topo-detail-item" style="align-items:center;">
        <span>
          <span class="badge badge-${esc(h.sync_status)}">${SYNC_LABELS[h.sync_status] || esc(h.sync_status)}</span>
          ${envBadge(h.env_code)}
          <strong>${esc(h.name)}</strong> <code>${esc(h.ip)}</code>
        </span>
        <span style="display:inline-flex; align-items:center; gap:8px; flex-wrap:wrap; justify-content:flex-end;">
          <span class="muted">${esc(h.diff_summary)}</span>
          <button class="btn btn-default btn-xs" onclick="openHostPreview('${escJs(h.name)}')">看差异</button>
          <button class="btn btn-danger btn-xs write-action" onclick="confirmApply('${escJs(h.name)}')">下发</button>
        </span>
      </div>`).join('') + morePendingNote
    : '<div class="muted" style="padding:8px 0;">✅ 所有纳管服务器的策略均已与当前控制台配置完全同步，无遗漏或待下发主机。</div>';

  const renderBars = (items, labelFn, danger = false) => {
    if (!items || !items.length) return '<div class="muted" style="padding:12px 0;">暂无真实拦截数据（规则下发后，可通过「全量审计」或定时只读审计自动采集）</div>';
    const max = Math.max(...items.map((x) => x.cnt), 1);
    return items.map((x) => `
      <div class="bar-row">
        <span class="bar-label">${esc(labelFn(x))}</span>
        <div class="bar-track"><div class="bar-fill ${danger ? 'bar-fill-danger' : ''}" style="width:${Math.round((x.cnt / max) * 100)}%"></div></div>
        <span class="bar-count">${x.cnt}</span>
      </div>
    `).join('');
  };

  document.getElementById('dash-top-ips').innerHTML = renderBars(d.drops.top_ips, (x) => x.src_ip, true);
  document.getElementById('dash-top-ports').innerHTML = renderBars(d.drops.top_ports, (x) => `${x.proto.toUpperCase()} : ${x.dst_port}`);

  document.getElementById('dash-env-health').innerHTML = (d.env_summary || []).map((e) => `
    <div class="topo-detail-item">
      <span>${envBadge(e.code)} <strong>${e.total}</strong> 台</span>
      <span class="muted">已同步 <strong style="color:#15803d">${e.synced ?? 0}</strong> · 待下发 <strong style="color:#d97706">${e.pending ?? 0}</strong> · 在线 ${e.online} · 漂移 <strong style="color:#b45309">${e.drift}</strong> · 失联 <strong style="color:#dc2626">${e.offline}</strong></span>
    </div>
  `).join('') || '<div class="muted">暂无环境</div>';

  const dl = d.drift_list || [];
  document.getElementById('dash-drift-list').innerHTML = dl.length
    ? dl.map((h) => `<div class="topo-detail-item"><span><span class="badge badge-${h.health_status}">${HEALTH_LABELS[h.health_status] || h.health_status}</span> <strong>${esc(h.name)}</strong> <code>${esc(h.ip)}</code></span><span class="muted">${esc(h.drift_detail)}</span></div>`).join('')
    : '<div class="muted" style="padding:12px 0;">✅ 所有主机状态正常，无规则漂移或失联。</div>';

  document.getElementById('alert-enabled').checked = state.settings.alert_enabled === 'true';
  document.getElementById('alert-webhook').value = state.settings.alert_webhook_url || '';
}

async function checkOfflineAndExport() {
  try {
    const st = await api('/api/offline/status');
    const lines = [
      `${st.restricted ? '授权环境' : '全局'}纳管服务器：${st.total_hosts} 台（在线 ${st.online_hosts} 台）`,
      `策略待下发服务器：${st.pending_hosts ?? 0} 台`,
      `全局正在执行任务：${st.running_tasks} 个`,
      `全局未执行变更单：${st.pending_changes} 张`,
    ];
    if (st.warnings && st.warnings.length) {
      lines.push('', '⚠️ 注意：', ...st.warnings.map((w) => `- ${w}`));
    } else if (st.safe_to_stop && !st.restricted) {
      lines.push('', '✅ 当前没有运行中的任务且策略全部已同步，可以安全下线控制台（docker compose down）。');
    }
    if (state.user?.role !== 'admin') return alert(lines.join('\n'));
    lines.push('', '是否立即下载数据库一致性备份文件（.db）？', '提醒：同时请单独保管好 .env 文件里的加密密钥。');
    if (confirm(lines.join('\n'))) {
      window.location.href = '/api/backup/export';
      toast(st.safe_to_stop ? '已请求下载备份文件，完成后可下线控制台' : '已请求下载备份文件，下线前请先处理检查提示');
    }
  } catch (e) {
    toast(e.message);
  }
}

async function saveAlertSettings() {
  await api('/api/settings', {
    method: 'PUT',
    body: JSON.stringify({
      alert_enabled: document.getElementById('alert-enabled').checked,
      alert_webhook_url: document.getElementById('alert-webhook').value.trim(),
    }),
  });
  toast('告警设置已保存');
  await loadAll();
}

async function testAlert() {
  try {
    await api('/api/alerts/test', { method: 'POST' });
    toast('测试告警发送成功');
  } catch (e) { toast(e.message); }
}

// --- Hosts ---
function getSelectedHostNames() {
  return Array.from(document.querySelectorAll('.host-cb:checked')).map((c) => c.value);
}

function updateScopedButtons() {
  const sel = getSelectedHostNames();
  const envScoped = state.activeEnvFilter === 'all' ? state.hosts : state.hosts.filter((h) => h.env_code === state.activeEnvFilter);
  const pendingInScope = envScoped.filter((h) => h.needs_apply);
  const visibleCount = state.hostSyncFilter === 'pending' ? pendingInScope.length : envScoped.length;
  const scopeLabel = sel.length
    ? `选中 (${sel.length})`
    : `${state.hostSyncFilter === 'pending' ? '待同步' : (state.activeEnvFilter === 'all' ? '全部' : '当前环境')} (${visibleCount})`;
  const dBtn = document.getElementById('btn-scoped-discover');
  const pBtn = document.getElementById('btn-scoped-probe');
  const cBtn = document.getElementById('btn-scoped-check');
  const aBtn = document.getElementById('btn-scoped-apply');
  const pendBtn = document.getElementById('btn-apply-pending-hosts');
  if (dBtn) dBtn.textContent = `🔍 摸底${scopeLabel}`;
  if (pBtn) pBtn.textContent = `📡 探测${scopeLabel}`;
  if (cBtn) cBtn.textContent = `📋 检查${scopeLabel}`;
  if (aBtn) {
    aBtn.textContent = `🚀 下发${scopeLabel}`;
    // With only pending hosts visible, the pending button already covers this list.
    aBtn.classList.toggle('hidden', state.hostSyncFilter === 'pending' && !sel.length);
  }
  if (pendBtn) {
    pendBtn.textContent = `⚡ 下发${state.activeEnvFilter === 'all' ? '全部' : '本环境'}待同步 (${pendingInScope.length})`;
    pendBtn.classList.toggle('hidden', pendingInScope.length === 0);
  }
}

function toggleAllHosts(checked) {
  document.querySelectorAll('.host-cb').forEach((cb) => { cb.checked = checked; });
  updateScopedButtons();
}

function currentHostTarget() {
  const sel = getSelectedHostNames();
  if (sel.length) return sel.join(',');
  if (state.hostSyncFilter === 'pending') {
    return state.hosts.filter((h) => h.needs_apply && (state.activeEnvFilter === 'all' || h.env_code === state.activeEnvFilter))
      .map((h) => h.name).join(',');
  }
  return state.activeEnvFilter === 'all' ? allHostsTarget() : `env:${state.activeEnvFilter}`;
}
function runScopedTask(action) { runTask(action, currentHostTarget()); }

function renderHostFilters() {
  const wrap = document.getElementById('host-env-filters');
  const pills = [{ code: 'all', label: `全部环境 (${state.hosts.length})` }];
  state.envs.forEach((e) => pills.push({ code: e.code, label: `${e.name} (${e.host_count})` }));
  const envScoped = state.activeEnvFilter === 'all' ? state.hosts : state.hosts.filter((h) => h.env_code === state.activeEnvFilter);
  const pendCnt = envScoped.filter((h) => h.needs_apply).length;
  wrap.innerHTML = pills.map((p) => `<button class="filter-pill ${state.activeEnvFilter === p.code ? 'active' : ''}" onclick="setEnvFilter('${escJs(p.code)}')">${esc(p.label)}</button>`).join('')
    + `<button class="filter-pill ${state.hostSyncFilter === 'pending' ? 'active' : ''}" style="${state.hostSyncFilter === 'pending' ? 'background:#d97706;border-color:#d97706;' : (pendCnt ? 'border-color:#f59e0b;color:#b45309;' : '')}" onclick="toggleHostPendingFilter()">⏳ 仅看待同步 (${pendCnt})</button>`;
}

function setEnvFilter(code) { state.activeEnvFilter = code; renderHostFilters(); renderHosts(); }
function toggleHostPendingFilter() { state.hostSyncFilter = state.hostSyncFilter === 'pending' ? 'all' : 'pending'; renderHostFilters(); renderHosts(); }

function renderHostDatalist() {
  const dl = document.getElementById('host-ip-list');
  if (!dl) return;
  dl.innerHTML = state.hosts.map((h) => `<option value="${esc(h.name)}">${esc(h.ip)} (${esc(h.env_code)})</option>`).join('');
}

function renderHosts() {
  let list = state.activeEnvFilter === 'all' ? state.hosts : state.hosts.filter((h) => h.env_code === state.activeEnvFilter);
  if (state.hostSyncFilter === 'pending') {
    list = list.filter((h) => h.needs_apply);
  }
  const tbody = document.getElementById('hosts-tbody');
  const empty = document.getElementById('hosts-empty');
  const allCb = document.getElementById('host-check-all');
  if (allCb) allCb.checked = false;
  if (!list.length) {
    tbody.innerHTML = '';
    empty.textContent = state.hostSyncFilter === 'pending'
      ? '当前范围没有待同步主机。'
      : (canWrite() ? '暂无服务器，请点击右上角添加或批量导入。' : '当前范围暂无服务器。');
    empty.classList.remove('hidden');
    updateScopedButtons();
    return;
  }
  empty.classList.add('hidden');
  tbody.innerHTML = list.map((h) => {
    const tags = (h.tags || []).map((t) => `<span class="tag">${esc(t)}</span>`).join('') || '<span class="muted">-</span>';
    const hs = h.health_status || 'unknown';
    const syncSt = h.sync_status || 'never_applied';
    const appliedMeta = h.applied_at
      ? `<div class="muted">上次下发 ${fmtTime(h.applied_at)}${h.applied_task_id ? ` · <button class="link-btn" onclick="openLogDrawer(${h.applied_task_id})">#${h.applied_task_id}</button>` : ''}</div>`
      : '';
    return `
      <tr>
        <td class="write-action"><input type="checkbox" class="host-cb" value="${esc(h.name)}" onchange="updateScopedButtons()" /></td>
        <td><strong>${esc(h.name)}</strong>${h.notes ? `<div class="muted">${esc(h.notes)}</div>` : ''}</td>
        <td>${envBadge(h.env_code)}</td>
        <td><code>${esc(h.ip)}:${h.ssh_port}</code></td>
        <td><span class="badge badge-${hs}">${HEALTH_LABELS[hs] || hs}</span>${hs === 'drift' && h.ssh_status === 'offline' ? ' <span class="badge badge-offline">SSH 不可达</span>' : ''}${h.drift_detail ? `<div class="muted">${esc(h.drift_detail)}</div>` : ''}</td>
        <td>
          <span class="badge badge-${esc(syncSt)}" style="cursor:pointer;" onclick="openHostPreview('${escJs(h.name)}')" title="点击查看此主机策略同步详情">${SYNC_LABELS[syncSt] || esc(syncSt)}</span>
          ${h.sync_diff_summary && syncSt !== 'synced' ? `<div class="muted">${esc(h.sync_diff_summary)}</div>` : ''}
          ${syncSt === 'synced' && hs === 'offline' ? '<div class="muted" style="color:#dc2626;">⚠️ 节点当前失联，恢复后建议审计核验</div>' : ''}
          ${appliedMeta}
        </td>
        <td>${tags}</td>
        <td><span class="muted">${esc(h.last_info || '未摸底')}</span></td>
        <td>
          <div class="ops-cell">
            <button class="btn btn-default btn-xs" onclick="openHostPreview('${escJs(h.name)}')">生效规则</button>
            <button class="btn btn-default btn-xs" onclick="troubleshooter.openHost('${escJs(h.name)}')">排查</button>
            <button class="btn btn-default btn-xs write-action" onclick="runTask('discover', '${escJs(h.name)}')">摸底</button>
            <button class="btn btn-default btn-xs write-action" onclick="runTask('check', '${escJs(h.name)}')">检查</button>
            <button class="btn btn-danger btn-xs write-action" onclick="confirmApply('${escJs(h.name)}')">下发</button>
            <button class="btn btn-default btn-xs admin-only" onclick="confirmRemove('${escJs(h.name)}')">撤回</button>
            <button class="btn btn-default btn-xs write-action" onclick="openHostModal(${h.id})">编辑</button>
            <button class="btn btn-default btn-xs admin-only" onclick="deleteHost(${h.id}, '${escJs(h.name)}')">删除</button>
          </div>
        </td>
      </tr>
    `;
  }).join('');
  updateScopedButtons();
}

function openHostPreview(hostName) {
  document.getElementById('preview-commands').onclick = () => {
    closeModal('preview-modal');
    policyCommands.open(hostName);
  };
  document.getElementById('preview-title').textContent = `主机「${hostName}」入站规则预览（当前草稿）`;
  const rules = state.hostPreview[hostName] || [];
  const hsync = state.hostSync[hostName] || {};
  const ruleStatuses = hsync.rule_statuses || {};
  const syncSt = hsync.sync_status || 'never_applied';

  const banner = document.getElementById('preview-sync-banner');
  if (banner) {
    banner.className = `alert ${syncSt === 'synced' ? 'alert-ok' : (syncSt === 'drift' || syncSt === 'never_applied' ? 'alert-danger' : 'alert-warn')}`;
    const lastTxt = hsync.applied_at
      ? `上次下发：${fmtTime(hsync.applied_at)}${hsync.applied_task_id ? `（<button class="link-btn" onclick="openLogDrawer(${hsync.applied_task_id})">任务 #${hsync.applied_task_id}</button>）` : ''}`
      : '尚未执行过规则下发';
    const baseCh = (hsync.diff && hsync.diff.base_changed && hsync.diff.base_changed.length)
      ? `<div class="muted" style="margin-top:4px;">基础配置变更：${esc(hsync.diff.base_changed.join('；'))}</div>`
      : '';
    banner.innerHTML = `<strong>${SYNC_LABELS[syncSt] || esc(syncSt)}</strong> — ${esc(hsync.diff_summary || '')}<div class="muted" style="margin-top:3px;">${lastTxt}</div>${baseCh}`;
    banner.classList.remove('hidden');
  }

  const applyBtn = document.getElementById('preview-apply-btn');
  if (applyBtn) {
    applyBtn.classList.toggle('hidden', !hsync.needs_apply);
    applyBtn.onclick = () => {
      closeModal('preview-modal');
      confirmApply(hostName);
    };
  }

  document.getElementById('preview-tbody').innerHTML = rules.map((r) => {
    const portTxt = (r.ports || []).length ? `${r.proto.toUpperCase()} : ${r.ports.join(', ')}` : `${r.proto.toUpperCase()} (全部)`;
    const act = (r.action || 'allow').toLowerCase();
    const cidrs = (r.resolved_cidrs || []).map((c) => `<span class="cidr-pill">${esc(c)}</span>`).join(' ');
    let rSt = syncSt === 'synced' ? 'synced' : (syncSt === 'never_applied' ? 'not_applied' : (syncSt === 'drift' ? 'drift' : (syncSt === 'unknown_baseline' ? 'unknown_baseline' : 'synced')));
    if (r.policy_id != null && ruleStatuses[String(r.policy_id)]) {
      rSt = ruleStatuses[String(r.policy_id)];
    } else if (r.name === 'ssh-from-mgmt' && ruleStatuses.__ssh_baseline__) {
      rSt = ruleStatuses.__ssh_baseline__;
    } else if (r.name && r.name.startsWith('intra-env-') && ruleStatuses.__intra_env__) {
      rSt = ruleStatuses.__intra_env__;
    }
    return `
      <tr>
        <td><strong>${esc(r.desc || r.name)}</strong><div class="muted">${r.policy_id != null ? 'ID ' + Number(r.policy_id) + ' · ' : ''}${esc(r.name)}</div></td>
        <td><span class="badge badge-${esc(rSt)}">${RULE_SYNC_LABELS[rSt] || esc(rSt)}</span></td>
        <td><span class="badge badge-${act}">${act.toUpperCase()}</span></td>
        <td><code>${esc(portTxt)}</code></td>
        <td><div class="cidr-list">${cidrs || '-'}</div></td>
      </tr>
    `;
  }).join('');

  const removedWrap = document.getElementById('preview-removed-wrap');
  const removed = (hsync.diff && hsync.diff.removed) || [];
  if (removedWrap) {
    if (removed.length) {
      removedWrap.innerHTML = `<strong>🗑️ 以下 ${removed.length} 条策略在控制台中已删除/停用或移出目标，但当前主机 nftables 中仍生效（重新下发后将自动移除）：</strong>`
        + `<div style="margin-top:6px;">${removed.map((x) => `<span class="tag tag-gray">[${esc((x.action || 'allow').toUpperCase())}] ${esc(x.name)}</span>`).join(' ')}</div>`;
      removedWrap.classList.remove('hidden');
    } else {
      removedWrap.classList.add('hidden');
    }
  }

  document.getElementById('preview-modal').classList.remove('hidden');
}

function toggleAuthInput() {
  const t = document.getElementById('host-auth-type').value;
  document.getElementById('auth-password-box').classList.toggle('hidden', t !== 'password');
  document.getElementById('auth-key-box').classList.toggle('hidden', t !== 'ssh_key');
}

function openHostModal(hostId = null) {
  const h = hostId ? state.hosts.find((x) => x.id === hostId) : null;
  document.getElementById('host-modal-title').textContent = h ? `编辑服务器：${h.name}` : '添加服务器';
  document.getElementById('host-id').value = h ? h.id : '';
  document.getElementById('host-name').value = h ? h.name : '';
  document.getElementById('host-ip').value = h ? h.ip : '';
  document.getElementById('host-user').value = h ? h.ssh_user : 'root';
  document.getElementById('host-port').value = h ? h.ssh_port : 22;
  document.getElementById('host-tags').value = h ? (h.tags || []).join(', ') : '';
  document.getElementById('host-auth-type').value = h ? h.auth_type : 'password';
  document.getElementById('host-password').value = '';
  document.getElementById('host-key').value = '';
  document.getElementById('host-notes').value = h ? (h.notes || '') : '';
  document.getElementById('secret-hint').textContent = h && h.has_secret ? '（留空保持不变）' : '';
  document.getElementById('key-hint').textContent = h && h.has_secret ? '（留空保持不变）' : '';
  toggleAuthInput();
  const envSel = document.getElementById('host-env');
  envSel.innerHTML = state.envs.map((e) => `<option value="${esc(e.code)}">${esc(e.name)} (${esc(e.code)})</option>`).join('');
  envSel.value = h ? h.env_code : (state.activeEnvFilter !== 'all' ? state.activeEnvFilter : (state.envs[0]?.code || 'prod'));
  document.getElementById('host-modal').classList.remove('hidden');
}

async function deleteHost(id, name) {
  if (!confirm(`确定删除服务器「${name}」吗？`)) return;
  try { await api(`/api/hosts/${id}`, { method: 'DELETE' }); toast('已删除'); await loadAll(); } catch (e) { toast(e.message); }
}

function openImportModal() {
  document.getElementById('import-text').value = '';
  document.getElementById('import-file').value = '';
  document.getElementById('import-result').classList.add('hidden');
  document.getElementById('import-modal').classList.remove('hidden');
}
function readImportFile(input) {
  const f = input.files && input.files[0]; if (!f) return;
  const r = new FileReader(); r.onload = () => { document.getElementById('import-text').value = r.result || ''; }; r.readAsText(f, 'utf-8');
}
async function submitImport() {
  const csv_text = document.getElementById('import-text').value;
  if (!csv_text.trim()) return toast('请上传或粘贴 CSV');
  try {
    const res = await api('/api/hosts/import', { method: 'POST', body: JSON.stringify({ csv_text, overwrite: document.getElementById('import-overwrite').checked }) });
    const box = document.getElementById('import-result');
    box.textContent = `导入完成：新增 ${res.created}，更新 ${res.updated}，跳过 ${res.skipped}` + (res.errors?.length ? '\n' + res.errors.join('\n') : '');
    box.style.whiteSpace = 'pre-wrap'; box.classList.remove('hidden'); await loadAll();
  } catch (e) { toast(e.message); }
}
function exportHosts() { window.location.href = '/api/hosts/export?include_secret=false'; }

// --- Environments ---
function renderEnvs() {
  document.getElementById('envs-grid').innerHTML = state.envs.map((e) => {
    const intra = e.intra_allow_all ? '<span class="tag">同环境默认互通</span>' : '<span class="tag tag-gray">同环境按策略放行</span>';
    const cidrs = (e.cidrs || []).map((c) => `<span class="cidr-pill">${esc(c)}</span>`).join('') || '<span class="muted">自动汇总本环境服务器 IP</span>';
    return `
      <div class="zone-card" style="border-left: 4px solid ${esc(e.color)}">
        <div class="zone-head">
          <div><div class="zone-title">${esc(e.name)} <span class="zone-code">(${esc(e.code)})</span></div><div class="muted" style="margin-top:4px;">${e.host_count} 台 · ${intra}</div></div>
          <div class="ops-cell"><button class="btn btn-default btn-xs write-action" onclick="openEnvModal('${escJs(e.code)}')">编辑</button><button class="btn btn-default btn-xs admin-only" onclick="deleteEnv('${escJs(e.code)}')">删除</button></div>
        </div>
        ${e.description ? `<div class="zone-desc">${esc(e.description)}</div>` : ''}
        <div class="cidr-list">${cidrs}</div>
      </div>`;
  }).join('');
}
function openEnvModal(code = null) {
  const e = code ? state.envs.find((x) => x.code === code) : null;
  document.getElementById('env-modal-title').textContent = e ? `编辑环境：${e.name}` : '新增环境';
  const el = document.getElementById('env-code'); el.value = e ? e.code : ''; el.readOnly = Boolean(e);
  document.getElementById('env-name').value = e ? e.name : '';
  document.getElementById('env-color').value = e ? e.color : '#165dff';
  document.getElementById('env-intra').checked = e ? Boolean(e.intra_allow_all) : true;
  document.getElementById('env-cidrs').value = e ? (e.cidrs || []).join('\n') : '';
  document.getElementById('env-desc').value = e ? (e.description || '') : '';
  document.getElementById('env-modal').classList.remove('hidden');
}
async function deleteEnv(code) {
  if (!confirm(`确定删除环境 ${code}？`)) return;
  try { await api(`/api/environments/${encodeURIComponent(code)}`, { method: 'DELETE' }); toast('已删除'); await loadAll(); } catch (e) { toast(e.message); }
}

// --- Matrix & Policies (Priority, DENY, Conflict Analyzer, Hit Count) ---
function renderMatrix() {
  const wrap = document.getElementById('matrix-wrap');
  if (!state.envs.length) return (wrap.innerHTML = '');
  const isAccept = (state.defaultPolicy || 'accept') === 'accept';
  const sel = document.getElementById('fw-default-policy-select');
  if (sel) sel.value = isAccept ? 'accept' : 'drop';
  const hint = document.getElementById('default-policy-hint');
  if (hint) {
    hint.innerHTML = isAccept
      ? '当前：<strong>隔离模式（默认放行 accept）</strong> — 仅拦截上方启用的 DENY 规则与应急封 IP，公共基础服务/K8s/业务端口默认互通'
      : '当前：<strong>严格模式（默认拒绝 drop）</strong> — 未命中任何放行策略的入站流量一律阻断并限速记日志';
  }
  const head = `<tr><th>源环境 ↘ 目标环境</th>${state.envs.map((e) => `<th>${envBadge(e.code)}</th>`).join('')}</tr>`;
  const rows = state.envs.map((src) => {
    const cells = state.envs.map((dst) => {
      const allowItems = (state.matrix[src.code] && state.matrix[src.code][dst.code]) || [];
      const denyItems = (state.matrixDeny[src.code] && state.matrixDeny[src.code][dst.code]) || [];
      if (isAccept) {
        if (denyItems.length) {
          const allowNote = allowItems.map((x) => `<span class="matrix-item">➡️ 例外放行: ${esc(x)}</span>`).join('');
          const denyNote = denyItems.map((x) => `<span class="matrix-item">🔒 ${esc(x)}</span>`).join('');
          return `<td class="matrix-cell-deny">${allowNote}${denyNote}</td>`;
        }
        if (allowItems.length) {
          return `<td class="${src.code === dst.code ? 'matrix-cell-self' : 'matrix-cell-allow'}">${allowItems.map((x) => `<span class="matrix-item">➡️ ${esc(x)}</span>`).join('')}</td>`;
        }
        return `<td class="${src.code === dst.code ? 'matrix-cell-self' : 'matrix-cell-allow'}"><span class="matrix-item">✅ 默认互通</span></td>`;
      }
      if (!allowItems.length) return `<td class="matrix-cell-deny">🔒 隔离拒绝</td>`;
      return `<td class="${src.code === dst.code ? 'matrix-cell-self' : 'matrix-cell-allow'}">${allowItems.map((x) => `<span class="matrix-item">➡️ ${esc(x)}</span>`).join('')}</td>`;
    }).join('');
    return `<tr><th>${envBadge(src.code)}</th>${cells}</tr>`;
  }).join('');
  wrap.innerHTML = `<table class="matrix-table"><thead>${head}</thead><tbody>${rows}</tbody></table>`;
}

async function saveDefaultPolicy(val) {
  try {
    await api('/api/settings', { method: 'PUT', body: JSON.stringify({ fw_default_policy: val }) });
    toast(val === 'accept' ? '已切换为：隔离模式（默认放行 accept）' : '已切换为：严格模式（默认拒绝 drop）');
    await loadAll();
  } catch (e) {
    toast(e.message);
    await loadAll();
  }
}

function analyzeAndShow() {
  const bar = document.getElementById('policy-analysis-bar');
  const issues = state.analysis.issues || [];
  const c = state.analysis.counts || {};
  if (!issues.length) {
    bar.innerHTML = '<strong>✅ 策略体检通过：</strong>未检测到冲突、重复、冗余或孤儿策略。';
    bar.classList.remove('hidden');
    return;
  }
  bar.innerHTML = `
    <div style="margin-bottom:6px;">
      <strong>⚠️ 策略体检发现：</strong>
      冲突 <strong>${c.conflict || 0}</strong> · 重复 <strong>${c.duplicate || 0}</strong> · 被覆盖冗余 <strong>${c.shadowed || 0}</strong> · 孤儿 <strong>${c.orphan || 0}</strong> · 零命中(僵尸) <strong>${c.zombie || 0}</strong>
    </div>
    ${issues.slice(0, 12).map((i) => `<div class="analysis-item">• [<strong>${esc(i.policy_name)}</strong>] ${esc(i.message)}</div>`).join('')}
  `;
  bar.classList.remove('hidden');
}

function renderPolicySyncFilters() {
  const wrap = document.getElementById('policy-sync-filters');
  if (!wrap) return;
  const allCnt = state.policies.length;
  const pendCnt = state.policies.filter((p) => (p.deploy_status?.pending_count || 0) > 0).length;
  const syncedCnt = state.policies.filter((p) => p.enabled && p.deploy_status?.status === 'synced').length;
  const disCnt = state.policies.filter((p) => !p.enabled).length;
  const pills = [
    { key: 'all', label: `全部策略 (${allCnt})` },
    { key: 'pending', label: `⏳ 待下发 / 未同步 (${pendCnt})`, warn: pendCnt > 0 },
    { key: 'synced', label: `✅ 已全部下发 (${syncedCnt})` },
    { key: 'disabled', label: `已停用 (${disCnt})` },
  ];
  wrap.innerHTML = pills.map((it) => {
    const active = state.policySyncFilter === it.key;
    const style = active && it.key === 'pending'
      ? 'background:#d97706;border-color:#d97706;'
      : (!active && it.warn ? 'border-color:#f59e0b;color:#b45309;' : '');
    return `<button class="filter-pill ${active ? 'active' : ''}" style="${style}" onclick="setPolicySyncFilter('${it.key}')">${esc(it.label)}</button>`;
  }).join('');
}

function setPolicySyncFilter(key) {
  state.policySyncFilter = key;
  renderPolicies();
}

function renderPolicyDeployCell(p) {
  const ds = p.deploy_status || {};
  const st = ds.status || (p.enabled ? 'not_applied' : 'disabled');
  const total = ds.total_targets || 0;
  const synced = ds.synced_count || 0;
  const pend = ds.pending_count || 0;
  const stale = ds.stale_count || 0;
  let pillText = '';
  if (st === 'synced') pillText = `✅ 已下发 ${synced}/${total} 台`;
  else if (st === 'partial') pillText = `⏳ 已下发 ${synced}/${total} 台 · ${pend} 待同步`;
  else if (st === 'outdated') pillText = stale > 0 && synced === total ? `⏳ ${stale} 台待撤除` : `⏳ 有变更待下发 (${pend} 台)`;
  else if (st === 'unknown_baseline') pillText = `❓ 需建立基线 (${ds.unknown_baseline_count || pend}/${total} 台)`;
  else if (st === 'not_applied') pillText = `⚠️ 未下发 0/${total} 台`;
  else if (st === 'drift') pillText = `⚠️ 主机漂移 (${ds.drift_count || pend} 台)`;
  else if (st === 'out_of_scope') pillText = '🔒 非当前环境范围';
  else if (st === 'orphan') pillText = '⚪ 无匹配主机 (0)';
  else if (st === 'pending_disable') pillText = `⚠️ 已停用 · ${stale} 台仍生效`;
  else pillText = '已停用';

  const hosts = ds.hosts || [];
  const chips = hosts.slice(0, 3).map((h) => {
    const cls = h.status === 'synced' ? 'chip-ok' : ((h.status === 'outdated' || h.status === 'unknown_baseline') ? 'chip-warn' : 'chip-err');
    const icon = h.status === 'synced' ? '✓' : '!';
    return `<span class="mini-host-chip ${cls}" title="${esc(h.name)} (${esc(h.ip)}) — ${esc(POLICY_HOST_STATUS_LABELS[h.status] || h.status)}">${icon} ${esc(h.name)}</span>`;
  }).join('');
  const more = hosts.length > 3 ? `<span class="mini-host-chip">+${hosts.length - 3} 台</span>` : '';

  return `
    <div>
      <button type="button" class="deploy-pill deploy-pill-${esc(st)}" onclick="openPolicyDeployModal(${p.id})" title="点击查看受此策略影响的所有服务器及下发状态">${esc(pillText)}</button>
      ${hosts.length ? `<div class="mini-host-chips">${chips}${more}</div>` : ''}
    </div>
  `;
}

function renderPolicies() {
  renderPolicySyncFilters();
  const tbody = document.getElementById('policies-tbody');
  const empty = document.getElementById('policies-empty');
  empty.classList.add('hidden');

  const mgmtZone = state.zones.find((z) => z.name === 'mgmt_net');
  const mgmtCidrs = mgmtZone && mgmtZone.cidrs && mgmtZone.cidrs.length ? mgmtZone.cidrs.join(', ') : '未配置';
  const bSsh = state.baselineSsh || {};
  const bTot = bSsh.total_targets ?? state.hosts.length;
  const bSync = bSsh.synced_count ?? 0;
  const bPend = bSsh.pending_count ?? 0;
  const bCls = bTot === 0 ? 'orphan' : (bPend === 0 ? 'synced' : (bSync > 0 ? 'partial' : 'not_applied'));
  const bTxt = bTot === 0 ? '无主机' : (bPend === 0 ? `✅ 已下发 ${bSync}/${bTot} 台` : `⏳ 已下发 ${bSync}/${bTot} 台 · ${bPend} 待同步`);
  const baseRow = state.policySyncFilter === 'all' ? `
    <tr style="background:#f8fafc;">
      <td><code>#0</code> <span class="tag tag-gray">内置</span></td>
      <td><input type="checkbox" checked disabled /></td>
      <td><span class="badge badge-allow">ALLOW</span></td>
      <td><strong>基线：管理网段 SSH 放行</strong><div class="muted">永远排在最前，防止管理锁死（来源：${esc(mgmtCidrs)}）</div></td>
      <td><div class="flow-pill"><span class="tag">地址簿: mgmt_net</span> <span class="arrow-oneway">──▶ 单向</span> <span class="tag tag-gray">全部主机</span></div></td>
      <td><code>TCP : 各机SSH端口</code></td>
      <td><button type="button" class="deploy-pill deploy-pill-${bCls}" onclick="openBaselineDeployModal()">${esc(bTxt)}</button></td>
      <td><span class="muted">内置</span></td>
      <td><button class="btn btn-default btn-xs write-action" onclick="openZoneModal('mgmt_net')">编辑 mgmt_net</button></td>
    </tr>
  ` : '';

  const filteredPolicies = state.policies.filter((p) => {
    if (state.policySyncFilter === 'pending') return (p.deploy_status?.pending_count || 0) > 0;
    if (state.policySyncFilter === 'synced') return p.enabled && p.deploy_status?.status === 'synced';
    if (state.policySyncFilter === 'disabled') return !p.enabled;
    return true;
  });

  const customRows = filteredPolicies.map((p) => {
    const idx = state.policies.findIndex((x) => x.id === p.id);
    const act = p.action || 'allow';
    const arrow = p.direction === 'bidirectional' ? '<span class="arrow-bi">⇄ 双向</span>' : '<span class="arrow-oneway">──▶ 单向</span>';
    const sameTag = p.same_env_only ? '<span class="tag tag-gray">仅同环境</span>' : '';
    const ports = (p.ports || []).length ? `${p.proto.toUpperCase()} : ${p.ports.join(', ')}` : `${p.proto.toUpperCase()} (全部)`;
    const hits = p.hit_count || 0;
    const hitBadge = hits > 0 ? `<span class="badge badge-online">${hits.toLocaleString()}</span>` : '<span class="badge badge-unknown">0 (待采/僵尸)</span>';
    const hasPending = canWrite() && (p.deploy_status?.pending_count || 0) > 0;
    return `
      <tr style="${p.enabled ? '' : 'opacity:0.65;'}">
        <td>
          <div class="prio-cell">
            <code>#${p.priority}</code>
            <button class="btn btn-default btn-xs write-action" ${!_hasGlobalEnvScope() || idx <= 0 ? 'disabled' : ''} onclick="movePolicy(${idx}, -1)">↑</button>
            <button class="btn btn-default btn-xs write-action" ${!_hasGlobalEnvScope() || idx === state.policies.length - 1 ? 'disabled' : ''} onclick="movePolicy(${idx}, 1)">↓</button>
          </div>
        </td>
        <td><input type="checkbox" ${p.enabled ? 'checked' : ''} ${canWrite() ? '' : 'disabled'} onchange="togglePolicy(${p.id}, this.checked)" /></td>
        <td><span class="badge badge-${act}">${act === 'deny' ? 'DENY' : 'ALLOW'}</span></td>
        <td><strong>${esc(p.name)}</strong><div class="muted">ID ${Number(p.id)}${p.description ? ' · ' + esc(p.description) : ''}</div></td>
        <td><div class="flow-pill">${fmtObj(p.src_type, p.src_value)} ${arrow} ${fmtObj(p.dst_type, p.dst_value)} ${sameTag}</div></td>
        <td><code>${esc(ports)}</code></td>
        <td>${renderPolicyDeployCell(p)}</td>
        <td>${hitBadge}</td>
        <td>
          <div class="ops-cell">
            <button class="btn ${hasPending ? 'btn-danger' : 'btn-default'} btn-xs" onclick="openPolicyDeployModal(${p.id})">${hasPending ? '详情 / 下发' : '详情'}</button>
            ${p.enabled ? `<button class="btn btn-default btn-xs" onclick="policyVerification.forPolicy(${Number(p.id)})">验证</button>` : ''}
            <button class="btn btn-default btn-xs write-action" onclick="openPolicyModal(${p.id})">编辑</button>
            <button class="btn btn-default btn-xs write-action" onclick="deletePolicy(${p.id})">删除</button>
          </div>
        </td>
      </tr>
    `;
  }).join('');

  const isAccept = (state.defaultPolicy || 'accept') === 'accept';
  const intraRows = (isAccept || state.policySyncFilter !== 'all') ? '' : state.envs.filter((e) => e.intra_allow_all).map((e) => `
    <tr style="background:#f8fafc;">
      <td><code>#9999</code> <span class="tag tag-gray">内置</span></td>
      <td><input type="checkbox" checked disabled /></td>
      <td><span class="badge badge-allow">ALLOW</span></td>
      <td><strong>环境内默认互通：${esc(e.name)}</strong><div class="muted">由「环境与隔离域」开关自动生成</div></td>
      <td><div class="flow-pill">${envBadge(e.code)} <span class="arrow-bi">⇄ 双向</span> ${envBadge(e.code)}</div></td>
      <td><code>ANY (全部)</code></td>
      <td><span class="muted">随环境主机同步</span></td>
      <td><span class="muted">内置</span></td>
      <td><button class="btn btn-default btn-xs write-action" onclick="openEnvModal('${escJs(e.code)}')">调整开关</button></td>
    </tr>
  `).join('');

  const endRow = state.policySyncFilter !== 'all' ? '' : (isAccept ? `
    <tr style="background:#f0fdf4;">
      <td><code>#END</code> <span class="tag tag-gray">兜底</span></td>
      <td><input type="checkbox" checked disabled /></td>
      <td><span class="badge badge-allow">ACCEPT</span></td>
      <td><strong>默认放行所有未匹配入站（隔离模式）</strong><div class="muted">nftables input 链 policy accept；仅拦截上方启用的 DENY 规则与应急封 IP（公共基础服务/K8s/同环境默认互通）</div></td>
      <td><div class="flow-pill"><span class="tag tag-gray">任意来源 (any)</span> <span class="arrow-oneway">──▶</span> <span class="tag tag-gray">全部主机</span></div></td>
      <td><code>ANY (全部)</code></td>
      <td><span class="muted">随全量主机同步</span></td>
      <td><span class="muted">兜底</span></td>
      <td><span class="muted admin-only">上方切换模式</span></td>
    </tr>
  ` : `
    <tr style="background:#fef2f2;">
      <td><code>#END</code> <span class="tag tag-gray">兜底</span></td>
      <td><input type="checkbox" checked disabled /></td>
      <td><span class="badge badge-deny">DROP</span></td>
      <td><strong>默认拒绝所有未匹配入站（严格白名单模式）</strong><div class="muted">nftables input 链 policy drop；未命中上方任何放行规则的流量一律丢弃并限速记日志</div></td>
      <td><div class="flow-pill"><span class="tag tag-gray">任意来源 (any)</span> <span class="arrow-oneway">──▶</span> <span class="tag tag-gray">全部主机</span></div></td>
      <td><code>ANY (全部)</code></td>
      <td><span class="muted">随全量主机同步</span></td>
      <td><span class="muted">兜底</span></td>
      <td><span class="muted admin-only">上方切换模式</span></td>
    </tr>
  `);

  if (state.policySyncFilter !== 'all' && !filteredPolicies.length) {
    tbody.innerHTML = '';
    empty.textContent = state.policySyncFilter === 'pending' ? '✅ 当前所有策略均已全部同步下发，无遗漏主机。' : '当前筛选条件下暂无策略。';
    empty.classList.remove('hidden');
    return;
  }

  tbody.innerHTML = baseRow + customRows + intraRows + endRow;
}

function openPolicyDeployModal(policyId) {
  const p = state.policies.find((x) => x.id === policyId);
  if (!p) return;
  const ds = p.deploy_status || {};
  const hosts = ds.hosts || [];
  const pendingHosts = ds.pending_hosts || [];
  const allTargets = ds.all_target_hosts || [];

  document.getElementById('pdeploy-title').textContent = `策略 ID ${p.id}「${p.name}」下发覆盖详情`;
  const sumEl = document.getElementById('pdeploy-summary');
  if (!p.enabled) {
    sumEl.className = `alert ${ds.stale_count ? 'alert-warn' : 'alert-info'}`;
    sumEl.innerHTML = ds.stale_count
      ? `<strong>⚠️ 策略已在控制台停用，但以下 ${ds.stale_count} 台服务器仍生效中</strong> — 请点击下方按钮重新下发这些主机以清除旧规则。`
      : '<strong>已停用</strong> — 当前没有任何服务器运行此策略。';
  } else {
    sumEl.className = `alert ${pendingHosts.length ? 'alert-warn' : 'alert-ok'}`;
    const bits = [
      `覆盖主机 <strong>${ds.total_targets || 0}</strong> 台`,
      `✅ 已生效 <strong>${ds.synced_count || 0}</strong> 台`,
    ];
    if (ds.outdated_count) bits.push(`⏳ 有变更待下发 <strong>${ds.outdated_count}</strong> 台`);
    if (ds.not_applied_count) bits.push(`⚠️ 未下发 <strong>${ds.not_applied_count}</strong> 台`);
    if (ds.drift_count) bits.push(`⚠️ 漂移 <strong>${ds.drift_count}</strong> 台`);
    if (ds.unknown_baseline_count) bits.push(`❓ 基线未知 <strong>${ds.unknown_baseline_count}</strong> 台`);
    if (ds.stale_count) bits.push(`🗑️ 范围外待撤除 <strong>${ds.stale_count}</strong> 台`);
    sumEl.innerHTML = bits.join(' &nbsp;·&nbsp; ');
  }

  const tbody = document.getElementById('pdeploy-tbody');
  const empty = document.getElementById('pdeploy-empty');
  if (!hosts.length) {
    tbody.innerHTML = '';
    empty.classList.remove('hidden');
  } else {
    empty.classList.add('hidden');
    tbody.innerHTML = hosts.map((h) => {
      const timeTxt = h.applied_at
        ? `${fmtTime(h.applied_at)}${h.applied_task_id ? ` · <button class="link-btn" onclick="openLogDrawer(${h.applied_task_id})">任务 #${h.applied_task_id}</button>` : ''}`
        : '<span class="muted">从未下发</span>';
      return `
        <tr>
          <td><strong>${esc(h.name)}</strong></td>
          <td>${envBadge(h.env_code)}</td>
          <td><code>${esc(h.ip)}</code></td>
          <td><span class="tag tag-gray">${esc(POLICY_ROLE_LABELS[h.role] || h.role)}</span></td>
          <td><span class="badge badge-${esc(h.status)}">${POLICY_HOST_STATUS_LABELS[h.status] || esc(h.status)}</span></td>
          <td>${timeTxt}</td>
          <td>
            <div class="ops-cell">
              <button class="btn btn-default btn-xs" onclick="closeModal('policy-deploy-modal'); policyCommands.open('${escJs(h.name)}', ${Number(p.id)})">下发命令</button>
              <button class="btn btn-default btn-xs write-action" onclick="runTask('check', '${escJs(h.name)}')">检查</button>
              <button class="btn ${h.status === 'synced' ? 'btn-default' : 'btn-danger'} btn-xs write-action" onclick="closeModal('policy-deploy-modal'); confirmApply('${escJs(h.name)}')">${h.status === 'synced' ? '重推' : '下发'}</button>
            </div>
          </td>
        </tr>
      `;
    }).join('');
  }

  const btnCheck = document.getElementById('pdeploy-btn-check');
  const btnAll = document.getElementById('pdeploy-btn-apply-all');
  const btnPend = document.getElementById('pdeploy-btn-apply-pending');

  btnCheck.classList.toggle('hidden', pendingHosts.length === 0);
  btnCheck.textContent = `📋 检查待同步 Diff (${pendingHosts.length} 台)`;
  btnCheck.onclick = () => { closeModal('policy-deploy-modal'); checkPendingHosts(pendingHosts); };

  btnAll.classList.toggle('hidden', allTargets.length === 0 || pendingHosts.length === allTargets.length);
  btnAll.textContent = `🔄 重推全部目标主机 (${allTargets.length} 台)`;
  btnAll.onclick = () => { closeModal('policy-deploy-modal'); applyPendingHosts(allTargets, `策略「${p.name}」全部目标主机`); };

  btnPend.classList.toggle('hidden', pendingHosts.length === 0);
  btnPend.textContent = !p.enabled
    ? `🚀 同步停用 (${pendingHosts.length} 台)`
    : `🚀 一键下发待同步主机 (${pendingHosts.length} 台)`;
  btnPend.onclick = () => { closeModal('policy-deploy-modal'); applyPendingHosts(pendingHosts, `策略「${p.name}」待同步主机`); };

  document.getElementById('policy-deploy-modal').classList.remove('hidden');
}

function openBaselineDeployModal() {
  const bSsh = state.baselineSsh || {};
  const pendingSet = new Set(bSsh.pending_hosts || []);
  document.getElementById('pdeploy-title').textContent = '基线策略「管理网段 SSH 放行 (mgmt_net)」覆盖详情';
  const sumEl = document.getElementById('pdeploy-summary');
  sumEl.className = `alert ${pendingSet.size ? 'alert-warn' : 'alert-ok'}`;
  sumEl.innerHTML = `全部纳管主机 <strong>${state.hosts.length}</strong> 台 &nbsp;·&nbsp; ✅ 已同步 <strong>${bSsh.synced_count || 0}</strong> 台 &nbsp;·&nbsp; ⏳ 待同步 <strong>${pendingSet.size}</strong> 台`;

  const tbody = document.getElementById('pdeploy-tbody');
  const empty = document.getElementById('pdeploy-empty');
  if (!state.hosts.length) {
    tbody.innerHTML = '';
    empty.classList.remove('hidden');
  } else {
    empty.classList.add('hidden');
    tbody.innerHTML = state.hosts.map((h) => {
      const st = pendingSet.has(h.name)
        ? (h.sync_status === 'drift'
          ? 'drift'
          : (h.sync_status === 'never_applied'
            ? 'not_applied'
            : (h.sync_status === 'unknown_baseline' ? 'unknown_baseline' : 'outdated')))
        : 'synced';
      const timeTxt = h.applied_at
        ? `${fmtTime(h.applied_at)}${h.applied_task_id ? ` · <button class="link-btn" onclick="openLogDrawer(${h.applied_task_id})">任务 #${h.applied_task_id}</button>` : ''}`
        : '<span class="muted">从未下发</span>';
      return `
        <tr>
          <td><strong>${esc(h.name)}</strong></td>
          <td>${envBadge(h.env_code)}</td>
          <td><code>${esc(h.ip)}:${h.ssh_port}</code></td>
          <td><span class="tag tag-gray">全局基线</span></td>
          <td><span class="badge badge-${esc(st)}">${POLICY_HOST_STATUS_LABELS[st] || esc(st)}</span></td>
          <td>${timeTxt}</td>
          <td>
            <div class="ops-cell">
              <button class="btn btn-default btn-xs write-action" onclick="runTask('check', '${escJs(h.name)}')">检查</button>
              <button class="btn ${st === 'synced' ? 'btn-default' : 'btn-danger'} btn-xs write-action" onclick="closeModal('policy-deploy-modal'); confirmApply('${escJs(h.name)}')">${st === 'synced' ? '重推' : '下发'}</button>
            </div>
          </td>
        </tr>
      `;
    }).join('');
  }
  const pendArr = Array.from(pendingSet);
  const btnCheck = document.getElementById('pdeploy-btn-check');
  const btnAll = document.getElementById('pdeploy-btn-apply-all');
  const btnPend = document.getElementById('pdeploy-btn-apply-pending');
  btnCheck.classList.toggle('hidden', pendArr.length === 0);
  btnCheck.textContent = `📋 检查待同步 Diff (${pendArr.length} 台)`;
  btnCheck.onclick = () => { closeModal('policy-deploy-modal'); checkPendingHosts(pendArr); };
  btnAll.classList.add('hidden');
  btnPend.classList.toggle('hidden', pendArr.length === 0);
  btnPend.textContent = `🚀 一键下发待同步主机 (${pendArr.length} 台)`;
  btnPend.onclick = () => { closeModal('policy-deploy-modal'); applyPendingHosts(pendArr, '基线待同步主机'); };
  document.getElementById('policy-deploy-modal').classList.remove('hidden');
}

async function movePolicy(idx, delta) {
  const arr = state.policies.map((p) => p.id);
  const ni = idx + delta;
  if (ni < 0 || ni >= arr.length) return;
  [arr[idx], arr[ni]] = [arr[ni], arr[idx]];
  try { await api('/api/policies/reorder', { method: 'POST', body: JSON.stringify({ ordered_ids: arr }) }); await loadAll(); } catch (e) { toast(e.message); }
}

function renderPolicyValueHint(side) {
  const type = document.getElementById(`policy-${side}-type`).value;
  const wrap = document.getElementById(`policy-${side}-val-wrap`);
  if (side === 'src' && wrap) wrap.classList.toggle('hidden', type === 'any');
  const chipsEl = document.getElementById(`policy-${side}-chips`);
  let items = [];
  if (type === 'env') items = state.envs.map((e) => ({ val: e.code, text: `${e.name}(${e.code})` }));
  else if (type === 'host') items = state.hosts.map((h) => ({ val: h.name, text: h.name }));
  else if (type === 'zone') items = state.zones.map((z) => ({ val: z.name, text: `${z.label}(${z.name})` }));
  else if (type === 'tag') {
    const s = new Set(['nginx', 'web', 'app', 'db', 'redis', 'mq', 'k8s', 'monitor', 'harbor', 'jenkins', 'gitlab']);
    state.hosts.forEach((h) => (h.tags || []).forEach((t) => s.add(t)));
    items = Array.from(s).map((t) => ({ val: t, text: t }));
  }
  chipsEl.innerHTML = items.map((i) => `<button type="button" class="chip" onclick="appendPolicyVal('${escJs(side)}', '${escJs(i.val)}')">+ ${esc(i.text)}</button>`).join('');
}

function appendPolicyVal(side, val) {
  const input = document.getElementById(`policy-${side}-value`);
  const cur = input.value.split(/[,，\s]+/).map((s) => s.trim()).filter(Boolean);
  if (!cur.includes(val)) cur.push(val);
  input.value = cur.join(',');
}

function openPolicyModal(policyId = null, preset = null) {
  const p = preset || (policyId ? state.policies.find((x) => x.id === policyId) : null);
  document.getElementById('policy-modal-title').textContent = policyId ? '编辑访问策略' : '新增访问策略';
  document.getElementById('policy-id').value = policyId || '';
  document.getElementById('policy-name').value = p ? p.name : '';
  document.getElementById('policy-action').value = p ? (p.action || 'allow') : 'allow';
  document.getElementById('policy-priority').value = p && p.priority != null ? p.priority : ((state.policies.length + 1) * 10);
  document.getElementById('policy-direction').value = p ? p.direction : 'oneway';
  document.getElementById('policy-enabled').checked = p ? (p.enabled !== false) : true;
  document.getElementById('policy-src-type').value = p ? p.src_type : 'env';
  document.getElementById('policy-src-value').value = p ? (p.src_value || '') : '';
  document.getElementById('policy-dst-type').value = p ? p.dst_type : 'tag';
  document.getElementById('policy-dst-value').value = p ? (p.dst_value || '') : '';
  document.getElementById('policy-proto').value = p ? p.proto : 'tcp';
  document.getElementById('policy-ports').value = p && p.ports ? p.ports.join(', ') : '';
  document.getElementById('policy-same-env').checked = p ? Boolean(p.same_env_only) : false;
  document.getElementById('policy-desc').value = p ? (p.description || '') : '';
  renderPolicyValueHint('src'); renderPolicyValueHint('dst');
  document.getElementById('policy-modal').classList.remove('hidden');
}

function openPolicyTemplate(kind) {
  const presets = {
    harbor: { name: '全环境单向拉取 Harbor', action: 'allow', priority: 100, direction: 'oneway', src_type: 'env', src_value: 'prod,qa,test', dst_type: 'tag', dst_value: 'harbor', proto: 'tcp', ports: [80, 443], same_env_only: false, description: '业务环境单向拉取 Harbor' },
    jenkins: { name: 'Jenkins 单向发布', action: 'allow', priority: 100, direction: 'oneway', src_type: 'tag', src_value: 'jenkins', dst_type: 'env', dst_value: 'prod,qa,test', proto: 'tcp', ports: [22], same_env_only: false, description: 'Jenkins 单向 SSH 发布' },
    same_env_db: { name: '同环境连数据库', action: 'allow', priority: 100, direction: 'oneway', src_type: 'tag', src_value: 'app', dst_type: 'tag', dst_value: 'db', proto: 'tcp', ports: [3306, 5432], same_env_only: true, description: '防跨环境串库' },
    deny_ip: { name: '显式拒绝测试异常机访问生产库', action: 'deny', priority: 5, direction: 'oneway', src_type: 'host', src_value: 'test-app-01', dst_type: 'tag', dst_value: 'db', proto: 'tcp', ports: [3306], same_env_only: false, description: '最高优先级显式 DENY，排在放行规则之前' },
  };
  openPolicyModal(null, presets[kind]);
}

async function togglePolicy(id, enabled) {
  const p = state.policies.find((x) => x.id === id); if (!p) return;
  try { await api(`/api/policies/${id}`, { method: 'PUT', body: JSON.stringify({ ...p, enabled }) }); await loadAll(); } catch (e) { toast(e.message); }
}
async function deletePolicy(id) {
  if (!confirm('确定删除这条策略吗？')) return;
  try { await api(`/api/policies/${id}`, { method: 'DELETE' }); toast('已删除'); await loadAll(); } catch (e) { toast(e.message); }
}

// --- Changes & Snapshots ---
function renderChangesAndSnaps() {
  const reqApp = document.getElementById('sec-req-approval');
  if (reqApp) reqApp.checked = state.settings.require_approval_prod === 'true';
  const fSelf = document.getElementById('sec-forbid-self');
  if (fSelf) fSelf.checked = state.settings.forbid_self_approve === 'true';
  const sHk = document.getElementById('sec-host-key');
  if (sHk) sHk.checked = state.settings.ssh_host_key_checking === 'true';
  const cbody = document.getElementById('changes-tbody');
  const cempty = document.getElementById('changes-empty');
  if (!state.changes.length) { cbody.innerHTML = ''; cempty.classList.remove('hidden'); }
  else {
    cempty.classList.add('hidden');
    cbody.innerHTML = state.changes.map((c) => {
      const ds = c.diff_summary || {};
      const extraBits = [];
      if (ds.zones_changed?.length) extraBits.push(`地址簿×${ds.zones_changed.length}`);
      if (ds.envs_changed?.length) extraBits.push(`环境×${ds.envs_changed.length}`);
      if (ds.default_policy_changed) extraBits.push(`兜底:${ds.default_policy_changed.before}→${ds.default_policy_changed.after}`);
      const sumTxt = `+${(ds.added || []).length} / -${(ds.removed || []).length} / ~${(ds.modified || []).length}` + (extraBits.length ? ` (${extraBits.join(', ')})` : '');
      const ops = c.status === 'pending'
        ? `<button class="btn btn-primary btn-xs admin-only" onclick="approveChange(${c.id})">通过</button> <button class="btn btn-danger btn-xs admin-only" onclick="rejectChange(${c.id})">驳回</button>`
        : (c.status === 'approved' ? `<button class="btn btn-danger btn-xs admin-only" onclick="applyChange(${c.id})">🚀 下发执行</button>` : (c.applied_task_id ? `<button class="btn btn-default btn-xs" onclick="openLogDrawer(${c.applied_task_id})">看日志</button>` : '-'));
      return `<tr><td>#${c.id}</td><td><strong>${esc(c.title)}</strong><div class="muted">${esc(c.description || '')}</div></td><td><code>${esc(c.target)}</code></td><td><code>${sumTxt}</code></td><td>${esc(c.created_by)}</td><td><span class="badge badge-${c.status}">${CR_LABELS[c.status] || c.status}</span></td><td>${esc(c.reviewed_by || '-')}</td><td><div class="ops-cell">${ops}</div></td></tr>`;
    }).join('');
  }

  const sbody = document.getElementById('snaps-tbody');
  const sempty = document.getElementById('snaps-empty');
  if (!state.snapshots.length) { sbody.innerHTML = ''; sempty.classList.remove('hidden'); }
  else {
    sempty.classList.add('hidden');
    sbody.innerHTML = state.snapshots.map((s) => `
      <tr>
        <td>#${s.id}</td><td><strong>${esc(s.label)}</strong></td><td>${s.policy_count}</td>
        <td>${esc(s.created_by)}</td><td>${fmtTime(s.created_at)}</td>
        <td><div class="ops-cell">
          <button class="btn btn-default btn-xs" onclick="viewSnapDiff(${s.id})">对比当前草稿</button>
          <button class="btn btn-danger btn-xs admin-only" onclick="rollbackSnap(${s.id}, '${escJs(s.label)}')">一键回滚</button>
        </div></td>
      </tr>
    `).join('');
  }
}

async function saveSecuritySettings() {
  try {
    await api('/api/settings', {
      method: 'PUT',
      body: JSON.stringify({
        require_approval_prod: document.getElementById('sec-req-approval').checked,
        forbid_self_approve: document.getElementById('sec-forbid-self').checked,
        ssh_host_key_checking: document.getElementById('sec-host-key').checked,
      }),
    });
    toast('审批与安全门禁设置已保存');
    await loadAll();
  } catch (e) { toast(e.message); }
}

const PROBE_PORT_PRESETS = [
  { port: 22, label: 'SSH' },
  { port: 80, label: 'HTTP' },
  { port: 443, label: 'HTTPS' },
  { port: 3306, label: 'MySQL' },
  { port: 5432, label: 'PostgreSQL' },
  { port: 6379, label: 'Redis' },
  { port: 5672, label: 'RabbitMQ' },
  { port: 8080, label: 'Web/8080' },
  { port: 8443, label: 'HTTPS/8443' },
  { port: 9000, label: 'MinIO/9000' },
  { port: 9092, label: 'Kafka' },
  { port: 9100, label: 'NodeExp' },
  { port: 9200, label: 'ES' },
  { port: 6443, label: 'K8s API' },
  { port: 2379, label: 'etcd' },
  { port: 5236, label: '达梦' },
  { port: 54321, label: '金仓' },
  { port: 1521, label: 'Oracle' },
  { port: 8848, label: 'Nacos' },
  { port: 27017, label: 'MongoDB' },
  { port: 9090, label: 'Prometheus' },
  { port: 3000, label: 'Grafana' },
];

function getProbePortsArray() {
  const raw = document.getElementById('probe-ports-input')?.value || '';
  return raw.split(/[,，;\s]+/).map((s) => s.trim()).filter((s) => /^\d+$/.test(s) && Number(s) >= 1 && Number(s) <= 65535);
}

function renderProbePortChips() {
  const wrap = document.getElementById('probe-port-chips');
  if (!wrap) return;
  const active = new Set(getProbePortsArray());
  wrap.innerHTML = PROBE_PORT_PRESETS.map((item) => {
    const isOn = active.has(String(item.port));
    return `<button type="button" class="chip ${isOn ? 'chip-active' : ''}" onclick="toggleProbePort(${item.port})">${isOn ? '✓ ' : '+ '}${esc(item.label)} ${item.port}</button>`;
  }).join('');
}

function toggleProbePort(port) {
  const input = document.getElementById('probe-ports-input');
  if (!input) return;
  const pStr = String(port);
  const cur = getProbePortsArray();
  const idx = cur.indexOf(pStr);
  if (idx >= 0) {
    cur.splice(idx, 1);
  } else {
    cur.push(pStr);
  }
  const uniq = Array.from(new Set(cur)).sort((a, b) => Number(a) - Number(b));
  input.value = uniq.join(',');
  renderProbePortChips();
}

function appendProbePort(port) {
  toggleProbePort(port);
}

function openDiscoveredModal() {
  const pInput = document.getElementById('probe-ports-input');
  if (pInput) {
    pInput.value = state.settings.probe_ports || '22,80,443,3306,5432,6379,5672,8080,8443,9000,9092,9100,9200,6443,2379';
    renderProbePortChips();
  }
  const activeCb = document.getElementById('probe-active-scan');
  if (activeCb) {
    activeCb.checked = (state.settings.probe_active_scan ?? 'true') !== 'false';
  }
  const tbody = document.getElementById('disc-tbody');
  const empty = document.getElementById('disc-empty');
  if (!state.discoveredLinks.length) {
    tbody.innerHTML = '';
    empty.classList.remove('hidden');
  } else {
    empty.classList.add('hidden');
    tbody.innerHTML = state.discoveredLinks.map((l) => `
      <tr>
        <td class="write-action"><input type="checkbox" class="disc-cb" value="${l.id}" ${l.status === 'suggested' ? 'checked' : 'disabled'} /></td>
        <td><strong>${esc(l.src_host)}</strong></td>
        <td><strong>${esc(l.dst_host)}</strong></td>
        <td><code>${esc(l.proto.toUpperCase())}:${l.port}</code></td>
        <td><span class="tag ${l.source === 'active_conn' ? '' : 'tag-gray'}">${l.source === 'active_conn' ? '活跃连接' : '常用端口探测'}</span></td>
        <td><span class="badge ${l.status === 'accepted' ? 'badge-online' : 'badge-pending'}">${l.status === 'accepted' ? '已转策略' : '待确认'}</span></td>
      </tr>
    `).join('');
  }
  document.getElementById('disc-modal').classList.remove('hidden');
}

async function saveProbePorts() {
  const val = (document.getElementById('probe-ports-input')?.value || '').trim();
  const activeScan = document.getElementById('probe-active-scan')?.checked ?? true;
  if (!val) return toast('请填写至少一个端口');
  try {
    await api('/api/settings', { method: 'PUT', body: JSON.stringify({ probe_ports: val, probe_active_scan: activeScan }) });
    toast(`探测配置已保存（${activeScan ? '被动+主动并发探测' : '仅被动 ss 零发包采集'}），下次探测立即生效`);
    await loadAll();
    const pInput = document.getElementById('probe-ports-input');
    if (pInput) {
      pInput.value = state.settings.probe_ports || val;
      renderProbePortChips();
    }
    const activeCb = document.getElementById('probe-active-scan');
    if (activeCb) activeCb.checked = (state.settings.probe_active_scan ?? 'true') !== 'false';
  } catch (e) { toast(e.message); }
}

function toggleAllDisc(checked) {
  document.querySelectorAll('.disc-cb:not(:disabled)').forEach((cb) => { cb.checked = checked; });
}

async function promoteSelectedLinks() {
  const ids = Array.from(document.querySelectorAll('.disc-cb:checked')).map((c) => Number(c.value));
  if (!ids.length) return toast('请至少勾选一条待确认连接');
  try {
    const r = await api('/api/discovered-links/promote', { method: 'POST', body: JSON.stringify({ link_ids: ids }) });
    toast(`已一键生成 ${r.created_policies} 条单向放行策略`);
    closeModal('disc-modal');
    await loadAll();
  } catch (e) { toast(e.message); }
}

async function clearDiscoveredLinks() {
  if (!confirm('确定清空全部自探测记录吗？')) return;
  try {
    await api('/api/discovered-links/clear', { method: 'POST' });
    toast('已清空');
    openDiscoveredModal();
    await loadAll();
  } catch (e) { toast(e.message); }
}

function searchTopoNode() {
  const q = (document.getElementById('topo-search')?.value || '').trim().toLowerCase();
  if (!q) return toast('请输入主机名或 IP');
  const hit = (state.topology.nodes || []).find((n) => n.name.toLowerCase().includes(q) || n.ip.includes(q));
  if (!hit) return toast('未找到匹配的主机');
  if (state.activeTopoTab !== 'all' && state.activeTopoTab !== hit.env_code) {
    state.activeTopoTab = hit.env_code;
    renderTopoTabs();
  }
  state.topoMode = 'host';
  document.getElementById('topo-mode-host')?.classList.add('active');
  document.getElementById('topo-mode-tier')?.classList.remove('active');
  renderTopology();
  selectTopoNode(hit.id);
}

function openChangeModal() {
  const sel = document.getElementById('change-target');
  const pend = (state.syncSummary && state.syncSummary.pending_host_names) || state.hosts.filter((h) => h.needs_apply).map((h) => h.name);
  const pendOpt = pend.length
    ? `<option value="${esc(pend.join(','))}">⏳ 全部授权环境的待同步主机 (${pend.length} 台)</option>`
    : '';
  const allLabel = _hasGlobalEnvScope() ? '全部服务器' : '全部授权服务器';
  sel.innerHTML = pendOpt + `<option value="${esc(allHostsTarget())}">${allLabel}</option>` + state.envs.map((e) => `<option value="env:${esc(e.code)}">环境：${esc(e.name)}</option>`).join('');
  document.getElementById('change-modal').classList.remove('hidden');
}
async function createManualSnapshot() {
  const label = prompt('输入快照备注标签：', `手动备份-${new Date().toISOString().slice(0, 10)}`);
  if (!label) return;
  try { await api('/api/snapshots', { method: 'POST', body: JSON.stringify({ label }) }); toast('快照已保存'); await loadAll(); } catch (e) { toast(e.message); }
}
async function approveChange(id) {
  try { await api(`/api/changes/${id}/approve`, { method: 'POST', body: JSON.stringify({ review_note: '审批通过' }) }); toast('已审批通过'); await loadAll(); } catch (e) { toast(e.message); }
}
async function rejectChange(id) {
  const note = prompt('填写驳回原因：', '请补充回滚方案'); if (note === null) return;
  try { await api(`/api/changes/${id}/reject`, { method: 'POST', body: JSON.stringify({ review_note: note }) }); toast('已驳回'); await loadAll(); } catch (e) { toast(e.message); }
}
async function applyChange(id) {
  if (!confirm('确认执行该已审批的变更单并下发到目标服务器？')) return;
  try { const r = await api(`/api/changes/${id}/apply`, { method: 'POST' }); openLogDrawer(r.task_id); await loadAll(); } catch (e) { toast(e.message); }
}
async function viewSnapDiff(id) {
  const d = await api(`/api/snapshots/diff?a=${id}&b=current`);
  document.getElementById('diff-title').textContent = `对比：${d.a_label}  ──▶  ${d.b_label}`;
  const df = d.diff;
  const parts = [];
  if (df.added?.length) parts.push(`<div class="diff-section"><strong>➕ 新增策略 (${df.added.length})</strong>${df.added.map((p) => `<div class="diff-add">+ [${esc(p.action)}] ${esc(p.name)} (${esc(p.src_type)}:${esc(p.src_value)} → ${esc(p.dst_type)}:${esc(p.dst_value)})</div>`).join('')}</div>`);
  if (df.removed?.length) parts.push(`<div class="diff-section"><strong>➖ 删除策略 (${df.removed.length})</strong>${df.removed.map((p) => `<div class="diff-del">- [${esc(p.action)}] ${esc(p.name)}</div>`).join('')}</div>`);
  if (df.modified?.length) parts.push(`<div class="diff-section"><strong>✏️ 修改策略 (${df.modified.length})</strong>${df.modified.map((m) => `<div class="diff-mod">~ <strong>${esc(m.name)}</strong>: ${esc(JSON.stringify(m.changes))}</div>`).join('')}</div>`);
  if (df.zones_changed?.length) parts.push(`<div class="diff-section"><strong>🌐 地址簿变更 (${df.zones_changed.length})</strong>${df.zones_changed.map((z) => `<div class="diff-mod">~ <strong>${esc(z.name)}</strong>: ${esc(JSON.stringify(z.before))} → ${esc(JSON.stringify(z.after))}</div>`).join('')}</div>`);
  if (df.envs_changed?.length) parts.push(`<div class="diff-section"><strong>🏷️ 环境配置变更 (${df.envs_changed.length})</strong>${df.envs_changed.map((e) => `<div class="diff-mod">~ <strong>${esc(e.code)}</strong>: ${esc(JSON.stringify(e.before))} → ${esc(JSON.stringify(e.after))}</div>`).join('')}</div>`);
  if (df.default_policy_changed) parts.push(`<div class="diff-section"><strong>🛡️ 兜底策略变更</strong><div class="diff-mod">~ fw_default_policy: ${esc(df.default_policy_changed.before)} → ${esc(df.default_policy_changed.after)}</div></div>`);
  document.getElementById('diff-body').innerHTML = parts.join('') || '<div class="muted" style="padding:16px 0;">✅ 当前草稿与该快照完全一致，无任何差异。</div>';
  document.getElementById('diff-modal').classList.remove('hidden');
}
async function rollbackSnap(id, label) {
  if (!confirm(`确定将当前策略、环境与外部地址簿一键回滚到快照「${label}」吗？（系统会自动先备份当前版本；回滚后需重新执行「检查/下发」才会生效到服务器）`)) return;
  try {
    await api(`/api/snapshots/${id}/rollback`, { method: 'POST' });
    toast('已回滚控制台配置草稿，请前往「服务器」执行「检查」并「下发」使服务器生效');
    await loadAll();
  } catch (e) { toast(e.message); }
}

// --- Zones, Block, Tasks, RBAC & Audit ---
function renderZones() {
  document.getElementById('zones-grid').innerHTML = state.zones.map((z) => `
    <div class="zone-card ${z.name === 'mgmt_net' ? 'zone-mgmt' : ''}">
      <div class="zone-head">
        <div><div class="zone-title">${esc(z.label)}</div><div class="zone-code">${esc(z.name)}</div></div>
        <div class="ops-cell"><button class="btn btn-default btn-xs write-action" onclick="openZoneModal('${escJs(z.name)}')">编辑</button>${z.name === 'mgmt_net' ? '' : `<button class="btn btn-default btn-xs admin-only" onclick="deleteZone('${escJs(z.name)}')">删除</button>`}</div>
      </div>
      ${z.description ? `<div class="zone-desc">${esc(z.description)}</div>` : ''}
      <div class="cidr-list">${(z.cidrs || []).map((c) => `<span class="cidr-pill">${esc(c)}</span>`).join('')}</div>
    </div>`).join('');
}
function appendZoneCidr(cidr) {
  const ta = document.getElementById('zone-cidrs');
  if (!ta) return;
  const lines = ta.value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
  if (!lines.includes(cidr)) lines.push(cidr);
  ta.value = lines.join('\n');
}

function openZoneModal(name = null) {
  const z = name ? state.zones.find((x) => x.name === name) : null;
  document.getElementById('zone-modal-title').textContent = z ? `编辑：${z.label}` : '新增外部地址簿';
  const el = document.getElementById('zone-name'); el.value = z ? z.name : ''; el.readOnly = Boolean(z);
  document.getElementById('zone-label').value = z ? z.label : '';
  document.getElementById('zone-cidrs').value = z ? (z.cidrs || []).join('\n') : '';
  document.getElementById('zone-desc').value = z ? (z.description || '') : '';
  document.getElementById('zone-modal').classList.remove('hidden');
}
async function deleteZone(name) {
  if (!confirm(`确定删除 ${name}？`)) return;
  try { await api(`/api/zones/${encodeURIComponent(name)}`, { method: 'DELETE' }); toast('已删除'); await loadAll(); } catch (e) { toast(e.message); }
}
async function fillMyIp() {
  const { ip } = await api('/api/my-ip');
  if (!ip) return toast('未检测到公网 IP');
  if (confirm(`检测到出口 IP：${ip}，是否加入 mgmt_net？`)) {
    const mgmt = state.zones.find((z) => z.name === 'mgmt_net');
    const cidrs = (mgmt ? mgmt.cidrs : []).filter((c) => c !== '203.0.113.0/24');
    if (!cidrs.includes(`${ip}/32`)) cidrs.unshift(`${ip}/32`);
    await api('/api/zones', { method: 'POST', body: JSON.stringify({ name: 'mgmt_net', label: mgmt?.label || '管理网段', cidrs, description: mgmt?.description || '' }) });
    toast(`已加入 ${ip}/32`); await loadAll();
  }
}

function setBlockHours(h) { document.getElementById('block-hours').value = h; }
function renderBlockPage() {
  const sel = document.getElementById('block-target');
  sel.innerHTML = `<option value="${esc(allHostsTarget())}">${_hasGlobalEnvScope() ? '全部服务器' : '全部授权服务器'}</option>` + state.envs.map((e) => `<option value="env:${esc(e.code)}">环境：${esc(e.name)}</option>`).join('') + state.hosts.map((h) => `<option value="${esc(h.name)}">单机：${esc(h.name)}</option>`).join('');
  const tbody = document.getElementById('block-tbody');
  const empty = document.getElementById('block-empty');
  if (!state.blockHistory.length) { tbody.innerHTML = ''; empty.classList.remove('hidden'); return; }
  empty.classList.add('hidden');
  tbody.innerHTML = state.blockHistory.map((b) => `<tr><td><code>${esc(b.ip)}</code></td><td>${b.hours}h</td><td>${esc(b.target)}</td><td>${esc(b.reason || '-')}</td><td>${fmtTime(b.expires_at)}</td><td><span class="badge badge-${b.task_status || 'running'}">${STATUS_LABELS[b.task_status] || b.task_status}</span></td><td><button class="btn btn-default btn-xs" onclick="openLogDrawer(${b.task_id})">日志</button></td></tr>`).join('');
}

function renderTasksPage() {
  document.getElementById('sched-enabled').checked = state.settings.schedule_enabled === 'true';
  document.getElementById('sched-hour').value = state.settings.schedule_hour || 3;
  document.getElementById('sched-minute').value = state.settings.schedule_minute || 0;
  document.getElementById('set-rollback').value = state.settings.fw_rollback_seconds || 180;
  const serEl = document.getElementById('set-serial');
  if (serEl) serEl.value = String(state.settings.fw_serial || '1');
  const aiEn = document.getElementById('audit-int-enabled');
  if (aiEn) aiEn.checked = state.settings.audit_interval_enabled === 'true';
  const aiMin = document.getElementById('audit-int-min');
  if (aiMin) aiMin.value = state.settings.audit_interval_minutes || 15;
  renderTaskRows();
}

function taskStatusLabel(task) {
  if (task.action === 'verify' && task.status === 'success') return '报告已生成';
  return STATUS_LABELS[task.status] || task.status;
}

function renderTaskRows() {
  const tbody = document.getElementById('tasks-tbody');
  const empty = document.getElementById('tasks-empty');
  if (!state.tasks.length) { tbody.innerHTML = ''; empty.classList.remove('hidden'); return; }
  empty.classList.add('hidden');
  tbody.innerHTML = state.tasks.map((t) => {
    const stopBtn = t.status === 'running' ? `<button class="btn btn-danger btn-xs write-action" onclick="stopTask(${t.id})">停止</button>` : '';
    let report = '';
    if (t.action === 'verify' && t.status === 'success') {
      report = `<button class="btn btn-default btn-xs" onclick="policyVerification.view(${Number(t.id)})">查看矩阵</button>
        <a class="btn btn-default btn-xs" href="/api/tasks/${Number(t.id)}/report?format=csv" download>下载报告</a>`;
    } else if (t.action === 'diagnose' && t.status === 'success') {
      report = `<a class="btn btn-default btn-xs" href="/api/tasks/${Number(t.id)}/report" download>下载报告</a>`;
    }
    return `<tr><td>#${t.id}</td><td>${ACTION_LABELS[t.action] || esc(t.action)}</td><td>${esc(t.target)}</td><td>${esc(t.triggered_by)}</td><td><span class="badge badge-${t.status}">${taskStatusLabel(t)}</span></td><td><span class="muted">${esc(t.summary || '-')}</span></td><td>${fmtTime(t.created_at)}</td><td>${t.finished_at ? Math.max(1, t.finished_at - t.created_at) + 's' : '运行中'}</td><td><div class="ops-cell">${stopBtn}${report}<button class="btn btn-default btn-xs" onclick="openLogDrawer(${t.id})">查看日志</button></div></td></tr>`;
  }).join('');
}

async function saveSettings() {
  try {
    await api('/api/settings', {
      method: 'PUT',
      body: JSON.stringify({
        schedule_enabled: document.getElementById('sched-enabled').checked,
        schedule_hour: Number(document.getElementById('sched-hour').value),
        schedule_minute: Number(document.getElementById('sched-minute').value),
        fw_rollback_seconds: Number(document.getElementById('set-rollback').value),
        fw_serial: Number(document.getElementById('set-serial')?.value || 1),
        audit_interval_enabled: document.getElementById('audit-int-enabled').checked,
        audit_interval_minutes: Number(document.getElementById('audit-int-min').value || 15),
      }),
    });
    toast('设置已保存'); await loadAll();
  } catch (e) { toast(e.message); }
}

function renderAuditPage() {
  const ubody = document.getElementById('users-tbody');
  const uempty = document.getElementById('users-empty');
  if (!state.users.length) { ubody.innerHTML = ''; uempty.classList.remove('hidden'); }
  else {
    uempty.classList.add('hidden');
    ubody.innerHTML = state.users.map((u) => `<tr><td><strong>${esc(u.username)}</strong></td><td>${esc(u.display_name)}</td><td><span class="tag">${esc(u.role)}</span></td><td>${u.enabled ? '<span class="badge badge-online">启用</span>' : '<span class="badge badge-offline">禁用</span>'}</td><td>${fmtTime(u.created_at)}</td><td>${u.username === state.user?.username ? '<span class="muted">当前账号</span>' : `<button class="btn btn-default btn-xs admin-only" onclick="deleteUser(${u.id}, '${escJs(u.username)}')">删除</button>`}</td></tr>`).join('');
  }
  const abody = document.getElementById('audit-tbody');
  const aempty = document.getElementById('audit-empty');
  if (!state.auditLogs.length) { abody.innerHTML = ''; aempty.classList.remove('hidden'); }
  else {
    aempty.classList.add('hidden');
    abody.innerHTML = state.auditLogs.map((a) => `<tr><td class="muted">${fmtTime(a.created_at)}</td><td><strong>${esc(a.username)}</strong></td><td><span class="tag tag-gray">${esc(a.role)}</span></td><td><code>${esc(a.action)}</code></td><td>${esc(a.resource_type)}#${esc(a.resource_id)}</td><td>${esc(a.detail)}</td></tr>`).join('');
  }
}
function openUserModal() { document.getElementById('user-modal').classList.remove('hidden'); }
async function deleteUser(id, name) {
  if (!confirm(`确定删除账号 ${name}？`)) return;
  try { await api(`/api/users/${id}`, { method: 'DELETE' }); toast('已删除'); await loadAll(); } catch (e) { toast(e.message); }
}

// --- Packet Tracer (连通性预检) ---
function traceDecision(verdict) {
  if (verdict === 'ALLOW') return 'ALLOW';
  if (verdict === 'DENY' || verdict === 'DEFAULT_DROP') return 'DENY';
  return 'UNKNOWN';
}

async function runPacketTrace() {
  const src = document.getElementById('trace-src').value.trim();
  const dst = document.getElementById('trace-dst').value.trim();
  const proto = document.getElementById('trace-proto').value;
  const port = Number(document.getElementById('trace-port').value || 80);
  if (!src || !dst) return toast('请输入源和目标主机/IP');
  const res = await api('/api/trace', { method: 'POST', body: JSON.stringify({ src_ip: src, dst_ip: dst, proto, port }) });
  const box = document.getElementById('trace-result');
  const decision = traceDecision(res.verdict);
  const isAllow = decision === 'ALLOW', isDeny = decision === 'DENY';
  box.className = `alert ${isAllow ? 'alert-ok' : isDeny ? 'alert-danger' : 'alert-warn'}`;
  box.innerHTML = `<strong>草稿仿真 · ${isAllow ? '允许' : isDeny ? '阻断' : '无法判断'} (${esc(res.verdict)})</strong> · ${esc(res.reason)}
    <div class="muted" style="margin-top:4px;">${(res.steps || []).map((s) => `[${esc(s.stage)}] ${esc(s.detail)}`).join(' → ')}</div>`;
  box.classList.remove('hidden');

  state.traceOverlay = decision === 'UNKNOWN' ? null : { src: res.src_host, dst: res.dst_host, verdict: res.verdict, reason: res.reason, label: `${proto.toUpperCase()}:${port}` };
  state.selectedTopoNode = null;
  state.selectedTopoEdge = null;
  renderTopology();
}
function clearPacketTrace() {
  state.traceOverlay = null;
  document.getElementById('trace-result').classList.add('hidden');
  renderTopology();
}

// --- Interactive SVG Topology (Host Mode & Tier-Aggregated Mode + Drag & Drop + Clickable Edges) ---
const TOPO_POS_KEY_PREFIX = 'fw_topo_pos_v3_';
function loadSavedTopoPos(key) { try { return JSON.parse(localStorage.getItem(TOPO_POS_KEY_PREFIX + key) || '{}') || {}; } catch { return {}; } }
function saveTopoPos(key, posMap) {
  try {
    const out = {};
    Object.entries(posMap).forEach(([id, p]) => { out[id] = { x: Math.round(p.x), y: Math.round(p.y) }; });
    localStorage.setItem(TOPO_POS_KEY_PREFIX + key, JSON.stringify(out));
  } catch {}
}
function setTopoMode(mode) {
  state.topoMode = mode;
  document.getElementById('topo-mode-host').classList.toggle('active', mode === 'host');
  document.getElementById('topo-mode-tier').classList.toggle('active', mode === 'tier');
  state.selectedTopoNode = null; state.selectedTopoEdge = null;
  renderTopology();
}
function autoLayoutTopo() {
  try { localStorage.removeItem(TOPO_POS_KEY_PREFIX + state.topoMode + '_' + state.activeTopoTab); } catch {}
  state.selectedTopoNode = null; state.selectedTopoEdge = null;
  document.getElementById('topo-detail').classList.add('hidden');
  renderTopology(); toast('已按架构层级自动整理布局');
}
function nodeTier(node) {
  const tags = (node.tags || []).map((t) => t.toLowerCase());
  const name = (node.name || '').toLowerCase();
  const has = (k) => tags.some((t) => t.includes(k)) || name.includes(`-${k}`);
  if (has('nginx') || has('lb') || has('ingress') || has('gateway')) return 0;
  if (has('web')) return 1;
  if (has('app') || has('api') || has('svc')) return 2;
  if (has('k8s') || has('db') || has('mysql') || has('pg') || has('redis') || has('mq')) return 3;
  if (has('monitor') || has('mon') || has('prom')) return 4;
  return 2;
}
function nodeGroupKey(node) {
  const tag = (node.tags || [])[0] || 'other';
  return `${node.env_code}::${tag}`;
}
function computeEdgePath(s, d, curveIdx) {
  const sx = s.x + s.w / 2, sy = s.y + s.h / 2, dx = d.x + d.w / 2, dy = d.y + d.h / 2;
  const vx = dx - sx, vy = dy - sy, offset = ((curveIdx % 5) - 2) * 14;
  let x1, y1, x2, y2, mx, my;
  if (Math.abs(vy) >= Math.abs(vx) * 0.9) {
    if (vy >= 0) { x1 = sx; y1 = s.y + s.h; x2 = dx; y2 = d.y; } else { x1 = sx; y1 = s.y; x2 = dx; y2 = d.y + d.h; }
    mx = (x1 + x2) / 2 + offset; my = (y1 + y2) / 2;
  } else {
    if (vx >= 0) { x1 = s.x + s.w; y1 = sy; x2 = d.x; y2 = dy; } else { x1 = s.x; y1 = sy; x2 = d.x + d.w; y2 = dy; }
    mx = (x1 + x2) / 2; my = (y1 + y2) / 2 + offset;
  }
  return { d: `M ${x1.toFixed(1)} ${y1.toFixed(1)} Q ${mx.toFixed(1)} ${my.toFixed(1)} ${x2.toFixed(1)} ${y2.toFixed(1)}`, lx: (x1 + 2 * mx + x2) / 4, ly: (y1 + 2 * my + y2) / 4 };
}

function renderTopoTabs() {
  const wrap = document.getElementById('topo-tabs'); if (!wrap) return;
  const envs = state.topology.envs || [];
  const tabs = [{ code: 'all', label: `🌐 全局所有环境 (${(state.topology.nodes || []).length})` }];
  envs.forEach((e) => tabs.push({ code: e.code, label: `🏢 ${e.name} (${(state.topology.nodes || []).filter((n) => n.env_code === e.code).length})` }));
  wrap.innerHTML = tabs.map((t) => `<button class="filter-pill ${state.activeTopoTab === t.code ? 'active' : ''}" onclick="setTopoTab('${escJs(t.code)}')">${esc(t.label)}</button>`).join('');
  document.getElementById('topo-cross-wrap')?.classList.toggle('hidden', state.activeTopoTab === 'all');
}
function setTopoTab(code) { state.activeTopoTab = code; state.selectedTopoNode = null; state.selectedTopoEdge = null; document.getElementById('topo-detail').classList.add('hidden'); renderTopoTabs(); renderTopology(); }
function zoomTopo(delta) { state.topoZoom = delta === 0 ? 1 : Math.max(0.45, Math.min(2.0, +(state.topoZoom + delta).toFixed(2))); const s = document.querySelector('#topo-canvas-wrap svg'); if (s) s.style.transform = `scale(${state.topoZoom})`; }
function exportTopoSvg() {
  const svg = document.querySelector('#topo-canvas-wrap svg'); if (!svg) return toast('无拓扑图');
  const clone = svg.cloneNode(true); clone.style.transform = '';
  const url = URL.createObjectURL(new Blob([new XMLSerializer().serializeToString(clone)], { type: 'image/svg+xml;charset=utf-8' }));
  const a = document.createElement('a'); a.href = url; a.download = `topology-${state.topoMode}-${state.activeTopoTab}.svg`; a.click(); URL.revokeObjectURL(url);
}
function selectTopoNode(nodeId) { state.selectedTopoEdge = null; state.selectedTopoNode = state.selectedTopoNode === nodeId ? null : nodeId; applyTopoHighlight(); }
function selectTopoEdge(src, dst, dir, act = 'allow') { const k = `${src}|${dst}|${dir}|${act}`; state.selectedTopoNode = null; state.selectedTopoEdge = state.selectedTopoEdge === k ? null : k; applyTopoHighlight(); }
function clearTopoSelection() { state.selectedTopoNode = null; state.selectedTopoEdge = null; applyTopoHighlight(); }

function applyTopoHighlight() {
  const svg = document.querySelector('#topo-canvas-wrap svg'); if (!svg) return;
  const detailBox = document.getElementById('topo-detail');
  const nodes = svg.querySelectorAll('.topo-node');
  const edges = svg.querySelectorAll('.topo-edge-group');
  const showLabels = document.getElementById('topo-show-labels')?.checked ?? false;

  if (state.selectedTopoEdge) {
    const [eSrc, eDst, eDir, eActRaw] = state.selectedTopoEdge.split('|');
    const eAct = eActRaw || 'allow';
    const edgeObj = (state._renderedEdges || []).find((e) => e.src === eSrc && e.dst === eDst && e.direction === eDir && (e.action || 'allow') === eAct);
    if (!edgeObj) { state.selectedTopoEdge = null; return applyTopoHighlight(); }
    const pair = new Set([eSrc, eDst]);
    nodes.forEach((el) => { const id = el.getAttribute('data-node-id'); el.classList.toggle('topo-dim', !pair.has(id)); el.classList.toggle('topo-highlight', pair.has(id)); });
    edges.forEach((el) => {
      const hit = el.getAttribute('data-src') === eSrc && el.getAttribute('data-dst') === eDst && el.getAttribute('data-dir') === eDir && (el.getAttribute('data-act') || 'allow') === eAct;
      el.classList.remove('topo-edge-soft'); el.classList.toggle('topo-dim', !hit); el.classList.toggle('topo-highlight', hit);
      el.querySelector('.topo-edge-label')?.classList.toggle('label-hidden', !hit);
    });
    const srcLabel = eSrc.startsWith('__ext__:') ? `外部:${eSrc.replace('__ext__:', '')}` : eSrc;
    document.getElementById('topo-detail-title').textContent = `连线「${srcLabel} ${eDir === 'bidirectional' ? '⇄' : '──▶'} ${eDst}」起作用的规则`;
    const cardsHtml = (edgeObj.policy_details || []).map((d) => {
      const actBadge = (d.action || 'allow') === 'deny' ? '<span class="badge badge-deny">DENY</span>' : '<span class="badge badge-allow">ALLOW</span>';
      const dirBadge = d.direction === 'bidirectional' ? '<span class="tag tag-purple">双向</span>' : '<span class="tag">单向</span>';
      const portTxt = (d.ports || []).length ? `${String(d.proto || 'tcp').toUpperCase()} : ${d.ports.join(', ')}` : `${String(d.proto || 'any').toUpperCase()} (全部)`;
      const editBtn = d.is_intra ? `<button class="btn btn-default btn-xs write-action" onclick="openEnvModal('${escJs(d.env_code || '')}')">调整环境互通</button>` : (d.id != null ? `<button class="btn btn-primary btn-xs write-action" onclick="openPolicyModal(${d.id})">✏️ 编辑此策略</button>` : '');
      const prevBtn = !eDst.startsWith('__ext__:') && state.topoMode === 'host' ? `<button class="btn btn-default btn-xs" onclick="openHostPreview('${escJs(eDst)}')">查看 ${esc(eDst)} 规则</button>` : '';
      return `<div class="edge-rule-card"><div class="edge-rule-main"><div>${actBadge} <strong>${esc(d.name)}</strong> ${dirBadge} <code>${esc(portTxt)}</code></div><div class="muted">${esc(d.description || '')}</div></div><div class="ops-cell">${editBtn}${prevBtn}</div></div>`;
    }).join('');
    document.getElementById('topo-detail-body').innerHTML = `<div style="grid-column:1/-1;">${cardsHtml || '<div class="muted">无关联详情</div>'}</div>`;
    detailBox.classList.remove('hidden'); return;
  }

  const sel = state.selectedTopoNode;
  if (!sel) {
    nodes.forEach((el) => el.classList.remove('topo-dim', 'topo-highlight'));
    edges.forEach((el) => { el.classList.remove('topo-dim', 'topo-highlight'); el.classList.toggle('topo-edge-soft', !showLabels && edges.length > 25); el.querySelector('.topo-edge-label')?.classList.toggle('label-hidden', !showLabels); });
    detailBox.classList.add('hidden'); return;
  }
  const related = new Set([sel]); const inbound = []; const outbound = [];
  (state._renderedEdges || []).forEach((e) => {
    if (e.dst === sel) { related.add(e.src); inbound.push(e); }
    else if (e.src === sel) { related.add(e.dst); outbound.push(e); }
    if (e.direction === 'bidirectional' && e.dst === sel) outbound.push({ ...e, src: sel, dst: e.src });
    else if (e.direction === 'bidirectional' && e.src === sel) inbound.push({ ...e, src: e.dst, dst: sel });
  });
  nodes.forEach((el) => { const id = el.getAttribute('data-node-id'); el.classList.toggle('topo-dim', !related.has(id)); el.classList.toggle('topo-highlight', related.has(id)); });
  edges.forEach((el) => { const hit = el.getAttribute('data-src') === sel || el.getAttribute('data-dst') === sel; el.classList.remove('topo-edge-soft'); el.classList.toggle('topo-dim', !hit); el.classList.toggle('topo-highlight', hit); el.querySelector('.topo-edge-label')?.classList.toggle('label-hidden', !hit); });
  document.getElementById('topo-detail-title').textContent = `节点「${sel}」连通关系`;
  const fmt = (list, dir) => list.length ? list.map((e) => `<div class="topo-detail-item"><span>${dir === 'in' ? '⬅️' : '➡️'} <strong>${esc((dir === 'in' ? e.src : e.dst).replace('__ext__:', '外部:'))}</strong></span><code>${esc((e.labels || []).join(', '))}</code></div>`).join('') : '<div class="muted">无（默认拒绝）</div>';
  document.getElementById('topo-detail-body').innerHTML = `<div class="topo-detail-col"><h4>⬅️ 允许连入</h4>${fmt(inbound, 'in')}</div><div class="topo-detail-col"><h4>➡️ 允许连出</h4>${fmt(outbound, 'out')}</div>`;
  detailBox.classList.remove('hidden');
}

function renderTopology() {
  const wrap = document.getElementById('topo-canvas-wrap');
  const empty = document.getElementById('topo-empty');
  const statsEl = document.getElementById('topo-stats');
  if (!wrap) return;
  const rawNodes = state.topology.nodes || [];
  const allEnvs = state.topology.envs || [];
  const rawEdges = state.topology.edges || [];
  if (!rawNodes.length) { wrap.innerHTML = ''; wrap.classList.add('hidden'); empty.classList.remove('hidden'); return; }
  wrap.classList.remove('hidden'); empty.classList.add('hidden');

  // Build either host-level or tier-aggregated graph
  let allNodes = rawNodes;
  let allEdges = rawEdges;
  if (state.topoMode === 'tier') {
    const grpMap = {};
    const nodeToGrp = {};
    rawNodes.forEach((n) => {
      const gk = nodeGroupKey(n);
      nodeToGrp[n.id] = gk;
      if (!grpMap[gk]) {
        const tag = (n.tags || [])[0] || 'other';
        grpMap[gk] = { id: gk, name: `${tag.toUpperCase()} 层`, ip: `1 台节点`, env_code: n.env_code, tags: [tag], count: 1, health_status: n.health_status };
      } else {
        grpMap[gk].count += 1;
        grpMap[gk].ip = `${grpMap[gk].count} 台节点`;
        if (n.health_status === 'drift' || n.health_status === 'offline') grpMap[gk].health_status = n.health_status;
      }
    });
    allNodes = Object.values(grpMap);
    const eMap = {};
    rawEdges.forEach((e) => {
      const s = e.src.startsWith('__ext__:') ? e.src : (nodeToGrp[e.src] || e.src);
      const d = nodeToGrp[e.dst] || e.dst;
      if (s === d) return;
      const k = `${s}|${d}|${e.direction}|${e.action || 'allow'}`;
      if (!eMap[k]) eMap[k] = { ...e, src: s, dst: d, labels: [...e.labels], policies: [...e.policies], policy_details: [...(e.policy_details || [])] };
      else {
        e.labels.forEach((l) => { if (!eMap[k].labels.includes(l)) eMap[k].labels.push(l); });
        (e.policy_details || []).forEach((pd) => { if (!eMap[k].policy_details.some((x) => x.name === pd.name)) eMap[k].policy_details.push(pd); });
      }
    });
    allEdges = Object.values(eMap);
  }

  const showExt = document.getElementById('topo-show-ext')?.checked ?? true;
  const showCross = document.getElementById('topo-show-cross')?.checked ?? true;
  const showLabels = document.getElementById('topo-show-labels')?.checked ?? false;
  const tab = state.activeTopoTab;
  const posKey = `${state.topoMode}_${tab}`;
  const savedPos = loadSavedTopoPos(posKey);
  const nodeW = 192, nodeH = 66, pos = {}, envBoxes = [];
  let visibleEdges = allEdges.filter((e) => (showExt ? true : !e.external));
  let svgW = 1280, svgH = 680;

  if (tab === 'all') {
    const activeEnvs = allEnvs.filter((e) => allNodes.some((n) => n.env_code === e.code));
    const extIds = showExt ? Array.from(new Set(visibleEdges.filter((e) => e.external).map((e) => e.src))) : [];
    const cols = 2, colW = 700, colGap = 56, rowGap = 44;
    svgW = 80 + cols * colW + (cols - 1) * colGap;
    const topOffset = extIds.length ? 112 : 34;
    if (extIds.length) {
      const startX = Math.max(40, (svgW - extIds.length * 220) / 2);
      extIds.forEach((eid, idx) => { pos[eid] = { x: startX + idx * 220, y: 26, w: 180, h: 46, isExt: true, label: eid === '__ext__:any' ? '🌍 公网 / 任意来源' : `🌐 ${eid.replace('__ext__:', '')}` }; });
    }
    const colY = [topOffset, topOffset];
    activeEnvs.forEach((env, idx) => {
      const col = idx % cols;
      const members = allNodes.filter((n) => n.env_code === env.code).sort((a, b) => nodeTier(a) - nodeTier(b) || a.name.localeCompare(b.name));
      const tiers = {}; members.forEach((m) => { (tiers[nodeTier(m)] = tiers[nodeTier(m)] || []).push(m); });
      let curY = colY[col] + 54; const boxStartY = colY[col];
      Object.keys(tiers).sort((a, b) => a - b).forEach((tk) => {
        const items = tiers[tk];
        for (let i = 0; i < items.length; i += 3) {
          const chunk = items.slice(i, i + 3);
          const rowW = chunk.length * nodeW + (chunk.length - 1) * 30;
          const startNX = 40 + col * (colW + colGap) + (colW - rowW) / 2;
          chunk.forEach((m, ci) => { pos[m.id] = { x: startNX + ci * (nodeW + 30), y: curY, w: nodeW, h: nodeH, env_code: env.code, node: m }; });
          curY += nodeH + 38;
        }
      });
      const boxH = Math.max(150, curY - boxStartY + 12);
      envBoxes.push({ name: env.name, color: env.color, x: 40 + col * (colW + colGap), y: boxStartY, w: colW, h: boxH, intra: env.intra_allow_all });
      colY[col] += boxH + rowGap;
    });
    svgH = Math.max(560, ...colY) + 32;
  } else {
    const env = allEnvs.find((e) => e.code === tab) || { code: tab, name: tab, color: '#165dff' };
    const members = allNodes.filter((n) => n.env_code === tab).sort((a, b) => nodeTier(a) - nodeTier(b) || a.name.localeCompare(b.name));
    const memberIds = new Set(members.map((m) => m.id));
    visibleEdges = visibleEdges.filter((e) => (memberIds.has(e.src) && memberIds.has(e.dst)) || ((memberIds.has(e.src) || memberIds.has(e.dst)) && (e.external ? showExt : showCross)));
    const crossPeerIds = Array.from(new Set(visibleEdges.flatMap((e) => [e.src, e.dst]).filter((id) => !memberIds.has(id) && !id.startsWith('__ext__:'))));
    const extIds = showExt ? Array.from(new Set(visibleEdges.filter((e) => e.external).map((e) => e.src))) : [];
    const tiers = {}; members.forEach((m) => { (tiers[nodeTier(m)] = tiers[nodeTier(m)] || []).push(m); });
    const tierKeys = Object.keys(tiers).sort((a, b) => a - b);
    const maxCnt = Math.max(2, ...tierKeys.map((k) => tiers[k].length));
    const mainW = Math.max(740, maxCnt * nodeW + (maxCnt - 1) * 44 + 90);
    const peerColW = 216, mainX = crossPeerIds.length ? peerColW + 90 : 48, mainY = extIds.length ? 116 : 40;
    let curY = mainY + 62;
    tierKeys.forEach((tk) => {
      const items = tiers[tk];
      const rowW = items.length * nodeW + (items.length - 1) * 44;
      const startNX = mainX + (mainW - rowW) / 2;
      items.forEach((m, ci) => { pos[m.id] = { x: startNX + ci * (nodeW + 44), y: curY, w: nodeW, h: nodeH, env_code: env.code, node: m }; });
      curY += nodeH + 64;
    });
    const mainH = Math.max(350, curY - mainY + 10);
    envBoxes.push({ name: `${env.name}（${state.topoMode === 'tier' ? '业务层聚合' : '分层拓扑'}）`, color: env.color, x: mainX, y: mainY, w: mainW, h: mainH, intra: env.intra_allow_all });
    if (extIds.length) {
      const startX = mainX + Math.max(20, (mainW - extIds.length * 210) / 2);
      extIds.forEach((eid, idx) => { pos[eid] = { x: startX + idx * 210, y: 26, w: 180, h: 46, isExt: true, label: eid === '__ext__:any' ? '🌍 公网 / 任意来源' : `🌐 ${eid.replace('__ext__:', '')}` }; });
    }
    crossPeerIds.forEach((pid, idx) => {
      const pNode = allNodes.find((n) => n.id === pid); if (!pNode) return;
      pos[pid] = { x: idx % 2 === 0 ? 28 : mainX + mainW + 64, y: mainY + 80 + Math.floor(idx / 2) * (nodeH + 64), w: peerColW, h: nodeH + 8, env_code: pNode.env_code, node: pNode, isCrossPeer: true };
    });
    svgW = crossPeerIds.length > 1 ? mainX + mainW + 64 + peerColW + 36 : mainX + mainW + 48;
    svgH = mainY + mainH + 46;
  }

  Object.entries(savedPos).forEach(([id, sp]) => { if (pos[id]) { pos[id].x = sp.x; pos[id].y = sp.y; svgW = Math.max(svgW, sp.x + pos[id].w + 60); svgH = Math.max(svgH, sp.y + pos[id].h + 60); } });
  state._renderedEdges = visibleEdges;
  if (statsEl) statsEl.textContent = `${state.topoMode === 'tier' ? '聚合视图' : '单机视图'} · ${Object.keys(pos).length} 节点 · ${visibleEdges.length} 连线`;

  const defs = `<defs><marker id="arr-one" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#2563eb"/></marker><marker id="arr-cross" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#ea580c"/></marker><marker id="arr-bi" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#7c3aed"/></marker><marker id="arr-ext" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#059669"/></marker><marker id="arr-allow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#16a34a"/></marker><marker id="arr-deny" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#dc2626"/></marker></defs>`;
  const boxesSvg = envBoxes.map((b) => `<g><rect x="${b.x}" y="${b.y}" width="${b.w}" height="${b.h}" rx="12" fill="${esc(b.color)}0b" stroke="${esc(b.color)}" stroke-width="1.5" stroke-dasharray="6 4"/><rect x="${b.x + 14}" y="${b.y + 12}" width="10" height="10" rx="3" fill="${esc(b.color)}"/><text x="${b.x + 30}" y="${b.y + 22}" font-size="13.5" font-weight="700" fill="#0f172a">${esc(b.name)}</text></g>`).join('');

  const edgesSvg = visibleEdges.map((e, idx) => {
    const s = pos[e.src], d = pos[e.dst]; if (!s || !d) return '';
    const { d: pathD, lx, ly } = computeEdgePath(s, d, idx);
    let stroke = '#2563eb', me = 'url(#arr-one)', ms = '', dash = '';
    if (e.action === 'deny') { stroke = '#dc2626'; me = 'url(#arr-deny)'; ms = e.direction === 'bidirectional' ? 'marker-start="url(#arr-deny)"' : ''; dash = 'stroke-dasharray="6 4"'; }
    else if (e.external) { stroke = '#059669'; me = 'url(#arr-ext)'; dash = 'stroke-dasharray="5 3"'; }
    else if (e.direction === 'bidirectional') { stroke = '#7c3aed'; me = 'url(#arr-bi)'; ms = 'marker-start="url(#arr-bi)"'; }
    else if (e.cross_env) { stroke = '#ea580c'; me = 'url(#arr-cross)'; }
    const label = (e.labels || []).join(' '); const lw = Math.max(48, label.length * 6.8 + 12);
    const eAct = e.action || 'allow';
    return `<g class="topo-edge-group ${!showLabels && visibleEdges.length > 25 ? 'topo-edge-soft' : ''}" data-src="${esc(e.src)}" data-dst="${esc(e.dst)}" data-dir="${esc(e.direction)}" data-act="${esc(eAct)}" data-idx="${idx}" onclick="event.stopPropagation(); selectTopoEdge('${escJs(e.src)}','${escJs(e.dst)}','${escJs(e.direction)}','${escJs(eAct)}')"><path d="${pathD}" fill="none" stroke="transparent" stroke-width="14" stroke-linecap="round"/><path class="edge-visible" d="${pathD}" fill="none" stroke="${stroke}" stroke-width="1.8" ${dash} marker-end="${me}" ${ms}/><g class="topo-edge-label ${showLabels ? '' : 'label-hidden'}"><rect x="${(lx - lw / 2).toFixed(1)}" y="${(ly - 10).toFixed(1)}" width="${lw.toFixed(1)}" height="19" rx="5" fill="#fff" stroke="${stroke}" stroke-width="1"/><text x="${lx.toFixed(1)}" y="${(ly + 3.5).toFixed(1)}" text-anchor="middle" font-size="10.5" font-weight="600" fill="${stroke}">${esc(label)}</text></g></g>`;
  }).join('');

  // Optional packet tracer overlay line
  let traceSvg = '';
  if (state.traceOverlay && pos[state.traceOverlay.src] && pos[state.traceOverlay.dst]) {
    const s = pos[state.traceOverlay.src], d = pos[state.traceOverlay.dst];
    const { d: pd, lx, ly } = computeEdgePath(s, d, 2);
    const isAllow = state.traceOverlay.verdict === 'ALLOW';
    const col = isAllow ? '#16a34a' : '#dc2626';
    const txt = `${isAllow ? '✅ 放行' : '⛔ 阻断'} ${state.traceOverlay.label}`;
    const lw = Math.max(88, txt.length * 9 + 16);
    traceSvg = `<g><path class="${isAllow ? 'topo-trace-allow' : 'topo-trace-deny'}" d="${pd}" fill="none" marker-end="url(#${isAllow ? 'arr-allow' : 'arr-deny'})"/><rect x="${(lx - lw / 2).toFixed(1)}" y="${(ly - 12).toFixed(1)}" width="${lw}" height="24" rx="6" fill="${col}"/><text x="${lx.toFixed(1)}" y="${(ly + 4).toFixed(1)}" text-anchor="middle" font-size="11.5" font-weight="700" fill="#fff">${esc(txt)}</text></g>`;
  }

  const nodesSvg = Object.entries(pos).map(([id, p]) => {
    if (p.isExt) return `<g class="topo-node" data-node-id="${esc(id)}" transform="translate(${p.x},${p.y})"><rect class="node-rect" width="${p.w}" height="${p.h}" rx="23" fill="#ecfdf5" stroke="#059669" stroke-width="1.6" stroke-dasharray="4 3"/><text x="${p.w / 2}" y="27" text-anchor="middle" font-size="12.5" font-weight="700" fill="#065f46">${esc(p.label)}</text></g>`;
    const envObj = allEnvs.find((e) => e.code === p.env_code); const accent = envObj ? envObj.color : '#165dff';
    const tags = (p.node.tags || []).slice(0, 3).join(' · ') || '无标签';
    const dotCol = p.node.health_status === 'drift' ? '#f59e0b' : (p.node.health_status === 'offline' ? '#dc2626' : (p.node.health_status === 'online' ? '#16a34a' : '#cbd5e1'));
    const fullName = String(p.node.name || '');
    const maxChars = Math.max(10, Math.floor((p.w - 38) / 7.2));
    const shortName = fullName.length > maxChars ? `${fullName.slice(0, maxChars - 1)}…` : fullName;
    return `<g class="topo-node" data-node-id="${esc(id)}" transform="translate(${p.x},${p.y})"><title>${esc(fullName)} (${esc(p.node.ip)})</title><rect class="node-rect" width="${p.w}" height="${p.h}" rx="10" fill="#fff" stroke="${esc(accent)}" stroke-width="1.6"/><rect width="6" height="${p.h}" rx="3" fill="${esc(accent)}"/><circle cx="${p.w - 14}" cy="16" r="5" fill="${dotCol}"/><text x="14" y="22" font-size="12.5" font-weight="700" fill="#0f172a">${esc(shortName)}</text><text x="14" y="40" font-size="11.5" font-family="ui-monospace, monospace" fill="#475569">${esc(p.node.ip)}</text><text x="14" y="56" font-size="10.5" fill="${esc(accent)}">${esc(p.isCrossPeer && envObj ? envObj.name + ' · ' : '')}${esc(tags)}</text></g>`;
  }).join('');

  wrap.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" width="${svgW}" height="${svgH}" viewBox="0 0 ${svgW} ${svgH}" style="transform:scale(${state.topoZoom});">${defs}${boxesSvg}${edgesSvg}${traceSvg}${nodesSvg}</svg>`;
  const svg = wrap.querySelector('svg');
  svg.addEventListener('click', (e) => { if (e.target === svg) clearTopoSelection(); });

  let drag = null;
  svg.querySelectorAll('.topo-node').forEach((g) => {
    g.addEventListener('pointerdown', (e) => {
      if (e.button !== 0) return; e.stopPropagation();
      const id = g.getAttribute('data-node-id'); const p = pos[id]; if (!p) return;
      drag = { id, g, sx: e.clientX, sy: e.clientY, ox: p.x, oy: p.y, moved: false };
      g.classList.add('dragging'); g.setPointerCapture(e.pointerId);
    });
    g.addEventListener('pointermove', (e) => {
      if (!drag || drag.g !== g) return;
      const dx = (e.clientX - drag.sx) / state.topoZoom, dy = (e.clientY - drag.sy) / state.topoZoom;
      if (Math.hypot(dx, dy) > 4) drag.moved = true;
      pos[drag.id].x = Math.max(8, drag.ox + dx); pos[drag.id].y = Math.max(8, drag.oy + dy);
      g.setAttribute('transform', `translate(${pos[drag.id].x},${pos[drag.id].y})`);
      svg.querySelectorAll('.topo-edge-group').forEach((eg) => {
        const sId = eg.getAttribute('data-src'), dId = eg.getAttribute('data-dst');
        if (sId !== drag.id && dId !== drag.id) return;
        const { d: pd, lx, ly } = computeEdgePath(pos[sId], pos[dId], Number(eg.getAttribute('data-idx') || 0));
        eg.querySelectorAll('path').forEach((pe) => pe.setAttribute('d', pd));
        const rEl = eg.querySelector('.topo-edge-label rect'), tEl = eg.querySelector('.topo-edge-label text');
        if (rEl && tEl) { const lw = Number(rEl.getAttribute('width') || 50); rEl.setAttribute('x', (lx - lw / 2).toFixed(1)); rEl.setAttribute('y', (ly - 10).toFixed(1)); tEl.setAttribute('x', lx.toFixed(1)); tEl.setAttribute('y', (ly + 3.5).toFixed(1)); }
      });
    });
    g.addEventListener('pointerup', () => {
      if (!drag || drag.g !== g) return; g.classList.remove('dragging');
      if (drag.moved) saveTopoPos(posKey, pos); else selectTopoNode(drag.id);
      drag = null;
    });
  });
  applyTopoHighlight();
}

// --- Tasks & Drawer ---
function _collectTargetActiveBlocks(target) {
  const clean = String(target || 'all').trim();
  let matched = [];
  if (clean === 'all') {
    matched = state.hosts.map((h) => h.name);
  } else if (clean.startsWith('env:')) {
    const ec = clean.slice(4).trim();
    matched = state.hosts.filter((h) => h.env_code === ec).map((h) => h.name);
  } else {
    const set = new Set(clean.split(',').map((s) => s.trim()).filter(Boolean));
    matched = state.hosts.filter((h) => set.has(h.name)).map((h) => h.name);
  }
  const ips = new Set();
  matched.forEach((hn) => {
    const hs = state.hostSync && state.hostSync[hn];
    ((hs && hs.active_block_ips) || []).forEach((ip) => {
      const expiry = hs.block_expires_at?.[ip];
      if (expiry == null || expiry * 1000 > Date.now()) ips.add(ip);
    });
  });
  return Array.from(ips).sort();
}

function confirmApply(target, displayLabel = '') {
  if (!target) return toast('当前范围内没有可下发的主机');
  const mgmt = state.zones.find((z) => z.name === 'mgmt_net');
  const label = displayLabel || target;
  const activeBlocks = _collectTargetActiveBlocks(target);
  const blockWarn = activeBlocks.length
    ? `\n\n⚠️ 目标主机有 ${activeBlocks.length} 个未过期的临时封禁记录（${activeBlocks.slice(0, 5).join(', ')}${activeBlocks.length > 5 ? ' 等' : ''}）。重载原表会保留临时集合，删表重建后需核对封禁。长期封禁请使用显式 DENY 策略。`
    : '';
  const timeout = state.settings.fw_rollback_seconds || 180;
  if (!confirm(`确认下发规则？\n范围：${label}\n当前 mgmt_net：${mgmt ? mgmt.cidrs.join(', ') : '(空)'}\n自动回滚超时：${timeout} 秒。${blockWarn}`)) return;
  runTask('apply', target);
}

function confirmRemove(target) {
  if (!confirm(`确定从【${target}】一键撤回 fw_managed 防火墙规则表吗？\n\n将停用开机加载服务并删除 /etc/nftables.d/fw_managed.nft，不会影响原 firewalld / ufw / Docker / K8s。`)) return;
  runTask('remove', target);
}
async function runTask(action, target = allHostsTarget(), params = {}) {
  if (!target) return toast('当前范围内没有可执行任务的主机');
  try { const { task_id } = await api('/api/tasks/run', { method: 'POST', body: JSON.stringify({ action, target, params }) }); openLogDrawer(task_id); await loadAll(); } catch (e) { toast(e.message); }
}
async function stopTask(taskId) {
  if (!confirm(`确定强制停止任务 #${taskId} 吗？\n\n这会中断整个任务，不会撤销已经加载的规则。请逐台核实计时器状态、回滚结果和新 SSH 连接。`)) return;
  try {
    await api(`/api/tasks/${taskId}/stop`, { method: 'POST' });
    toast(`已发送停止指令：任务 #${taskId}`);
    await loadAll();
  } catch (e) { toast(e.message); }
}

function stopCurrentTask() {
  if (state._currentLogTaskId) stopTask(state._currentLogTaskId);
}

async function openLogDrawer(taskId) {
  state._currentLogTaskId = taskId;
  document.getElementById('log-verify-btn').classList.add('hidden');
  document.getElementById('log-drawer').classList.remove('hidden'); clearInterval(state.logPollTimer);
  const poll = async () => {
    try {
      const t = await api(`/api/tasks/${taskId}`);
      document.getElementById('log-title').textContent = `任务 #${t.id} · ${ACTION_LABELS[t.action] || t.action} (${t.target})`;
      const b = document.getElementById('log-status-badge'); b.className = `badge badge-${t.status}`; b.textContent = taskStatusLabel(t);
      document.getElementById('log-stop-btn')?.classList.toggle('hidden', t.status !== 'running');
      const pre = document.getElementById('log-output'); pre.textContent = t.output || '等待输出...'; pre.scrollTop = pre.scrollHeight;
      if (t.status !== 'running') {
        clearInterval(state.logPollTimer); await loadAll();
        const latest = state.hosts.filter(h => h.applied_task_id).sort((a, b) =>
          b.applied_at - a.applied_at || b.applied_task_id - a.applied_task_id)[0];
        document.getElementById('log-verify-btn').classList.toggle('hidden',
          !['apply', 'reconcile'].includes(t.action) || latest?.applied_task_id !== t.id);
      }
    } catch { clearInterval(state.logPollTimer); }
  };
  await poll(); state.logPollTimer = setInterval(poll, 1500);
}
function closeLogDrawer() { clearInterval(state.logPollTimer); document.getElementById('log-drawer').classList.add('hidden'); }
function closeModal(id) { document.getElementById(id).classList.add('hidden'); }

// --- Form Bindings ---
document.getElementById('login-form').addEventListener('submit', async (e) => {
  e.preventDefault(); const errEl = document.getElementById('login-err'); errEl.classList.add('hidden');
  try {
    const r = await api('/api/auth/login', { method: 'POST', body: JSON.stringify({ username: document.getElementById('login-user').value.trim(), password: document.getElementById('login-pass').value }) });
    showApp(r); await loadAll();
  } catch (err) { errEl.textContent = err.message; errEl.classList.remove('hidden'); }
});
document.getElementById('logout-btn').addEventListener('click', async () => { await api('/api/auth/logout', { method: 'POST' }); showLogin(); });
document.querySelectorAll('.nav-item').forEach((btn) => {
  btn.addEventListener('click', () => navigateToPage(btn.dataset.page));
});
document.getElementById('host-form').addEventListener('submit', async (e) => {
  e.preventDefault(); const id = document.getElementById('host-id').value; const authType = document.getElementById('host-auth-type').value;
  const payload = { name: document.getElementById('host-name').value.trim(), ip: document.getElementById('host-ip').value.trim(), ssh_user: document.getElementById('host-user').value.trim(), ssh_port: Number(document.getElementById('host-port').value), auth_type: authType, secret: (authType === 'ssh_key' ? document.getElementById('host-key').value.trim() : document.getElementById('host-password').value) || null, env_code: document.getElementById('host-env').value, tags: document.getElementById('host-tags').value.split(/[,，;\s]+/).map((s) => s.trim()).filter(Boolean), notes: document.getElementById('host-notes').value.trim() };
  try { await api(id ? `/api/hosts/${id}` : '/api/hosts', { method: id ? 'PUT' : 'POST', body: JSON.stringify(payload) }); toast('已保存'); closeModal('host-modal'); await loadAll(); } catch (err) { toast(err.message); }
});
document.getElementById('env-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try { await api('/api/environments', { method: 'POST', body: JSON.stringify({ code: document.getElementById('env-code').value.trim(), name: document.getElementById('env-name').value.trim(), color: document.getElementById('env-color').value, intra_allow_all: document.getElementById('env-intra').checked, cidrs: document.getElementById('env-cidrs').value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean), description: document.getElementById('env-desc').value.trim() }) }); toast('已保存'); closeModal('env-modal'); await loadAll(); } catch (err) { toast(err.message); }
});
document.getElementById('policy-form').addEventListener('submit', async (e) => {
  e.preventDefault(); const id = document.getElementById('policy-id').value; const proto = document.getElementById('policy-proto').value;
  const payload = { name: document.getElementById('policy-name').value.trim(), action: document.getElementById('policy-action').value, priority: Number(document.getElementById('policy-priority').value || 100), direction: document.getElementById('policy-direction').value, src_type: document.getElementById('policy-src-type').value, src_value: document.getElementById('policy-src-value').value.trim(), dst_type: document.getElementById('policy-dst-type').value, dst_value: document.getElementById('policy-dst-value').value.trim(), same_env_only: document.getElementById('policy-same-env').checked, proto, ports: proto === 'any' ? [] : document.getElementById('policy-ports').value.split(/[,，\s]+/).map((s) => s.trim()).filter(Boolean).map((p) => (/^\d+$/.test(p) ? Number(p) : p)), enabled: document.getElementById('policy-enabled').checked, description: document.getElementById('policy-desc').value.trim() };
  try { await api(id ? `/api/policies/${id}` : '/api/policies', { method: id ? 'PUT' : 'POST', body: JSON.stringify(payload) }); toast('策略已保存'); closeModal('policy-modal'); await loadAll(); } catch (err) { toast(err.message); }
});
document.getElementById('change-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try { await api('/api/changes', { method: 'POST', body: JSON.stringify({ title: document.getElementById('change-title').value.trim(), target: document.getElementById('change-target').value, description: document.getElementById('change-desc').value.trim() }) }); toast('已提交审批'); closeModal('change-modal'); await loadAll(); } catch (err) { toast(err.message); }
});
document.getElementById('user-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const envs = (document.getElementById('user-envs')?.value || '*').split(/[,，\s]+/).map((s) => s.trim()).filter(Boolean);
  try { await api('/api/users', { method: 'POST', body: JSON.stringify({ username: document.getElementById('user-username').value.trim(), display_name: document.getElementById('user-display').value.trim(), password: document.getElementById('user-pass').value, role: document.getElementById('user-role').value, allowed_envs: envs.length ? envs : ['*'] }) }); toast('账号已创建'); closeModal('user-modal'); await loadAll(); } catch (err) { toast(err.message); }
});
document.getElementById('zone-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try { await api('/api/zones', { method: 'POST', body: JSON.stringify({ name: document.getElementById('zone-name').value.trim(), label: document.getElementById('zone-label').value.trim(), cidrs: document.getElementById('zone-cidrs').value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean), description: document.getElementById('zone-desc').value.trim() }) }); toast('已保存'); closeModal('zone-modal'); await loadAll(); } catch (err) { toast(err.message); }
});
document.getElementById('block-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  await runTask('block_ip', document.getElementById('block-target').value, { block_ip: document.getElementById('block-ip').value.trim(), block_hours: Number(document.getElementById('block-hours').value), reason: document.getElementById('block-reason').value.trim() });
  document.getElementById('block-ip').value = ''; document.getElementById('block-reason').value = '';
});

(async function boot() {
  try { const me = await api('/api/auth/me'); showApp(me); await loadAll(); } catch { showLogin(); }
})();
