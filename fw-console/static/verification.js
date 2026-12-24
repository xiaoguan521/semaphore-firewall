const policyVerification = (() => {
  const el = id => document.getElementById('vf-' + id);
  const labels = { incremental: '增量验证', environment: '环境验证', policy: '单策略验证', full: '全量验证' };
  const help = {
    incremental: '对比最近一次下发前后实际命中的规则，包含新增、撤除和端口变化。缺少历史时可选其他方式。',
    environment: '验证两个环境内的所有有向主机对。可加上反向，选择同一环境时自动排除本机。',
    policy: '仅验证所选策略覆盖的主机和端口。预期按首条匹配的规则判断，包括优先级更高的例外。',
    full: '覆盖全部授权环境内及环境间的主机对。规模较大时可按已配置的服务端口筛选。',
  };
  const verdict = { pass: '通过', fail: '异常', unknown: '无法确认' };
  const actions = { allow: '放行', deny: '拒绝', unconfirmed: '未确认' };
  const mode = () => el('form').elements.mode.value;
  let generation = 0, preview, report, direction, page = 0, timer;
  const size = 25;

  function message(text, warn = false) {
    el('message').className = text ? 'alert ' + (warn ? 'alert-warn' : 'alert-info') : 'hidden';
    el('message').textContent = text;
  }

  function reset() {
    generation++;
    clearTimeout(timer);
    preview = report = direction = null;
    page = 0;
    message('');
    el('choices').disabled = false;
    el('run').disabled = true;
    el('range').textContent = '';
    for (const id of ['history', 'policy', 'src', 'dst', 'matrix', 'rows', 'summary', 'title', 'meta', 'warning', 'detail-title']) {
      el(id).replaceChildren();
    }
    for (const id of ['panel', 'detail', 'downloads', 'new']) el(id).classList.add('hidden');
    for (const id of ['csv', 'json']) el(id).removeAttribute('href');
    el('form').reset();
    el('search').value = el('status').value = '';
  }

  function historyOptions(current) {
    const select = el('history');
    select.replaceChildren(new Option('查看近期验证任务', ''));
    for (const task of state.tasks.filter(t => t.action === 'verify' && t.status !== 'failed')) {
      const status = task.status === 'running' ? '执行中' : fmtTime(task.created_at);
      select.add(new Option(`#${task.id} · ${labels[task.params?.mode] || '验证'} · ${status}`, task.id));
    }
    select.disabled = select.options.length === 1;
    select.value = current ? String(current) : '';
    if (select.selectedIndex < 0) select.selectedIndex = 0;
  }

  function open({ policyId, taskId } = {}) {
    reset();
    historyOptions(taskId);
    el('form').classList.toggle('hidden', !!taskId);
    el('new').classList.toggle('hidden', !taskId);
    if (taskId) return watch(taskId, generation);
    for (const e of state.envs) {
      for (const id of ['src', 'dst']) el(id).add(new Option(e.name + ' (' + e.code + ')', e.code));
    }
    if (state.envs.length > 1) el('dst').selectedIndex = 1;
    el('policy').add(new Option('选择已启用的策略', ''));
    for (const p of state.policies.filter(p => p.enabled)) {
      el('policy').add(new Option('ID ' + p.id + ' · ' + p.name, p.id));
    }
    if (policyId) {
      el('form').elements.mode.value = 'policy';
      el('policy').value = String(policyId);
    }
    el('access').textContent = canWrite()
      ? '开始后将核对目标监听并新建 TCP 连接，不发送业务数据、不修改防火墙。'
      : '当前角色可预览和查看授权报告。执行验证需要管理员或运维权限。';
    refresh();
  }

  function invalidate() {
    generation++;
    preview = null;
    clearTimeout(timer);
    el('run').disabled = true;
    el('range').textContent = '请核对范围';
    el('panel').classList.add('hidden');
    message('');
  }

  function options() {
    const params = { mode: mode() };
    if (params.mode === 'environment') {
      params.src_env = el('src').value;
      params.dst_env = el('dst').value;
      if (!params.src_env || !params.dst_env) throw Error('请先录入环境和主机');
      params.both = params.src_env !== params.dst_env && el('both').checked;
    } else if (params.mode === 'policy') {
      if (!el('policy').value) throw Error('请选择要验证的访问策略');
      params.policy_id = Number(el('policy').value);
    }
    const ports = el('ports').value.split(/[,，;\s]+/).filter(Boolean);
    if (ports.length > 128 || ports.some(p => !/^\d{1,5}$/.test(p) || +p < 1 || +p > 65535)) {
      throw Error('请填写 1–65535 的端口号，用逗号分隔，最多 128 个');
    }
    params.ports = [...new Set(ports.map(Number))];
    return params;
  }

  async function refresh() {
    invalidate();
    const version = generation;
    el('envs').classList.toggle('hidden', mode() !== 'environment');
    el('both').disabled = el('src').value === el('dst').value;
    el('policy-wrap').classList.toggle('hidden', mode() !== 'policy');
    el('help').textContent = help[mode()];
    try {
      const params = options();
      el('range').textContent = '正在计算主机对和端口…';
      const data = await api('/api/verification/preview', { method: 'POST', body: JSON.stringify(params) });
      if (version !== generation) return;
      preview = data;
      const c = data.counts;
      el('range').textContent = `${c.pairs} 对主机 · ${c.total} 项验证 · 最多 ${c.ready} 次 TCP 连接`;
      el('run').disabled = !canWrite() || !c.total;
      renderMatrix(data);
    } catch (err) {
      if (version !== generation) return;
      el('range').textContent = '暂无可执行的验证';
      message(err.message, true);
    }
  }

  function track(task) {
    state.tasks = [task, ...state.tasks.filter(t => t.id !== task.id)].sort((a, b) => b.id - a.id).slice(0, 50);
    renderTaskRows();
    historyOptions(task.id);
  }

  async function run() {
    if (!preview || !canWrite() || el('run').disabled) return;
    const version = ++generation;
    el('run').disabled = el('choices').disabled = true;
    message('正在核对主机和下发版本…');
    try {
      const result = await api('/api/verification/run', {
        method: 'POST', body: JSON.stringify({ ...preview.options, plan_id: preview.plan_id }),
      });
      if (version !== generation) return;
      el('new').classList.remove('hidden');
      watch(result.task_id, version);
    } catch (err) {
      if (version !== generation) return;
      el('choices').disabled = false;
      invalidate();
      message(err.message, true);
    }
  }

  async function watch(taskId, version) {
    message(`正在读取任务 #${taskId}…`);
    try {
      const task = await api('/api/tasks/' + taskId);
      if (version !== generation) return;
      if (task.action !== 'verify' || task.id !== taskId) throw Error('验证任务不匹配');
      track(task);
      if (task.status === 'running') {
        const last = task.output?.trim().split('\n').pop() || '准备中';
        message(`任务 #${taskId} · ${last}。可以离开此页，在任务日志查看进度或停止。`);
        timer = setTimeout(() => watch(taskId, version), 1800);
        return;
      }
      if (task.status !== 'success') throw Error(task.summary || '验证未完成');
      const data = await api(`/api/tasks/${taskId}/report`);
      if (version !== generation) return;
      if (data.schema !== 'fw-verification/v1' || data.task_id !== taskId) throw Error('报告格式不符');
      message('');
      report = data;
      el('form').classList.add('hidden');
      el('downloads').classList.remove('hidden');
      el('json').href = `/api/tasks/${taskId}/report`;
      el('csv').href = `/api/tasks/${taskId}/report?format=csv`;
      renderMatrix(report);
      el('detail').classList.remove('hidden');
      renderDetails();
    } catch (err) {
      if (version !== generation) return;
      el('panel').classList.add('hidden');
      el('form').classList.add('hidden');
      message(`任务 #${taskId} · ${err.message}，可到任务日志核对。`, true);
    }
  }

  function renderMatrix(data) {
    const c = data.counts;
    const title = report ? `验证报告 #${data.task_id} · ${labels[data.mode]}` : '验证范围预览';
    el('panel').classList.remove('hidden');
    el('title').textContent = title + (data.deployment_id ? ' · 下发 #' + data.deployment_id : '');
    const ports = data.ports.slice(0, 18).join('、') + (data.ports.length > 18 ? '…' : '');
    el('meta').textContent = [report && fmtTime(data.finished_at), data.options.policy_id && '策略 ID ' + data.options.policy_id,
      `${c.pairs} 对主机`, `TCP ${c.tcp} 项`, `UDP ${c.udp} 项`, ports && '端口 ' + ports].filter(Boolean).join(' · ');
    el('warning').textContent = data.warnings.join(' ');
    el('warning').classList.toggle('hidden', !data.warnings.length);
    el('summary').innerHTML = report ? [['', '全部'], ['pass', '通过'], ['fail', '异常'], ['unknown', '无法确认']]
      .map(([status, label]) => `<button type="button" data-status="${status}" class="vf-stat vf-${status}">${label} <b>${c[status || 'total']}</b></button>`).join('') : '';
    const names = data.environments;
    const codes = Object.keys(names);
    const cells = new Map(data.matrix.map((m, i) => [JSON.stringify([m.src, m.dst]), i]));
    function cell(s, d) {
      const i = cells.get(JSON.stringify([s, d]));
      if (i === undefined) return '<td class="vf-empty">—</td>';
      const m = data.matrix[i];
      if (!report) return `<td class="vf-plan">${m.total} 项<small>放行 ${m.allow} · 拒绝 ${m.deny}</small></td>`;
      const key = m.fail ? 'fail' : m.unknown ? 'unknown' : 'pass';
      return `<td><button type="button" data-cell="${i}" class="vf-cell vf-${key}" aria-pressed="false">
        <strong>${verdict[key]} ${m[key]}</strong><small>通过 ${m.pass} · 异常 ${m.fail} · 未确认 ${m.unknown}</small>
      </button></td>`;
    }
    el('matrix').innerHTML = c.total ? `<table class="matrix-table"><thead><tr><th>来源 ↓ / 目标 →</th>
        ${codes.map(k => `<th scope="col">${esc(names[k])}</th>`).join('')}</tr></thead>
        <tbody>${codes.map(s => `<tr><th scope="row">${esc(names[s])}</th>${codes.map(d => cell(s, d)).join('')}</tr>`).join('')}</tbody></table>` : '';
    el('caption').textContent = report
      ? '点击矩阵查看该方向的明细。横线表示不在本次范围内。下载包含本次全部结果及内网地址。'
      : '预览不发包。端口仅从已配置的探测端口和策略中选取。无监听、缺少拦截证据或无法连接的项目会标为无法确认。';
  }

  function renderDetails() {
    const filter = el('status').value;
    const q = el('search').value.toLowerCase().trim();
    const host = name => `<strong>${esc(name)}</strong><small>${esc(report.hosts[name].ip)}</small>`;
    const names = report.environments;
    el('detail-title').textContent = direction ? names[direction.src] + ' → ' + names[direction.dst] : '验证明细';
    el('all').classList.toggle('hidden', !direction);
    el('matrix').querySelectorAll('[data-cell]').forEach(button =>
      button.setAttribute('aria-pressed', String(report.matrix[button.dataset.cell] === direction)));
    const rows = report.details.filter(r => (!direction || (r.src_env === direction.src && r.dst_env === direction.dst)) &&
      (!filter || r.status === filter) && (!q || [r.src, r.dst, r.port, r.proto, report.hosts[r.src].ip,
        report.hosts[r.dst].ip, r.rule, r.policy_name].join(' ').toLowerCase().includes(q)));
    const offset = page * size;
    el('rows').innerHTML = rows.slice(offset, offset + size).map(r => `<tr>
      <td>${host(r.src)}</td><td>${host(r.dst)}</td><td>${esc(r.proto.toUpperCase())} / ${r.port}</td>
      <td>${esc(r.policy_name || r.rule)}${r.policy_id ? `<small>${esc(r.rule)}</small>` : ''}</td>
      <td>${r.before && r.before !== r.expected ? actions[r.before] + ' → ' : ''}${actions[r.expected]}</td>
      <td>${actions[r.observed]}</td><td><span class="vf-pill vf-${r.status}">${verdict[r.status]}</span></td>
      <td>${esc(r.evidence)}</td></tr>`).join('') || '<tr><td colspan="8" class="empty-state">没有匹配的验证项</td></tr>';
    el('page').textContent = rows.length ? `${offset + 1}–${Math.min(offset + size, rows.length)} / ${rows.length} 项` : '0 项';
    el('prev').disabled = !page;
    el('next').disabled = offset + size >= rows.length;
  }

  function selectDirection(cell, status = '') {
    direction = cell;
    page = 0;
    el('search').value = '';
    el('status').value = status;
    renderDetails();
    el('detail').scrollIntoView({ block: 'nearest' });
  }

  el('form').onsubmit = event => { event.preventDefault(); refresh(); };
  el('choices').onchange = e => { if (e.target !== el('ports')) refresh(); };
  el('ports').oninput = () => { invalidate(); timer = setTimeout(refresh, 400); };
  el('run').onclick = run;
  el('new').onclick = () => open();
  el('history').onchange = () => open({ taskId: Number(el('history').value) });
  el('summary').onclick = e => {
    const btn = e.target.closest('[data-status]');
    if (btn) selectDirection(null, btn.dataset.status);
  };
  el('matrix').onclick = e => {
    const btn = e.target.closest('[data-cell]');
    if (btn) selectDirection(report.matrix[btn.dataset.cell]);
  };
  el('all').onclick = () => selectDirection(null);
  el('status').onchange = el('search').oninput = () => { page = 0; renderDetails(); };
  el('prev').onclick = () => { page--; renderDetails(); };
  el('next').onclick = () => { page++; renderDetails(); };
  return { open, reset, view: taskId => navigateToPage('verification', { taskId }),
    forPolicy: policyId => navigateToPage('verification', { policyId }) };
})();
