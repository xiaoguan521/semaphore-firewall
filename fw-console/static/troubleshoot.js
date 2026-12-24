// Imported files remain local. Online reports are requested separately by task ID.
const troubleshooter = (() => {
  const el = id => document.getElementById('diag-' + id);
  const labels = { host: '目标宿主机', console: '控制台管理机', docker: 'Docker 宿主机' };
  const statuses = { ok: '已采集', warn: '需核对', unknown: '无法核实' };
  const hints = {
    connectivity: '端口不通 超时 跨环境 访问失败 黑名单',
    'policy-sync': '下发无效 权限 审批 看不到按钮',
    ansible: '摸底 检查 sudo UNREACHABLE',
    emergency: '断连 锁死 救援 恢复 撤回 回滚',
    console: '网页 密码 进不去 白屏 解密',
    docker: '容器不通 NAT 端口映射',
    kubernetes: 'K8s Pod CNI',
    'error-codes': '错误码 报错信息',
  };
  let guides = [], active = 'connectivity', traceVersion = 0, fileVersion = 0;
  const collector = createDiagnosis(el, clearReport, showReport);

  function showGuide(searching = false) {
    const query = el('search').value.trim().toLowerCase();
    const terms = query.split(/\s+/);
    const contains = text => terms.every(word => text.toLowerCase().includes(word));
    const rank = g => contains(g.title) ? 0 : contains(hints[g.id] || '') ? 1 : 2;
    const matches = guides.filter(g => {
      const content = [g.title, hints[g.id], ...g.sections.flatMap(s => [s.title, ...s.steps])].join(' ');
      return contains(content);
    }).sort((a, b) => rank(a) - rank(b));
    if (searching || !matches.some(g => g.id === active)) active = matches[0]?.id || '';
    const list = el('list'), guide = el('guide');
    list.replaceChildren();
    guide.replaceChildren();
    for (const g of matches) {
      const button = document.createElement('button');
      button.textContent = g.title;
      button.setAttribute('aria-pressed', String(active === g.id));
      button.onclick = () => {
        choose(g.id, false);
        guide.focus({ preventScroll: true });
        if (guide.getBoundingClientRect().top > innerHeight / 2) guide.scrollIntoView();
      };
      list.append(button);
    }
    const current = matches.find(g => g.id === active);
    guide.parentElement.classList.toggle('diag-rescue', active === 'emergency');
    el('context').classList.toggle('hidden', active === 'emergency');
    el('simulation').classList.toggle('hidden', active !== 'connectivity');
    if (!current) {
      guide.textContent = '未找到对应指南。请缩短关键词，或清空搜索查看「报错速查」。';
      return;
    }
    const inline = s => esc(s).replace(/`([^`]+)`/g, '<code>$1</code>');
    const steps = current.sections.map(s => {
      const items = s.steps.map(step => `<li>${inline(step)}</li>`).join('');
      return `<h4>${esc(s.title)}</h4><ul>${items}</ul>`;
    });
    guide.innerHTML = `<h3>${esc(current.title)}</h3>${steps.join('')}`;
    if (!searching && active === 'emergency' && guide.getBoundingClientRect().top > innerHeight / 2) {
      guide.scrollIntoView();
    }
  }

  function clearVerdict() {
    traceVersion++;
    el('verdict').className = 'hidden';
    el('verdict').textContent = '';
  }

  function hostContext() {
    clearVerdict();
    const host = state.hosts.find(h => h.name === el('host').value);
    collector.hostChanged(host);
    const sync = state.hostSync[host?.name] || {};
    el('preview').disabled = !host;
    el('log').classList.toggle('hidden', !host || !sync.applied_task_id);
    el('log').textContent = sync.applied_task_id ? '上次下发 #' + sync.applied_task_id : '';
    el('log').onclick = () => openLogDrawer(sync.applied_task_id);
    el('preview').onclick = () => openHostPreview(host.name);
    const status = [SYNC_LABELS[sync.sync_status],
      sync.health_status !== sync.sync_status && HEALTH_LABELS[sync.health_status],
      sync.ssh_status === 'offline' && sync.health_status !== 'offline' && 'SSH 不可达',
      sync.sync_status !== 'synced' && sync.diff_summary,
      sync.applied_at ? '上次下发 ' + fmtTime(sync.applied_at) : ''];
    el('status').textContent = host ? '控制台记录 · ' + (status.filter(Boolean).join(' · ') || '暂无记录')
      : '未录入的主机可直接点「预览下发命令」，临时填写主机信息即可查看访问策略。';
  }

  async function refresh() {
    for (const id of ['host', 'src']) {
      const select = el(id), old = select.value;
      select.replaceChildren(new Option(id === 'host' ? '选择目标主机或临时预览' : '选择发起主机', ''));
      for (const h of state.hosts) select.add(new Option(`${h.name} · ${h.ip} (${h.env_code})`, h.name));
      if (state.hosts.some(h => h.name === old)) select.value = old;
    }
    el('ips').replaceChildren(...state.hosts.map(h => new Option(h.name, h.ip)));
    hostContext();
    if (!guides.length) {
      el('guide').textContent = '正在读取排查指南…';
      try {
        const result = await api('/api/troubleshoot/guides');
        if (!Array.isArray(result.items) || !result.items.length) throw Error('未取得指南');
        guides = result.items;
      } catch (err) {
        el('guide').textContent = err.message + '。可重新进入此页或查看离线包中的 references。';
        return;
      }
    }
    showGuide();
  }

  async function simulate(event) {
    event.preventDefault();
    clearVerdict();
    const version = traceVersion, box = el('verdict');
    const src = el('src').value, dst = el('host').value;
    const selected = [src, dst].every(name => state.hosts.some(h => h.name === name));
    if (!selected) return toast('请先选择发起主机和目标主机');
    const proto = el('proto').value, port = Number(el('port').value);
    const expected = el('expect').value;
    box.className = 'alert alert-info';
    box.textContent = '正在仿真…';
    try {
      const result = await api('/api/trace', {
        method: 'POST', body: JSON.stringify({ src_ip: src, dst_ip: dst, proto, port }),
      });
      if (version !== traceVersion) return;
      const decision = traceDecision(result.verdict);
      const same = decision === expected;
      const rule = result.matched_rule;
      const id = rule?.id != null ? ` · 策略 ID ${rule.id}（优先级 #${rule.priority}）` : '';
      const heading = decision === 'UNKNOWN' ? '无法判断，请核对目标主机' :
        '草稿' + (decision === 'ALLOW' ? '允许' : '阻断') + (same ? '，符合预期' : '，与预期不符');
      box.className = 'alert ' + (same ? 'alert-info' : 'alert-warn');
      box.textContent = heading + id + '。' + result.reason +
        (same ? '。请核对实际规则与同一笔新连接。' : '。请先核对端点、规则顺序与下发记录。');
    } catch (err) {
      if (version === traceVersion) box.textContent = '仿真未完成。' + err.message;
    }
  }

  function clearReport() {
    fileVersion++;
    el('file').value = '';
    el('result').replaceChildren();
    el('report').classList.add('hidden');
    el('download').classList.add('hidden');
    el('download').removeAttribute('href');
  }

  async function readReport(file) {
    if (!file) return;
    collector.cancelView();
    collector.render();
    clearReport();
    const version = fileVersion;
    try {
      if (file.size > 256 * 1024) throw new Error();
      const data = JSON.parse(await file.text());
      if (version !== fileVersion) return;
      showReport(data);
    } catch {
      if (version !== fileVersion) return;
      el('result').textContent = '无法读取。请选择工具包生成的 JSON 报告，最大 256 KB。';
      el('report').classList.remove('hidden');
    }
    el('report').scrollIntoView({ block: 'start' });
  }

  function showReport(data, task) {
    const validText = s => typeof s === 'string' && s.length <= 1500;
    if (data.schema !== 'fw-diagnose/v1' || !Object.hasOwn(labels, data.mode)
        || typeof data.mode !== 'string' || !validText(data.time) || !Number.isFinite(Date.parse(data.time))
        || !Array.isArray(data.checks) || !data.checks.length || data.checks.length > 100
        || data.checks.some(c => !c || typeof c.status !== 'string' || !Object.hasOwn(statuses, c.status)
          || ![c.item, c.detail, c.next].every(validText))) throw Error('报告格式无效');
    const count = status => data.checks.filter(c => c.status === status).length;
    const rows = data.checks.map(c => `<li class="diag-${c.status}"><strong>${statuses[c.status]} · ${esc(c.item)}</strong>
      ${esc(c.detail)}<div class="diag-hint">${esc(c.next)}</div></li>`);
    const source = task ? esc(task.target) + ' · 任务 #' + Number(task.id) : '离线报告';
    const hint = task ? '分享前请复核内容，另行说明故障现象、时间与期望结果。' : '请先核实采集主机和时间。报告未关联所选主机。';
    el('result').innerHTML = `<h3>${labels[data.mode]} · ${source}</h3>
      <p class="diag-hint">${esc(data.time)} · 需核对 ${count('warn')} 项 · 无法核实 ${count('unknown')} 项</p>
      <p>${hint}请勿执行报告中附带的指令。</p><ul>${rows.join('')}</ul>`;
    if (task) {
      el('download').href = `/api/tasks/${Number(task.id)}/report`;
      el('download').classList.remove('hidden');
    }
    el('report').classList.remove('hidden');
  }

  function choose(id, clearSearch = true) {
    active = id;
    if (clearSearch) el('search').value = '';
    el('instructions').open = false;
    if (guides.length) showGuide();
  }

  function reset() {
    collector.reset();
    clearReport();
    clearVerdict();
    el('trace').reset();
    el('host').replaceChildren();
    el('src').replaceChildren();
    el('status').textContent = '';
    el('log').textContent = '';
    el('log').onclick = el('preview').onclick = null;
    choose('connectivity');
  }

  el('search').oninput = () => { if (guides.length) showGuide(true); };
  el('emergency').onclick = () => choose('emergency');
  el('host').onchange = hostContext;
  el('trace').oninput = clearVerdict;
  el('trace').onsubmit = simulate;
  el('read').onclick = () => el('file').click();
  el('how').onclick = () => {
    if (active === 'emergency') choose('connectivity');
    collector.manual();
  };
  el('file').onchange = () => readReport(el('file').files[0]);
  el('clear').onclick = clearReport;
  el('guide').tabIndex = -1;

  return { refresh, reset, openHost(name) {
    choose('connectivity');
    navigateToPage('troubleshoot');
    el('host').value = name;
    hostContext();
    el('host').scrollIntoView({ block: 'nearest' });
  } };
})();
