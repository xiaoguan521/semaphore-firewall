// Keep collection separate from packet simulation. A filter never chooses a remote target.
function createDiagnosis(el, clearReport, showReport) {
  let hostKey = '', version = 0, busy = false;
  const modeHelp = {
    host: '筛选条件可留空。填写目标机实际看到的地址和端口，映射场景需考虑地址转换。',
    docker: '检查所选宿主机的 Docker、转发与网桥。指定容器可核实其网络模式。',
    console: '仅在运行 fw-console 的管理机上使用。检查本地容器和回环地址的 /api/ping。',
  };

  function isAddress(s) {
    if (!s.includes(':')) return /^(\d{1,3}\.){3}\d{1,3}$/.test(s) && s.split('.').every(v => String(+v) === v && +v <= 255);
    if (!/^[0-9a-fA-F:.]+$/.test(s)) return false;
    try { return !!new URL('http://[' + s + ']').hostname; } catch { return false; }
  }

  function options() {
    const mode = el('mode').value;
    const params = { mode };
    const number = (id, max, fallback) => {
      const input = el(id);
      const value = input.value ? Number(input.value) : fallback;
      if (!input.validity.valid || (value != null && (!Number.isInteger(value) || value < 1 || value > max))) {
        throw Error('请核对端口或分钟数');
      }
      return value;
    };
    if (mode === 'host') {
      for (const [key, id] of [['src', 'source'], ['dst', 'destination']]) {
        const value = el(id).value.trim();
        if (value && !isAddress(value)) throw Error('请输入单个 IPv4 或 IPv6 地址');
        if (value) params[key] = value;
      }
      if (el('protocol').value) params.proto = el('protocol').value;
      const port = number('filter-port', 65535);
      if (port) params.port = port;
      params.minutes = number('minutes', 1440, 15);
    } else {
      const container = el('container').value.trim();
      if (container && !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/.test(container)) throw Error('请核对容器名或 ID');
      if (container) params.container = container;
      if (mode === 'console') params.port = number('console-port', 65535, 3001);
    }
    return params;
  }

  function render() {
    const mode = el('mode').value;
    el('host-fields').classList.toggle('hidden', mode !== 'host');
    el('container-fields').classList.toggle('hidden', mode === 'host');
    el('console-field').classList.toggle('hidden', mode !== 'console');
    el('container').placeholder = mode === 'console' ? '默认 fw-console' : '可选';
    for (const input of el('collect').querySelectorAll('input,select')) {
      input.disabled = busy || !!input.closest('#diag-host-fields.hidden,#diag-container-fields.hidden,#diag-console-field.hidden');
    }
    el('run').disabled = true;
    el('run').textContent = busy ? '正在采集…' : '一键诊断';
    el('access').textContent = !canWrite() ? '当前角色可查阅指南和报告。在线诊断需要管理员或运维权限。'
      : !el('host').value ? '选择一台已录入主机即可通过 Ansible 采集，无法连接时可手动采集。'
      : '仅连接所选主机，不向业务目标发包。报告随任务保留，不会自动发送给大模型。';
    el('mode-help').textContent = modeHelp[mode];
    el('copy').disabled = true;
    try {
      const params = options();
      const args = Object.entries(params).filter(([k]) => k !== 'mode').map(([k, v]) => '--' + k + ' ' + v);
      el('command').textContent = [`bash scripts/diagnose-${mode}.sh`, ...args, `--json > ${mode}.json`].join(' ');
      el('copy').disabled = false;
      el('run').disabled = busy || !canWrite() || !el('host').value;
    } catch (err) {
      el('command').textContent = el('mode-help').textContent = err.message;
    }
  }

  function cancelView() {
    version++;
    busy = false;
    el('progress').className = 'hidden';
    el('progress').textContent = '';
  }

  function hostChanged(host) {
    const key = host ? JSON.stringify([host.name, host.id, host.endpoint_version, host.ip]) : '';
    if (key !== hostKey) {
      hostKey = key;
      cancelView();
      clearReport();
      el('instructions').open = !!host && host.ssh_status === 'offline';
    }
    render();
  }

  async function start(event) {
    event.preventDefault();
    const host = state.hosts.find(h => h.name === el('host').value);
    if (busy || !host || !canWrite()) return;
    const current = ++version, progress = el('progress');
    clearReport();
    let taskId;
    try {
      const params = options();
      busy = true;
      render();
      progress.className = 'alert alert-info';
      progress.textContent = '正在提交只读诊断…';
      const response = await api('/api/tasks/run', { method: 'POST', body: JSON.stringify({
        action: 'diagnose', target: host.name, host_id: host.id, endpoint_version: host.endpoint_version, params,
      }) });
      taskId = response.task_id;
      for (let attempt = 0; attempt < 90 && current === version; attempt++) {
        progress.textContent = `任务 #${taskId} · 正在采集 ${host.name}，可在任务日志中查看进度。`;
        const task = await api('/api/tasks/' + taskId);
        if (current !== version) return;
        if (task.action !== 'diagnose' || task.target !== host.name) throw Error('任务与所选主机不匹配');
        state.tasks = [task, ...state.tasks.filter(t => t.id !== taskId)].slice(0, 50);
        renderTaskRows();
        if (task.status === 'success') {
          const data = await api(`/api/tasks/${taskId}/report`);
          if (current !== version) return;
          showReport(data, task);
          el('instructions').open = false;
          progress.className = 'hidden';
          el('report').scrollIntoView({ block: 'start' });
          return;
        }
        if (task.status !== 'running') throw Error(task.summary || '诊断未完成');
        await new Promise(resolve => setTimeout(resolve, 1500));
      }
      if (current === version) throw Error('等待超时，请到任务日志查看最终结果');
    } catch (err) {
      if (current !== version) return;
      progress.className = 'alert alert-warn';
      progress.textContent = (taskId ? `任务 #${taskId} · ` : '') + err.message;
      el('instructions').open = true;
    } finally {
      if (current === version) { busy = false; render(); }
    }
  }

  function manual() {
    el('instructions').open = true;
    el('instructions').scrollIntoView({ block: 'nearest' });
  }

  function reset() {
    cancelView();
    hostKey = '';
    el('collect').reset();
    el('ips').replaceChildren();
    el('command').textContent = '';
  }

  el('collect').oninput = render;
  el('collect').onsubmit = start;
  el('manual').onclick = manual;
  el('copy').onclick = () => copyDisplayedText(el('command'));
  el('policy').onclick = () => policyCommands.open(el('host').value);
  return { hostChanged, manual, reset, render, cancelView };
}
