// Also works on an HTTP-only intranet where navigator.clipboard may be unavailable.
async function copyDisplayedText(node) {
  const value = node.textContent;
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    toast('已复制');
  } catch {
    const range = document.createRange();
    range.selectNodeContents(node);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    if (document.execCommand('copy')) {
      selection.removeAllRanges();
      toast('已复制');
    } else toast('已选中内容，请按 Ctrl+C 或 ⌘C 复制');
  }
}

const policyCommands = (() => {
  const el = id => document.getElementById('commands-' + id);
  let generation = 0, policyId;

  function invalidate() {
    generation++;
    el('message').className = 'hidden';
    el('result').classList.add('hidden');
    el('result').querySelector('details').open = false;
    for (const id of ['summary', 'code', 'policies']) el(id).textContent = '';
  }

  function changeTarget() {
    invalidate();
    const managed = !!el('host').value;
    el('temp').disabled = managed;
    el('temp').classList.toggle('hidden', managed);
    el('note').classList.toggle('hidden', managed);
  }

  async function preview(event) {
    event?.preventDefault();
    invalidate();
    const version = generation;
    const host = state.hosts.find(h => h.name === el('host').value);
    if (el('host').value && !host) return toast('主机已变化，请重新打开预览');
    const params = host ? { host_id: host.id, endpoint_version: host.endpoint_version } : {
      env_code: el('env').value, ip: el('ip').value.trim(), ssh_port: Number(el('port').value),
      name: el('name').value.trim(), tags: el('tags').value.split(/[,，;\s]+/).filter(Boolean),
    };
    el('message').className = 'diag-hint';
    el('message').textContent = '正在生成…';
    try {
      const data = await api('/api/policies/commands', { method: 'POST', body: JSON.stringify(params) });
      if (generation !== version) return;
      const h = data.target;
      el('summary').textContent = `${data.temporary ? '临时预览' : '当前草稿'} · ${h.name} · ${h.ip} · ${h.env_code} · SSH ${h.ssh_port} · 入站默认 ${data.default_policy} · 管理来源 ${data.management.join('、')}`;
      const selected = data.policies.filter(p => p.id === policyId);
      const names = data.policies.map(p => `ID ${p.id} ${p.name}${p.rule.endsWith('-rev') ? '（反向）' : ''}`);
      el('policies').textContent = (policyId ? (selected.length
        ? '所选策略对应 ' + selected.map(p => p.rule).join('、') + '。'
        : `策略 ID ${policyId} 不在该主机当前草稿中。`) : '') +
        (names.length ? '包含策略 ' + names.join('、') : '没有匹配的业务策略，请核对环境、标签与主机名。');
      el('code').textContent = data.content;
      el('message').className = 'hidden';
      el('result').classList.remove('hidden');
      el('code').scrollTop = 0;
    } catch (err) {
      if (generation !== version) return;
      el('message').className = 'alert alert-warn';
      el('message').textContent = err.message;
    }
  }

  function open(name = '', selectedPolicy = null) {
    policyId = selectedPolicy;
    el('form').reset();
    el('host').replaceChildren(new Option('未录入主机 · 临时预览', ''));
    for (const h of state.hosts) el('host').add(new Option(`${h.name} · ${h.ip} (${h.env_code})`, h.name));
    el('env').replaceChildren(new Option('选择环境', ''));
    for (const e of state.envs) el('env').add(new Option(e.name + ' (' + e.code + ')', e.code));
    el('host').value = name;
    changeTarget();
    el('modal').classList.remove('hidden');
    el('modal').querySelector('.modal-dialog').scrollTop = 0;
    if (name && el('host').value) preview();
  }

  function close() {
    invalidate();
    el('form').reset();
    el('host').replaceChildren();
    el('env').replaceChildren();
    closeModal('commands-modal');
  }

  el('host').onchange = changeTarget;
  el('form').oninput = invalidate;
  el('form').onsubmit = preview;
  el('modal').onkeydown = event => { if (event.key === 'Escape') close(); };
  el('copy').onclick = () => copyDisplayedText(el('code'));
  el('copy-check').onclick = () => copyDisplayedText(el('check'));
  el('copy-apply').onclick = () => copyDisplayedText(el('apply'));
  el('save').onclick = () => {
    if (!el('code').textContent) return;
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([el('code').textContent], { type: 'text/plain;charset=utf-8' }));
    a.download = 'fw_managed.nft';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  };
  return { open, close };
})();
