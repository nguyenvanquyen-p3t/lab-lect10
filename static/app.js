const $ = id => document.getElementById(id);
const members = Array.from({length: 8}, (_, i) => `C${i + 1}`);
let state;
let busy = false;

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}
function svg(tag, attributes, text) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  Object.entries(attributes).forEach(([key, value]) => node.setAttribute(key, value));
  if (text !== undefined) node.textContent = text;
  return node;
}
for (const id of ['member', 'sender', 'verify-member']) {
  $(id).replaceChildren(...members.map(cid => { const option = element('option', '', cid); option.value = cid; return option; }));
}
$('member').value = 'C3';
$('verify-member').value = 'C3';

function renderTree() {
  const tree = state.server.tree;
  const selected = state.server.members.find(member => member.id === $('member').value);
  const changed = tree.last_rekey?.rotated ?? [];
  const positions = tree.nodes.map(node => {
    const depth = Math.floor(Math.log2(node.id + 1));
    return {x: ((node.id - (2 ** depth - 1)) + .5) * 760 / (2 ** depth), y: 25 + 44 * depth};
  });
  const nodes = [];
  tree.nodes.forEach(node => {
    const p = positions[node.id];
    if (node.id) {
      const parent = positions[Math.floor((node.id - 1) / 2)];
      nodes.push(svg('line', {x1: parent.x, y1: parent.y + 12, x2: p.x, y2: p.y - 12, class: 'edge'}));
    }
  });
  tree.nodes.forEach(node => {
    const p = positions[node.id];
    const group = svg('g', {class: `key-node${node.occupied ? '' : ' empty'}${changed.includes(node.id) ? ' changed' : ''}${selected.path.includes(node.id) ? ' on-path' : ''}${node.member ? ' leaf' : ''}`});
    group.append(svg('title', {}, `K${node.id} v${node.version} · SHA-256 ${node.fingerprint}`),
      svg('rect', {x: p.x - 32, y: p.y - 13, width: 64, height: 26, rx: 6}),
      svg('text', {x: p.x, y: p.y + 4}, `K${node.id} v${node.version}`));
    if (node.member) {
      group.append(svg('text', {x: p.x, y: p.y + 29, class: 'member-label'}, `${node.member}${node.occupied ? '' : ' (ngoài)'}`));
      group.addEventListener('click', () => { $('member').value = node.member; render(state); });
    }
    nodes.push(group);
  });
  $('tree').replaceChildren(...nodes);
  $('group-status').textContent = `${tree.active.length}/8 trong nhóm · h=3 · K0 v${tree.root_version}`;
  $('root-fingerprint').textContent = `Dấu vân tay K0: ${tree.root_fingerprint}`;
  $('rekey-summary').textContent = tree.last_rekey ? `${tree.last_rekey.reason} ${tree.last_rekey.member}: ${tree.last_rekey.block_count} block ≤ ${tree.last_rekey.bound}` : 'Màu vàng: KEK vừa đổi. Bấm vào lá để chọn client.';
}

function renderResult() {
  const result = state.last_result;
  let title = 'Sẵn sàng', detail = 'C3 ban đầu ở ngoài nhóm. Bấm Chạy ví dụ để xem cả Join và Leave.', kind = 'neutral';
  if (result?.operation === 'PUBLISH') {
    const decision = result.decision;
    title = result.allowed ? `ALLOW · Đã gửi M${result.message_id} bằng K0 v${result.root_version}` : 'DENY · Không mã hóa hoặc gửi bản tin';
    const checks = decision.checks;
    detail = `${decision.subject} (${decision.role}) · ${decision.action} · ${decision.time} | Thành viên ${checks.membership ? '✓' : '✗'} · Role ${checks.subject_role ? '✓' : '✗'} · Action ${checks.action ? '✓' : '✗'} · Time ${checks.time ? '✓' : '✗'}`;
    kind = result.allowed ? 'success' : 'denied';
  } else if (result?.operation === 'JOIN' || result?.operation === 'LEAVE') {
    title = `${result.operation} ${result.member} · Đã thay khóa trên đường tới root`;
    detail = `${result.block_count} block mã hóa, giới hạn ${result.bound}. Client còn quyền tự cập nhật KEK qua TCP.`;
    kind = 'success';
  } else if (result?.operation === 'VERIFY') {
    title = `${result.member} ${result.success ? 'GIẢI MÃ ĐƯỢC' : 'KHÔNG GIẢI MÃ ĐƯỢC'} M${result.message_id}`;
    detail = result.reason;
    kind = result.success ? 'success' : 'blocked';
  } else if (result?.operation === 'DEMO') {
    title = result.passed ? 'ĐẠT · Cả hai kiểm chứng Join / Leave' : 'Chưa đạt kiểm chứng';
    detail = `Join: ${result.join_blocks} block. Leave: ${result.leave_blocks} ≤ ${result.leave_bound} block. Xem tab Kiểm chứng.`;
    kind = result.passed ? 'success' : 'denied';
  }
  $('result').className = `result ${kind}`;
  $('result').replaceChildren(element('strong', '', title), element('span', '', detail));
}

function renderLogs() {
  if (!state) return;
  const filter = $('log-filter').value;
  const events = state.events.filter(event => filter === 'all' ||
    (filter === 'rekey' && /JOIN|LEAVE|REKEY|BOOTSTRAP/.test(event.text)) ||
    (filter === 'abac' && /ABAC|MULTICAST/.test(event.text)) ||
    (filter === 'decrypt' && /DECRYPT|VERIFY/.test(event.text)));
  const previousScroll = $('trace').scrollTop;
  $('trace').replaceChildren(...events.map(event => {
    const row = element('li');
    row.append(element('span', 'stamp', `${event.time.toFixed(3)}s`), element('span', 'source', `[${event.source}] `),
      element('span', /DENY|CANNOT/.test(event.text) ? 'warning' : '', event.text));
    return row;
  }));
  $('trace').scrollTop = $('auto-scroll').checked ? $('trace').scrollHeight : previousScroll;
}

function renderDetails() {
  $('client-keys').replaceChildren(...state.clients.map(client => {
    const row = element('tr');
    const identity = element('td', '', client.id);
    identity.append(element('small', '', `PID ${client.pid}`));
    const status = element('td', '', client.active ? 'Trong nhóm' : 'Ngoài nhóm');
    const keys = element('td', '', client.keys.map(key => `K${key.node} v${key.version}`).join(' → ') || 'Chưa có khóa');
    const root = client.keys.find(key => key.node === 0);
    keys.append(element('small', root && root.fingerprint !== state.server.tree.root_fingerprint ? 'old-key' : '', root ? `Root #${root.fingerprint}` : ''));
    const last = client.received.at(-1);
    const received = element('td', '', last ? `M${last.message_id}: ${last.success ? 'Đọc được' : 'Không đọc được'}` : '—');
    row.append(identity, status, keys, received);
    return row;
  }));
  $('server-info').textContent = `Key Server PID ${state.server.pid} · TCP ${state.server.address} · 8 client process độc lập, có TCP listener.`;
  $('rekey-json').textContent = state.server.tree.last_rekey ? JSON.stringify(state.server.tree.last_rekey, null, 2) : 'Chưa có rekey.';
  $('checks').replaceChildren(...state.verifications.map(check => {
    const row = element('div', 'check-row');
    row.append(element('strong', '', `${check.member} / M${check.message_id}: ${check.success ? 'Giải mã được' : 'Không giải mã được'}`),
      element('span', '', check.label), element('span', '', `Root đang giữ v${check.root_version ?? '—'}; bản tin dùng root v${check.message_root_version}. ${check.reason}`));
    return row;
  }));
  if (!state.verifications.length) $('checks').append(element('p', 'muted', 'Chưa kiểm chứng. Bấm Chạy ví dụ hoặc chọn client và bản tin bên trái.'));
}

function render(next) {
  state = next;
  const member = state.server.members.find(member => member.id === $('member').value);
  const local = state.clients.find(client => client.id === member.id);
  $('member-info').textContent = `${member.id}: ${member.role} · ${member.active ? 'Trong nhóm' : 'Ngoài nhóm'} · ${local.keys.length} khóa đang giữ`;
  $('member-path').textContent = `Đường đi: ${member.path.map(node => `K${node}`).join(' → ')}`;
  $('join').disabled = busy || member.active;
  $('leave').disabled = busy || !member.active;
  ['publish', 'demo', 'reset'].forEach(id => { $(id).disabled = busy; });
  const sender = state.server.members.find(member => member.id === $('sender').value);
  $('policy-note').textContent = `${sender.id}: ${sender.role}. Cần Publisher · multicast · 08:00–18:00.`;
  const previous = $('message-id').value;
  $('message-id').replaceChildren(...state.server.messages.map(message => {
    const option = element('option', '', `M${message.id} · K0 v${message.root_version}`);
    option.value = message.id;
    return option;
  }));
  if (state.server.messages.some(message => String(message.id) === previous)) $('message-id').value = previous;
  else if (state.server.messages.length) $('message-id').value = state.server.messages.at(-1).id;
  else $('message-id').append(element('option', '', 'Chưa có'));
  $('verify').disabled = busy || !state.server.messages.length;
  renderTree(); renderResult(); renderLogs(); renderDetails();
}

async function action(payload) {
  if (busy) return;
  busy = true;
  if (state) render(state);
  $('notice').className = '';
  $('notice').textContent = payload.action === 'demo' || payload.action === 'reset' ? 'Đang khởi tạo các tiến trình và chạy giao thức…' : 'Đang thực hiện…';
  try {
    const response = await fetch('/api/action', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)});
    const data = await response.json();
    if (!response.ok) throw new Error(data.message);
    if (payload.action === 'reset' || payload.action === 'demo') {
      $('member').value = payload.action === 'demo' ? 'C7' : 'C3';
      $('verify-member').value = payload.action === 'demo' ? 'C7' : 'C3';
      $('message-id').value = '';
      $('sender').value = 'C1'; $('time').value = '09:00'; $('policy-action').value = 'multicast';
    }
    render(data.state);
    $('notice').textContent = data.message;
  } catch (error) {
    $('notice').textContent = error.message;
    $('notice').className = 'error';
  } finally {
    busy = false;
    if (state) render(state);
  }
}
$('join').addEventListener('click', () => action({action: 'join', member: $('member').value}));
$('leave').addEventListener('click', () => action({action: 'leave', member: $('member').value}));
['member', 'sender'].forEach(id => $(id).addEventListener('change', () => { if (state) render(state); }));
$('publish-form').addEventListener('submit', event => {
  event.preventDefault();
  action({action: 'publish', sender: $('sender').value, text: $('text').value, time: $('time').value, policy_action: $('policy-action').value});
});
$('verify').addEventListener('click', () => action({action: 'verify', member: $('verify-member').value, message_id: Number($('message-id').value)}));
$('demo').addEventListener('click', () => action({action: 'demo'}));
$('reset').addEventListener('click', () => action({action: 'reset'}));
$('log-filter').addEventListener('change', renderLogs);
document.querySelectorAll('.tab').forEach(tab => tab.addEventListener('click', () => {
  document.querySelectorAll('.tab').forEach(button => {
    const active = tab === button;
    button.classList.toggle('active', active);
    button.setAttribute('aria-selected', String(active));
    $(`${button.dataset.tab}-panel`).hidden = !active;
  });
  renderLogs();
}));
async function refresh() {
  if (busy) return;
  try {
    const response = await fetch('/api/state');
    if (!response.ok) throw new Error('Không đọc được trạng thái server.');
    const next = await response.json();
    if (!busy) render(next);
    if ($('notice').textContent.startsWith('Đang kết nối')) $('notice').textContent = 'Sẵn sàng. C3 đang ở ngoài nhóm; có thể Join hoặc Chạy ví dụ.';
  } catch (error) {
    $('notice').textContent = `${error.message} Kiểm tra python server.py đang chạy.`;
    $('notice').className = 'error';
  }
}
refresh();
setInterval(refresh, 1500);
