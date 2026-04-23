document.addEventListener('DOMContentLoaded', async () => {
  const keys = await chrome.storage.sync.get(['vtApiKey', 'abuseApiKey']);
  document.getElementById('vt-dot').className = `dot ${keys.vtApiKey ? 'dot-ok' : 'dot-err'}`;
  document.getElementById('abuse-dot').className = `dot ${keys.abuseApiKey ? 'dot-ok' : 'dot-err'}`;
  loadHistory();
});

async function loadHistory() {
  const { history = [] } = await chrome.storage.local.get('history');
  const list = document.getElementById('history-list');
  list.innerHTML = '';

  if (history.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'empty';
    empty.textContent = 'No lookups yet. Select text on any page and right-click to look up an IOC.';
    list.appendChild(empty);
    return;
  }

  for (const entry of history) {
    const item = document.createElement('div');
    item.className = 'history-item';

    const iocSpan = document.createElement('span');
    iocSpan.className = 'history-ioc';
    iocSpan.textContent = entry.ioc;

    const meta = document.createElement('div');
    meta.className = 'history-meta';

    const typeBadge = document.createElement('span');
    typeBadge.className = 'badge badge-type';
    typeBadge.textContent = entry.type;
    meta.appendChild(typeBadge);

    const verdictBadge = document.createElement('span');
    verdictBadge.className = `badge badge-${entry.verdict || 'clean'}`;
    verdictBadge.textContent = entry.verdict || 'clean';
    meta.appendChild(verdictBadge);

    const time = document.createElement('span');
    time.className = 'history-time';
    time.textContent = formatTime(entry.timestamp);
    meta.appendChild(time);

    item.appendChild(iocSpan);
    item.appendChild(meta);

    item.addEventListener('click', () => {
      document.getElementById('ioc-input').value = entry.ioc;
    });

    list.appendChild(item);
  }
}

function formatTime(ts) {
  if (!ts) return '';
  const d = new Date(ts);
  const now = new Date();
  if (d.toDateString() === now.toDateString()) {
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }
  return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
}

document.getElementById('lookup-btn').addEventListener('click', async () => {
  const input = document.getElementById('ioc-input');
  const value = input.value.trim();
  if (!value) return;

  const btn = document.getElementById('lookup-btn');
  btn.disabled = true;
  btn.textContent = '...';

  chrome.runtime.sendMessage({ action: 'lookupFromPopup', value }, () => {
    btn.disabled = false;
    btn.textContent = 'Lookup';
    setTimeout(loadHistory, 1000);
  });
});

document.getElementById('ioc-input').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') document.getElementById('lookup-btn').click();
});

document.getElementById('open-settings').addEventListener('click', () => {
  chrome.runtime.openOptionsPage();
});

document.getElementById('clear-history').addEventListener('click', async () => {
  await chrome.storage.local.set({ history: [] });
  loadHistory();
});
