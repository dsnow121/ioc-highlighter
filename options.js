document.addEventListener('DOMContentLoaded', async () => {
  const keys = await chrome.storage.sync.get(['vtApiKey', 'abuseApiKey', 'autoClose', 'maxHistory']);
  document.getElementById('vt-key').value = keys.vtApiKey || '';
  document.getElementById('abuse-key').value = keys.abuseApiKey || '';
  document.getElementById('auto-close').checked = keys.autoClose !== false;
  document.getElementById('max-history').value = keys.maxHistory || 50;
});

document.getElementById('save-btn').addEventListener('click', async () => {
  const settings = {
    vtApiKey: document.getElementById('vt-key').value.trim(),
    abuseApiKey: document.getElementById('abuse-key').value.trim(),
    autoClose: document.getElementById('auto-close').checked,
    maxHistory: parseInt(document.getElementById('max-history').value, 10) || 50
  };
  await chrome.storage.sync.set(settings);
  const status = document.getElementById('status');
  status.classList.add('show');
  setTimeout(() => status.classList.remove('show'), 2000);
});
