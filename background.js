const IOC_PATTERNS = {
  sha256: /^[A-Fa-f0-9]{64}$/,
  md5: /^[A-Fa-f0-9]{32}$/,
  ipv4: /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/,
  domain: /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/
};

const cache = new Map();
const CACHE_TTL = 5 * 60 * 1000;

function detectIOCType(text) {
  const cleaned = text.trim().substring(0, 256);
  if (IOC_PATTERNS.sha256.test(cleaned)) return { type: 'hash', value: cleaned.toLowerCase() };
  if (IOC_PATTERNS.md5.test(cleaned)) return { type: 'hash', value: cleaned.toLowerCase() };
  if (IOC_PATTERNS.ipv4.test(cleaned)) return { type: 'ip', value: cleaned };
  if (IOC_PATTERNS.domain.test(cleaned)) return { type: 'domain', value: cleaned.toLowerCase() };
  return null;
}

function getCached(value) {
  const entry = cache.get(value);
  if (!entry) return null;
  if (Date.now() - entry.timestamp > CACHE_TTL) {
    cache.delete(value);
    return null;
  }
  return entry.result;
}

async function lookupVirusTotal(type, value, apiKey) {
  const endpoints = {
    ip: `https://www.virustotal.com/api/v3/ip_addresses/${value}`,
    domain: `https://www.virustotal.com/api/v3/domains/${value}`,
    hash: `https://www.virustotal.com/api/v3/files/${value}`
  };
  const url = endpoints[type];
  if (!url) return { error: `Unsupported IOC type: ${type}` };

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);

  try {
    const resp = await fetch(url, {
      headers: { 'x-apikey': apiKey },
      signal: controller.signal
    });
    clearTimeout(timeout);

    if (resp.status === 401) return { error: 'Invalid API key' };
    if (resp.status === 429) return { error: 'Rate limit exceeded (free tier: 4 req/min)' };
    if (!resp.ok) return { error: `HTTP ${resp.status}` };

    const json = await resp.json();
    const attrs = json.data?.attributes || {};
    const stats = attrs.last_analysis_stats || {};
    return {
      malicious: stats.malicious || 0,
      suspicious: stats.suspicious || 0,
      harmless: stats.harmless || 0,
      undetected: stats.undetected || 0,
      total_engines: (stats.malicious || 0) + (stats.suspicious || 0) + (stats.harmless || 0) + (stats.undetected || 0),
      reputation: attrs.reputation ?? 'N/A',
      country: attrs.country || 'N/A',
      as_owner: attrs.as_owner || 'N/A'
    };
  } catch (e) {
    clearTimeout(timeout);
    if (e.name === 'AbortError') return { error: 'Request timed out (15s)' };
    return { error: `Network error: ${e.message}` };
  }
}

async function lookupAbuseIPDB(value, apiKey) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);

  try {
    const resp = await fetch(
      `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(value)}&maxAgeInDays=90`,
      {
        headers: { 'Key': apiKey, 'Accept': 'application/json' },
        signal: controller.signal
      }
    );
    clearTimeout(timeout);

    if (resp.status === 401) return { error: 'Invalid API key' };
    if (resp.status === 429) return { error: 'Rate limit exceeded' };
    if (!resp.ok) return { error: `HTTP ${resp.status}` };

    const json = await resp.json();
    const data = json.data || {};
    return {
      abuse_confidence: data.abuseConfidenceScore ?? 0,
      country: data.countryCode || 'N/A',
      isp: data.isp || 'N/A',
      total_reports: data.totalReports ?? 0,
      is_whitelisted: data.isWhitelisted ?? false
    };
  } catch (e) {
    clearTimeout(timeout);
    if (e.name === 'AbortError') return { error: 'Request timed out (15s)' };
    return { error: `Network error: ${e.message}` };
  }
}

function computeVerdict(vtResult, abuseResult) {
  const vtMalicious = vtResult?.malicious || 0;
  const vtSuspicious = vtResult?.suspicious || 0;
  const abuseScore = abuseResult?.abuse_confidence || 0;

  if (vtMalicious >= 5 || abuseScore >= 50) return 'malicious';
  if (vtMalicious >= 1 || vtSuspicious >= 3 || abuseScore >= 25) return 'suspicious';
  return 'clean';
}

async function performLookup(tabId, ioc) {
  const cached = getCached(ioc.value);
  if (cached) {
    await sendToTab(tabId, { action: 'showResults', result: cached });
    return cached;
  }

  await sendToTab(tabId, { action: 'showLoading', ioc });

  const keys = await chrome.storage.sync.get(['vtApiKey', 'abuseApiKey']);
  if (!keys.vtApiKey) {
    await sendToTab(tabId, { action: 'showError', error: 'VirusTotal API key not configured. Right-click the extension icon and open Settings.' });
    return null;
  }

  const promises = [lookupVirusTotal(ioc.type, ioc.value, keys.vtApiKey)];
  if (ioc.type === 'ip' && keys.abuseApiKey) {
    promises.push(lookupAbuseIPDB(ioc.value, keys.abuseApiKey));
  } else {
    promises.push(Promise.resolve(null));
  }

  const [vtSettled, abuseSettled] = await Promise.allSettled(promises);
  const vtResult = vtSettled.status === 'fulfilled' ? vtSettled.value : { error: 'Lookup failed' };
  const abuseResult = abuseSettled.status === 'fulfilled' ? abuseSettled.value : null;

  const verdict = computeVerdict(
    vtResult.error ? null : vtResult,
    abuseResult?.error ? null : abuseResult
  );

  const result = {
    ioc: ioc.value,
    type: ioc.type,
    verdict,
    vt: vtResult,
    abuse: abuseResult,
    timestamp: Date.now()
  };

  cache.set(ioc.value, { result, timestamp: Date.now() });
  await sendToTab(tabId, { action: 'showResults', result });
  await saveToHistory(result);
  return result;
}

async function sendToTab(tabId, message) {
  if (!tabId || tabId < 0) return;
  try {
    await chrome.tabs.sendMessage(tabId, message);
  } catch {
    try {
      await chrome.scripting.executeScript({
        target: { tabId },
        files: ['content.js']
      });
      await chrome.tabs.sendMessage(tabId, message);
    } catch {
      // Tab is a chrome:// or other restricted page
    }
  }
}

async function saveToHistory(result) {
  const { maxHistory = 50 } = await chrome.storage.sync.get('maxHistory');
  const { history = [] } = await chrome.storage.local.get('history');
  history.unshift(result);
  if (history.length > maxHistory) history.length = maxHistory;
  await chrome.storage.local.set({ history });
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: 'lookup-ioc',
    title: 'Lookup IOC: "%s"',
    contexts: ['selection']
  });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== 'lookup-ioc') return;
  if (!tab?.id || tab.id < 0) return;
  const ioc = detectIOCType(info.selectionText || '');
  if (!ioc) {
    await sendToTab(tab.id, {
      action: 'showError',
      error: 'Could not identify IOC type. Select a valid IP address, domain, or hash (MD5/SHA-256).'
    });
    return;
  }
  await performLookup(tab.id, ioc);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === 'lookupFromPopup') {
    const ioc = detectIOCType(message.value || '');
    if (!ioc) {
      sendResponse({ error: 'Invalid IOC format' });
      return true;
    }
    chrome.tabs.query({ active: true, currentWindow: true }).then(async (tabs) => {
      if (tabs[0]) {
        const result = await performLookup(tabs[0].id, ioc);
        sendResponse(result || { error: 'Lookup failed' });
      } else {
        sendResponse({ error: 'No active tab' });
      }
    });
    return true;
  }
});
