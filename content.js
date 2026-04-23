let overlayHost = null;

function getOverlayStyles() {
  return `
    :host {
      all: initial;
      position: fixed;
      z-index: 2147483647;
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, monospace;
      font-size: 13px;
      color: #e0e0e0;
    }
    .overlay {
      position: fixed;
      top: 20px;
      right: 20px;
      width: 400px;
      max-height: 500px;
      overflow-y: auto;
      background: #1e1e2e;
      border: 1px solid #3a3a4e;
      border-radius: 8px;
      box-shadow: 0 8px 32px rgba(0,0,0,0.5);
      animation: fadeIn 0.15s ease-out;
    }
    @keyframes fadeIn {
      from { opacity: 0; transform: translateY(-8px); }
      to { opacity: 1; transform: translateY(0); }
    }
    .header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 12px 16px;
      border-bottom: 1px solid #3a3a4e;
    }
    .header-title {
      font-weight: 600;
      font-size: 14px;
      color: #fff;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
      max-width: 300px;
    }
    .close-btn {
      background: none;
      border: none;
      color: #888;
      font-size: 18px;
      cursor: pointer;
      padding: 0 4px;
      line-height: 1;
    }
    .close-btn:hover { color: #fff; }
    .verdict-bar {
      padding: 8px 16px;
      font-weight: 700;
      font-size: 13px;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      text-align: center;
    }
    .verdict-malicious { background: #dc3545; color: #fff; }
    .verdict-suspicious { background: #ffc107; color: #1e1e2e; }
    .verdict-clean { background: #28a745; color: #fff; }
    .verdict-unknown { background: #6c757d; color: #fff; }
    .section {
      padding: 12px 16px;
      border-bottom: 1px solid #3a3a4e;
    }
    .section:last-child { border-bottom: none; }
    .section-title {
      font-weight: 600;
      font-size: 12px;
      text-transform: uppercase;
      color: #888;
      margin-bottom: 8px;
      letter-spacing: 0.5px;
    }
    .grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 6px 12px;
    }
    .label {
      color: #888;
      font-size: 12px;
    }
    .value {
      color: #e0e0e0;
      font-size: 12px;
      text-align: right;
      word-break: break-all;
    }
    .value-bad { color: #dc3545; font-weight: 600; }
    .value-warn { color: #ffc107; font-weight: 600; }
    .value-good { color: #28a745; }
    .detection-bar {
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .bar-track {
      flex: 1;
      height: 6px;
      background: #3a3a4e;
      border-radius: 3px;
      overflow: hidden;
    }
    .bar-fill {
      height: 100%;
      border-radius: 3px;
      transition: width 0.3s;
    }
    .error-msg {
      padding: 16px;
      color: #dc3545;
      text-align: center;
    }
    .loading {
      padding: 24px;
      text-align: center;
      color: #888;
    }
    .spinner {
      display: inline-block;
      width: 24px;
      height: 24px;
      border: 3px solid #3a3a4e;
      border-top-color: #7c7cff;
      border-radius: 50%;
      animation: spin 0.8s linear infinite;
      margin-bottom: 8px;
    }
    @keyframes spin { to { transform: rotate(360deg); } }
    .footer {
      padding: 8px 16px;
      display: flex;
      gap: 12px;
      justify-content: center;
    }
    .footer a {
      color: #7c7cff;
      text-decoration: none;
      font-size: 12px;
    }
    .footer a:hover { text-decoration: underline; }
    .type-badge {
      display: inline-block;
      padding: 2px 6px;
      border-radius: 3px;
      font-size: 11px;
      font-weight: 600;
      background: #3a3a4e;
      color: #aaa;
      margin-left: 8px;
      text-transform: uppercase;
    }
  `;
}

function removeOverlay() {
  if (overlayHost) {
    overlayHost.remove();
    overlayHost = null;
  }
}

function createOverlayHost() {
  removeOverlay();
  overlayHost = document.createElement('div');
  overlayHost.id = 'ioc-highlighter-host';
  const shadow = overlayHost.attachShadow({ mode: 'closed' });
  const style = document.createElement('style');
  style.textContent = getOverlayStyles();
  shadow.appendChild(style);
  document.body.appendChild(overlayHost);
  return shadow;
}

function el(tag, attrs, children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'textContent') node.textContent = v;
      else if (k === 'className') node.className = v;
      else if (k.startsWith('on')) node.addEventListener(k.slice(2).toLowerCase(), v);
      else node.setAttribute(k, v);
    }
  }
  if (children) {
    const flat = (Array.isArray(children) ? children : [children]).flat(Infinity);
    for (const child of flat) {
      if (typeof child === 'string') node.appendChild(document.createTextNode(child));
      else if (child) node.appendChild(child);
    }
  }
  return node;
}

function showLoading(ioc) {
  const shadow = createOverlayHost();
  const overlay = el('div', { className: 'overlay' }, [
    el('div', { className: 'header' }, [
      el('span', { className: 'header-title', textContent: ioc.value }),
      el('button', { className: 'close-btn', textContent: '×', onClick: removeOverlay })
    ]),
    el('div', { className: 'loading' }, [
      el('div', { className: 'spinner' }),
      el('div', { textContent: 'Looking up IOC...' })
    ])
  ]);
  shadow.appendChild(overlay);
  setupDismiss(shadow);
}

function showError(error) {
  const shadow = createOverlayHost();
  const overlay = el('div', { className: 'overlay' }, [
    el('div', { className: 'header' }, [
      el('span', { className: 'header-title', textContent: 'IOC Highlighter' }),
      el('button', { className: 'close-btn', textContent: '×', onClick: removeOverlay })
    ]),
    el('div', { className: 'error-msg', textContent: error })
  ]);
  shadow.appendChild(overlay);
  setupDismiss(shadow);
}

function showResults(result) {
  const shadow = createOverlayHost();
  const verdictClass = `verdict-${result.verdict || 'unknown'}`;
  const verdictLabel = (result.verdict || 'unknown').toUpperCase();

  const sections = [];

  sections.push(el('div', { className: 'header' }, [
    el('span', { className: 'header-title' }, [
      document.createTextNode(result.ioc),
      el('span', { className: 'type-badge', textContent: result.type })
    ]),
    el('button', { className: 'close-btn', textContent: '×', onClick: removeOverlay })
  ]));

  sections.push(el('div', { className: `verdict-bar ${verdictClass}`, textContent: verdictLabel }));

  if (result.vt) {
    sections.push(buildVTSection(result.vt, result.type));
  }

  if (result.abuse) {
    sections.push(buildAbuseSection(result.abuse));
  } else if (result.type !== 'ip') {
    sections.push(el('div', { className: 'section' }, [
      el('div', { className: 'section-title', textContent: 'AbuseIPDB' }),
      el('div', { className: 'label', textContent: 'IP lookups only' })
    ]));
  }

  sections.push(buildFooter(result));

  const overlay = el('div', { className: 'overlay' }, sections);
  shadow.appendChild(overlay);
  setupDismiss(shadow);

  chrome.storage.sync.get('autoClose').then(({ autoClose = true }) => {
    if (autoClose) setTimeout(removeOverlay, 30000);
  });
}

function buildVTSection(vt, type) {
  if (vt.error) {
    return el('div', { className: 'section' }, [
      el('div', { className: 'section-title', textContent: 'VirusTotal' }),
      el('div', { className: 'error-msg', textContent: vt.error })
    ]);
  }

  const malRatio = vt.total_engines ? vt.malicious / vt.total_engines : 0;
  const barColor = malRatio > 0.1 ? '#dc3545' : malRatio > 0 ? '#ffc107' : '#28a745';

  const rows = [
    gridRow('Detections', `${vt.malicious}/${vt.total_engines}`, vt.malicious > 0 ? 'value-bad' : 'value-good'),
    el('div', { className: 'detection-bar', style: 'grid-column: 1 / -1' }, [
      el('div', { className: 'bar-track' }, [
        el('div', { className: 'bar-fill', style: `width: ${malRatio * 100}%; background: ${barColor}` })
      ])
    ]),
    gridRow('Suspicious', String(vt.suspicious), vt.suspicious > 0 ? 'value-warn' : ''),
    gridRow('Harmless', String(vt.harmless)),
    gridRow('Reputation', String(vt.reputation))
  ];

  if (type === 'ip') {
    rows.push(gridRow('Country', vt.country));
    rows.push(gridRow('AS Owner', vt.as_owner));
  }

  return el('div', { className: 'section' }, [
    el('div', { className: 'section-title', textContent: 'VirusTotal' }),
    el('div', { className: 'grid' }, rows)
  ]);
}

function buildAbuseSection(abuse) {
  if (abuse.error) {
    return el('div', { className: 'section' }, [
      el('div', { className: 'section-title', textContent: 'AbuseIPDB' }),
      el('div', { className: 'error-msg', textContent: abuse.error })
    ]);
  }

  const scoreClass = abuse.abuse_confidence >= 50 ? 'value-bad' : abuse.abuse_confidence >= 25 ? 'value-warn' : 'value-good';

  return el('div', { className: 'section' }, [
    el('div', { className: 'section-title', textContent: 'AbuseIPDB' }),
    el('div', { className: 'grid' }, [
      gridRow('Confidence', `${abuse.abuse_confidence}%`, scoreClass),
      gridRow('Reports', String(abuse.total_reports), abuse.total_reports > 0 ? 'value-warn' : ''),
      gridRow('Country', abuse.country),
      gridRow('ISP', abuse.isp),
      gridRow('Whitelisted', abuse.is_whitelisted ? 'Yes' : 'No')
    ])
  ]);
}

function buildFooter(result) {
  const links = [];
  if (result.type === 'ip') {
    links.push(el('a', { href: `https://www.virustotal.com/gui/ip-address/${result.ioc}`, target: '_blank', textContent: 'View on VT' }));
    links.push(el('a', { href: `https://www.abuseipdb.com/check/${result.ioc}`, target: '_blank', textContent: 'View on AbuseIPDB' }));
  } else if (result.type === 'domain') {
    links.push(el('a', { href: `https://www.virustotal.com/gui/domain/${result.ioc}`, target: '_blank', textContent: 'View on VT' }));
  } else {
    links.push(el('a', { href: `https://www.virustotal.com/gui/file/${result.ioc}`, target: '_blank', textContent: 'View on VT' }));
  }
  return el('div', { className: 'footer' }, links);
}

function gridRow(label, value, valueClass) {
  return [
    el('span', { className: 'label', textContent: label }),
    el('span', { className: `value ${valueClass || ''}`, textContent: value })
  ];
}

function setupDismiss(shadow) {
  const keyHandler = (e) => {
    if (e.key === 'Escape') {
      removeOverlay();
      document.removeEventListener('keydown', keyHandler);
    }
  };
  document.addEventListener('keydown', keyHandler);

  setTimeout(() => {
    const clickHandler = (e) => {
      if (overlayHost && !overlayHost.contains(e.target)) {
        removeOverlay();
        document.removeEventListener('click', clickHandler);
      }
    };
    document.addEventListener('click', clickHandler);
  }, 100);
}

chrome.runtime.onMessage.addListener((message) => {
  if (message.action === 'showLoading') showLoading(message.ioc);
  else if (message.action === 'showResults') showResults(message.result);
  else if (message.action === 'showError') showError(message.error);
});
