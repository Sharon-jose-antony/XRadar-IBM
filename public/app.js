const presetsBar = document.getElementById('presets-bar');
const form = document.getElementById('analyze-form');
const urlInput = document.getElementById('url-input');
const messageInput = document.getElementById('message-input');
const liveLookupToggle = document.getElementById('live-lookup-toggle');
const clearBtn = document.getElementById('clear-btn');
const scanBtn = document.getElementById('scan-btn');
const errorBanner = document.getElementById('error-banner');
const resultsSection = document.getElementById('results-section');

const scoreRing = document.getElementById('score-ring');
const scoreValue = document.getElementById('score-value');
const verdictBadge = document.getElementById('verdict-badge');
const verdictTitle = document.getElementById('verdict-title');
const verdictAction = document.getElementById('verdict-action');
const metaBrand = document.getElementById('meta-brand');
const metaDomain = document.getElementById('meta-domain');
const metaAge = document.getElementById('meta-age');
const metaTls = document.getElementById('meta-tls');
const familyAlertText = document.getElementById('family-alert-text');
const copyAlertBtn = document.getElementById('copy-alert-btn');
const downloadReportBtn = document.getElementById('download-report-btn');
const findingsCount = document.getElementById('findings-count');
const findingsList = document.getElementById('findings-list');
const networkDetails = document.getElementById('network-details');
const historyList = document.getElementById('history-list');

let latestReport = null;

function createEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
}

async function loadPresets() {
  try {
    const res = await fetch('/api/presets');
    const data = await res.json();
    presetsBar.innerHTML = '';
    for (const preset of data.presets || []) {
      const btn = createEl('button', 'preset-btn');
      btn.type = 'button';
      btn.append(document.createTextNode(preset.label));
      btn.append(createEl('span', 'preset-pill', preset.badge));
      btn.addEventListener('click', () => {
        urlInput.value = preset.url;
        messageInput.value = preset.message;
        runScan();
      });
      presetsBar.appendChild(btn);
    }
  } catch {
    presetsBar.textContent = 'Presets unavailable.';
  }
}

async function refreshHistory() {
  try {
    const res = await fetch('/api/history');
    const data = await res.json();
    const items = data.history || [];
    historyList.innerHTML = '';
    if (!items.length) {
      historyList.appendChild(
        createEl('p', 'empty-note', 'No scans run yet. Pick a preset or paste a link above to begin.')
      );
      return;
    }
    for (const item of items) {
      const row = createEl('div', 'history-row');
      const left = createEl('span', '', `${item.target}${item.matchedBrand ? ` (${item.matchedBrand})` : ''}`);
      const right = createEl('strong', '', `${item.level} · ${item.score.toFixed(1)}/10`);
      row.append(left, right);
      historyList.appendChild(row);
    }
  } catch {
    // Non-critical history refresh
  }
}

function renderResults(data) {
  latestReport = data;
  resultsSection.classList.remove('hidden');

  const colorClass = data.verdict.color;
  scoreRing.className = `score-ring ${colorClass}`;
  scoreValue.textContent = data.score.toFixed(1);

  verdictBadge.className = `verdict-badge ${colorClass}`;
  verdictBadge.textContent = data.verdict.level;
  verdictTitle.textContent = data.verdict.label;
  verdictAction.textContent = data.verdict.action;

  metaBrand.textContent = data.summarySignals.matchedBrand || 'None detected';
  metaDomain.textContent = data.summarySignals.registrableDomain || 'N/A (Message only)';

  if (data.network?.rdap?.available) {
    metaAge.textContent = `${data.network.rdap.ageDays} days (${data.network.rdap.createdAt})`;
  } else if (!data.network?.performed) {
    metaAge.textContent = 'Skipped / Offline';
  } else {
    metaAge.textContent = data.network.rdap?.reason || 'Unavailable';
  }

  if (data.network?.tls?.available) {
    metaTls.textContent = data.network.tls.authorized
      ? `Valid (${data.network.tls.issuer})`
      : `Untrusted (${data.network.tls.issuer})`;
  } else if (!data.network?.performed) {
    metaTls.textContent = 'Skipped / Offline';
  } else {
    metaTls.textContent = data.network.tls?.reason || 'No TLS';
  }

  familyAlertText.textContent = data.familyAlertCard;

  findingsCount.textContent = `${data.findings.length} indicator${data.findings.length === 1 ? '' : 's'}`;
  findingsList.innerHTML = '';
  if (!data.findings.length) {
    findingsList.appendChild(createEl('p', 'empty-note', 'No phishing, spoofing, or social-engineering flags detected.'));
  } else {
    for (const f of data.findings) {
      const card = createEl('div', `finding-item ${f.severity}`);
      const top = createEl('div', 'finding-top');
      top.append(
        createEl('span', 'finding-cat', f.mitreRef ? `${f.category} · ${f.mitreRef}` : f.category),
        createEl('span', 'finding-pts', `+${f.points.toFixed(1)} pts`)
      );
      card.append(top, createEl('h4', '', f.title), createEl('p', '', f.detail));
      findingsList.appendChild(card);
    }
  }

  networkDetails.innerHTML = '';
  if (!data.network?.performed) {
    networkDetails.appendChild(
      createEl(
        'div',
        'net-box',
        data.network?.blockedReason || 'Live network probe skipped (message-only scan or live lookup disabled).'
      )
    );
  } else {
    const dnsBox = createEl('div', 'net-box');
    dnsBox.append(
      createEl('strong', '', 'DNS Resolution'),
      createEl('span', '', data.network.dns?.addresses?.length ? data.network.dns.addresses.join(', ') : data.network.dns?.dnsError || 'No A/AAAA record')
    );

    const tlsBox = createEl('div', 'net-box');
    const tlsSummary = data.network.tls?.available
      ? `${data.network.tls.authorized ? 'Trusted' : 'Untrusted'} · Issuer: ${data.network.tls.issuer} · CN: ${data.network.tls.subjectCN} · Valid until ${data.network.tls.validTo.slice(0, 10)}`
      : data.network.tls?.reason || 'No TLS certificate';
    tlsBox.append(createEl('strong', '', 'TLS Certificate'), createEl('span', '', tlsSummary));

    const rdapBox = createEl('div', 'net-box');
    const rdapSummary = data.network.rdap?.available
      ? `Registered ${data.network.rdap.createdAt} (${data.network.rdap.ageDays} days old)`
      : data.network.rdap?.reason || 'RDAP unavailable';
    rdapBox.append(createEl('strong', '', 'RDAP Domain Registration'), createEl('span', '', rdapSummary));

    const redirBox = createEl('div', 'net-box');
    redirBox.appendChild(createEl('strong', '', `Redirect Trace (${data.network.redirects.length} hop${data.network.redirects.length === 1 ? '' : 's'})`));
    if (!data.network.redirects.length) {
      redirBox.appendChild(createEl('div', 'hop-row', 'No HTTP hops recorded.'));
    } else {
      for (const hop of data.network.redirects) {
        redirBox.appendChild(createEl('div', 'hop-row', `[${hop.status}] ${hop.url}${hop.note ? ` (${hop.note})` : ''}`));
      }
    }
    networkDetails.append(dnsBox, tlsBox, rdapBox, redirBox);
  }

  if (data.summarySignals?.extractedUrls?.length || data.summarySignals?.phoneNumbers?.length) {
    const sigBox = createEl('div', 'net-box');
    const parts = [];
    if (data.summarySignals.extractedUrls?.length) {
      parts.push(`URLs: ${data.summarySignals.extractedUrls.join(', ')}`);
    }
    if (data.summarySignals.phoneNumbers?.length) {
      parts.push(`Phone numbers: ${data.summarySignals.phoneNumbers.join(', ')}`);
    }
    sigBox.append(createEl('strong', '', 'Extracted Message Signals'), createEl('span', '', parts.join(' | ')));
    networkDetails.appendChild(sigBox);
  }
}

async function runScan() {
  errorBanner.classList.add('hidden');
  scanBtn.disabled = true;
  scanBtn.textContent = 'Analyzing...';

  try {
    const res = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url: urlInput.value,
        message: messageInput.value,
        liveLookup: liveLookupToggle.checked,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || 'Analysis failed.');
    }
    renderResults(data);
    await refreshHistory();
  } catch (err) {
    errorBanner.textContent = err.message;
    errorBanner.classList.remove('hidden');
  } finally {
    scanBtn.disabled = false;
    scanBtn.textContent = 'Analyze Threat';
  }
}

form.addEventListener('submit', (e) => {
  e.preventDefault();
  runScan();
});

clearBtn.addEventListener('click', () => {
  urlInput.value = '';
  messageInput.value = '';
  errorBanner.classList.add('hidden');
  resultsSection.classList.add('hidden');
});

copyAlertBtn.addEventListener('click', async () => {
  if (!latestReport) return;
  await navigator.clipboard.writeText(latestReport.familyAlertCard);
  const orig = copyAlertBtn.textContent;
  copyAlertBtn.textContent = 'Copied!';
  setTimeout(() => {
    copyAlertBtn.textContent = orig;
  }, 1500);
});

downloadReportBtn.addEventListener('click', () => {
  if (!latestReport) return;
  const blob = new Blob([JSON.stringify(latestReport, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `x-radar-report-${Date.now()}.json`;
  a.click();
  URL.revokeObjectURL(url);
});

loadPresets();
refreshHistory();
