import { analyzeThreat, fetchHistory, fetchPresets } from './api/threatApi.js';
import { renderFamilyAlertCard } from './components/familyAlertCard.js';
import { renderFindingsPanel } from './components/findingsPanel.js';
import { renderHistoryPanel } from './components/historyPanel.js';
import { renderNetworkPanel } from './components/networkPanel.js';
import { renderPresetsBar } from './components/presetsBar.js';
import { renderVerdictCard } from './components/verdictCard.js';
import { appState } from './state/store.js';
import { setHidden } from './utils/dom.js';

const dom = {
  presetsBar: document.getElementById('presets-bar'),
  form: document.getElementById('analyze-form'),
  urlInput: document.getElementById('url-input'),
  messageInput: document.getElementById('message-input'),
  liveLookupToggle: document.getElementById('live-lookup-toggle'),
  clearBtn: document.getElementById('clear-btn'),
  scanBtn: document.getElementById('scan-btn'),
  errorBanner: document.getElementById('error-banner'),
  resultsSection: document.getElementById('results-section'),
  verdict: {
    scoreRing: document.getElementById('score-ring'),
    scoreValue: document.getElementById('score-value'),
    verdictBadge: document.getElementById('verdict-badge'),
    verdictTitle: document.getElementById('verdict-title'),
    verdictAction: document.getElementById('verdict-action'),
    metaBrand: document.getElementById('meta-brand'),
    metaDomain: document.getElementById('meta-domain'),
    metaAge: document.getElementById('meta-age'),
    metaTls: document.getElementById('meta-tls'),
  },
  familyAlertText: document.getElementById('family-alert-text'),
  copyAlertBtn: document.getElementById('copy-alert-btn'),
  downloadReportBtn: document.getElementById('download-report-btn'),
  findings: {
    countEl: document.getElementById('findings-count'),
    listEl: document.getElementById('findings-list'),
  },
  networkDetails: document.getElementById('network-details'),
  historyList: document.getElementById('history-list'),
};

function renderReport(data) {
  appState.latestReport = data;
  setHidden(dom.resultsSection, false);
  renderVerdictCard(dom.verdict, data);
  renderFamilyAlertCard(dom.familyAlertText, data.familyAlertCard);
  renderFindingsPanel(dom.findings, data.findings);
  renderNetworkPanel(dom.networkDetails, data);
}

async function refreshHistory() {
  try {
    const items = await fetchHistory();
    renderHistoryPanel(dom.historyList, items);
  } catch {
    // Non-critical history refresh
  }
}

async function runScan() {
  if (appState.isScanning) return;
  setHidden(dom.errorBanner, true);
  appState.isScanning = true;
  dom.scanBtn.disabled = true;
  dom.scanBtn.textContent = 'Analyzing...';

  try {
    const data = await analyzeThreat({
      url: dom.urlInput.value,
      message: dom.messageInput.value,
      liveLookup: dom.liveLookupToggle.checked,
    });
    renderReport(data);
    await refreshHistory();
  } catch (err) {
    dom.errorBanner.textContent = err.message;
    setHidden(dom.errorBanner, false);
  } finally {
    appState.isScanning = false;
    dom.scanBtn.disabled = false;
    dom.scanBtn.textContent = 'Analyze Threat';
  }
}

async function loadPresets() {
  try {
    const presets = await fetchPresets();
    renderPresetsBar(dom.presetsBar, presets, (preset) => {
      dom.urlInput.value = preset.url;
      dom.messageInput.value = preset.message;
      runScan();
    });
  } catch {
    dom.presetsBar.textContent = 'Presets unavailable.';
  }
}

dom.form.addEventListener('submit', (e) => {
  e.preventDefault();
  runScan();
});

dom.clearBtn.addEventListener('click', () => {
  dom.urlInput.value = '';
  dom.messageInput.value = '';
  appState.latestReport = null;
  setHidden(dom.errorBanner, true);
  setHidden(dom.resultsSection, true);
});

dom.copyAlertBtn.addEventListener('click', async () => {
  if (!appState.latestReport) return;
  await navigator.clipboard.writeText(appState.latestReport.familyAlertCard);
  const orig = dom.copyAlertBtn.textContent;
  dom.copyAlertBtn.textContent = 'Copied!';
  setTimeout(() => {
    dom.copyAlertBtn.textContent = orig;
  }, 1500);
});

dom.downloadReportBtn.addEventListener('click', () => {
  if (!appState.latestReport) return;
  const blob = new Blob([JSON.stringify(appState.latestReport, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `x-radar-report-${Date.now()}.json`;
  a.click();
  URL.revokeObjectURL(url);
});

loadPresets();
refreshHistory();
