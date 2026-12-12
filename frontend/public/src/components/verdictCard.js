export function renderVerdictCard(elements, data) {
  const colorClass = data.verdict.color;
  elements.scoreRing.className = `score-ring ${colorClass}`;
  elements.scoreValue.textContent = data.score.toFixed(1);

  elements.verdictBadge.className = `verdict-badge ${colorClass}`;
  elements.verdictBadge.textContent = data.verdict.level;
  elements.verdictTitle.textContent = data.verdict.label;
  elements.verdictAction.textContent = data.verdict.action;

  elements.metaBrand.textContent = data.summarySignals.matchedBrand || 'None detected';
  elements.metaDomain.textContent = data.summarySignals.registrableDomain || 'N/A (Message only)';

  if (data.network?.rdap?.available) {
    elements.metaAge.textContent = `${data.network.rdap.ageDays} days (${data.network.rdap.createdAt})`;
  } else if (!data.network?.performed) {
    elements.metaAge.textContent = 'Skipped / Offline';
  } else {
    elements.metaAge.textContent = data.network.rdap?.reason || 'Unavailable';
  }

  if (data.network?.tls?.available) {
    elements.metaTls.textContent = data.network.tls.authorized
      ? `Valid (${data.network.tls.issuer})`
      : `Untrusted (${data.network.tls.issuer})`;
  } else if (!data.network?.performed) {
    elements.metaTls.textContent = 'Skipped / Offline';
  } else {
    elements.metaTls.textContent = data.network.tls?.reason || 'No TLS';
  }
}
