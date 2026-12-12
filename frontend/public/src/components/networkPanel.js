import { createEl } from '../utils/dom.js';

export function renderNetworkPanel(container, data) {
  container.innerHTML = '';

  if (!data.network?.performed) {
    container.appendChild(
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
      createEl(
        'span',
        '',
        data.network.dns?.addresses?.length
          ? data.network.dns.addresses.join(', ')
          : data.network.dns?.dnsError || 'No A/AAAA record'
      )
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
    redirBox.appendChild(
      createEl(
        'strong',
        '',
        `Redirect Trace (${data.network.redirects.length} hop${data.network.redirects.length === 1 ? '' : 's'})`
      )
    );
    if (!data.network.redirects.length) {
      redirBox.appendChild(createEl('div', 'hop-row', 'No HTTP hops recorded.'));
    } else {
      for (const hop of data.network.redirects) {
        redirBox.appendChild(
          createEl('div', 'hop-row', `[${hop.status}] ${hop.url}${hop.note ? ` (${hop.note})` : ''}`)
        );
      }
    }

    container.append(dnsBox, tlsBox, rdapBox, redirBox);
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
    container.appendChild(sigBox);
  }
}
