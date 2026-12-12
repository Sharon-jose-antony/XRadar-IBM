import { createEl } from '../utils/dom.js';

export function renderFindingsPanel({ countEl, listEl }, findings) {
  countEl.textContent = `${findings.length} indicator${findings.length === 1 ? '' : 's'}`;
  listEl.innerHTML = '';

  if (!findings.length) {
    listEl.appendChild(
      createEl('p', 'empty-note', 'No phishing, spoofing, or social-engineering flags detected.')
    );
    return;
  }

  for (const finding of findings) {
    const card = createEl('div', `finding-item ${finding.severity}`);
    const top = createEl('div', 'finding-top');
    top.append(
      createEl('span', 'finding-cat', finding.mitreRef ? `${finding.category} · ${finding.mitreRef}` : finding.category),
      createEl('span', 'finding-pts', `+${finding.points.toFixed(1)} pts`)
    );
    card.append(top, createEl('h4', '', finding.title), createEl('p', '', finding.detail));
    listEl.appendChild(card);
  }
}
