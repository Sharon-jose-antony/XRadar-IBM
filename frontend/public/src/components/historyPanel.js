import { createEl } from '../utils/dom.js';

export function renderHistoryPanel(container, items) {
  container.innerHTML = '';
  if (!items.length) {
    container.appendChild(
      createEl('p', 'empty-note', 'No scans run yet. Pick a preset or paste a link above to begin.')
    );
    return;
  }

  for (const item of items) {
    const row = createEl('div', 'history-row');
    const left = createEl('span', '', `${item.target}${item.matchedBrand ? ` (${item.matchedBrand})` : ''}`);
    const right = createEl('strong', '', `${item.level} · ${item.score.toFixed(1)}/10`);
    row.append(left, right);
    container.appendChild(row);
  }
}
