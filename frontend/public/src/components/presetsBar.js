import { createEl } from '../utils/dom.js';

export function renderPresetsBar(container, presets, onSelect) {
  container.innerHTML = '';
  for (const preset of presets) {
    const btn = createEl('button', 'preset-btn');
    btn.type = 'button';
    btn.append(document.createTextNode(preset.label));
    btn.append(createEl('span', 'preset-pill', preset.badge));
    btn.addEventListener('click', () => onSelect(preset));
    container.appendChild(btn);
  }
}
