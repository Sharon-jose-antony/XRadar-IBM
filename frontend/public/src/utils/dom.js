/**
 * Lightweight DOM construction helpers.
 */
export function createEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
}

export function setHidden(el, hidden) {
  el.classList.toggle('hidden', Boolean(hidden));
}
