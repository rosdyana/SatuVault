// SatuVault one-time share, recipient side. The key comes from the #fragment and is checked before anything is
// sent: a link without a valid key is refused and the share is not used up. Only a click on Reveal opens it,
// so link scanners that fetch URLs don't consume it.
(() => {
  'use strict';

  const meta = (name) => document.querySelector(`meta[name="${name}"]`)?.content ?? '';
  const base = meta('base');
  const csrf = meta('csrf');

  const $ = (id) => document.getElementById(id);
  const container = $('share-open');
  const shareId = container.dataset.shareId;
  const reveal = $('share-reveal');
  const error = $('share-error');
  const start = $('share-start');
  const output = $('share-output');
  const plainBox = $('share-plain');
  const plainCopy = $('share-plain-copy');

  // A 256-bit key in base64url without padding is exactly 43 characters.
  const KEY_PATTERN = /^[A-Za-z0-9_-]{43}$/;

  function keyFromFragment() {
    const raw = location.hash.replace(/^#/, '');
    return KEY_PATTERN.test(raw) ? raw : null;
  }

  function showError(message) {
    error.textContent = message;
    error.hidden = false;
  }

  function fromBase64(text) {
    const binary = atob(text);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }

  function fromBase64url(text) {
    const padded = text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4);
    return fromBase64(padded);
  }

  /** payload is base64(iv || ciphertext). Throws when the key is wrong or the data was changed. */
  async function decrypt(payload, keyText) {
    const data = fromBase64(payload);
    if (data.length < 12 + 16) throw new Error('The payload is too short.');
    const key = await crypto.subtle.importKey('raw', fromBase64url(keyText), { name: 'AES-GCM' }, false, ['decrypt']);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: data.slice(0, 12) }, key, data.slice(12));
    return new TextDecoder('utf-8', { fatal: true }).decode(plain);
  }

  const key = keyFromFragment();
  if (!key) {
    reveal.disabled = true;
    showError('This link is incomplete, so it cannot be opened. Ask the sender for the full link, including the part after #. Nothing has been used up.');
  }

  async function onReveal() {
    if (!key) return;
    reveal.disabled = true;
    error.hidden = true;
    let res;
    let json;
    try {
      res = await fetch(`${base}api/s/${encodeURIComponent(shareId)}/open`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': csrf },
        credentials: 'same-origin',
        body: '{}',
      });
      json = await res.json().catch(() => ({}));
    } catch {
      reveal.disabled = false;
      return showError('Network error. Try again.');
    }
    if (!res.ok) {
      // Gone, expired and missing look the same on purpose.
      return showError(json.error ?? 'This link has expired or was already opened.');
    }

    let text;
    try {
      text = await decrypt(json.payload, key);
    } catch {
      return showError('The secret could not be decrypted, so the key in this link is wrong or damaged. The secret has already been used and cannot be opened again.');
    }

    plainBox.value = text;
    plainCopy.dataset.copyText = text; // site.js reads this attribute when Copy is clicked
    start.hidden = true;
    output.hidden = false;
    // The key has been used: take it out of the address bar and history.
    history.replaceState(null, '', location.pathname + location.search);
  }

  reveal.addEventListener('click', onReveal);
})();
