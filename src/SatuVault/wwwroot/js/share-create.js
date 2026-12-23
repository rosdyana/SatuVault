// SatuVault one-time share: encrypt in the browser, send only the ciphertext, show the link.
// AES-256-GCM with a fresh key and a 12-byte IV per share. The key is put in the link's #fragment, which
// browsers never send to the server. The payload posted is base64(iv || ciphertext).
(() => {
  'use strict';

  const meta = (name) => document.querySelector(`meta[name="${name}"]`)?.content ?? '';
  const base = meta('base');
  const csrf = meta('csrf');
  const MAX_TEXT = 4000;

  const $ = (id) => document.getElementById(id);
  const form = $('share-form');
  const text = $('share-text');
  const expiry = $('share-expiry');
  const label = $('share-label');
  const error = $('share-error');
  const createButton = $('share-create');
  const result = $('share-result');
  const link = $('share-link');
  const copy = $('share-copy');

  function toBase64(bytes) {
    let binary = '';
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
  }

  function toBase64url(bytes) {
    return toBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  /** Returns the payload to send and the key for the fragment. The plaintext never leaves this page. */
  async function encrypt(plain) {
    const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const cipher = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(plain)));
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', key));
    const payload = new Uint8Array(iv.length + cipher.length);
    payload.set(iv, 0);
    payload.set(cipher, iv.length);
    return { payload: toBase64(payload), key: toBase64url(raw) };
  }

  function showError(message) {
    error.textContent = message;
    error.hidden = false;
  }

  async function create(event) {
    event.preventDefault();
    error.hidden = true;
    const plain = text.value;
    if (!plain.trim()) return showError('Enter the secret text.');
    if (plain.length > MAX_TEXT) return showError(`The text is at most ${MAX_TEXT} characters.`);

    createButton.disabled = true;
    try {
      const { payload, key } = await encrypt(plain);
      const res = await fetch(`${base}api/shares`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': csrf },
        credentials: 'same-origin',
        body: JSON.stringify({ payload, expiresIn: expiry.value, label: label.value.trim() || null }),
      });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) return showError(json.error ?? `Error ${res.status}`);

      const url = `${location.origin}${base}s/${encodeURIComponent(json.id)}#${key}`;
      link.value = url;
      copy.dataset.copyText = url; // site.js reads this attribute when Copy is clicked
      result.hidden = false;
      link.select();
      text.value = '';
      label.value = '';
    } catch {
      showError('Network error. Try again.');
    } finally {
      createButton.disabled = false;
    }
  }

  form.addEventListener('submit', create);
})();
