// SatuVault password and passphrase generator. Runs only in the browser: the result is never sent anywhere.
// Randomness: crypto.getRandomValues with rejection sampling, so every value is equally likely (no modulo bias).
(() => {
  'use strict';

  const meta = (name) => document.querySelector(`meta[name="${name}"]`)?.content ?? '';
  const base = meta('base');

  const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
  const LOWER = 'abcdefghijklmnopqrstuvwxyz';
  const DIGITS = '0123456789';
  const SYMBOLS = '!@#$%^&*()-_=+[]{};:,.<>?/';
  const LOOKALIKES = 'Il1O0';
  const RANGE = 0x100000000; // 2^32 possible values from getRandomValues(Uint32Array)

  const $ = (id) => document.getElementById(id);

  /** A uniform integer in [0, n). Values above the largest multiple of n are redrawn, so none is favoured. */
  function randomBelow(n) {
    if (!Number.isInteger(n) || n < 1 || n > RANGE) throw new RangeError('randomBelow: bad range');
    const limit = RANGE - (RANGE % n);
    const buf = new Uint32Array(1);
    for (;;) {
      crypto.getRandomValues(buf);
      if (buf[0] < limit) return buf[0] % n;
    }
  }

  /** Fisher–Yates shuffle with unbiased indexes. Shuffles in place and returns the array. */
  function shuffle(items) {
    for (let i = items.length - 1; i > 0; i--) {
      const j = randomBelow(i + 1);
      [items[i], items[j]] = [items[j], items[i]];
    }
    return items;
  }

  /**
   * One character from each enabled set is guaranteed, the rest come from the union of the sets,
   * and the whole result is shuffled. Entropy estimate: length * log2(pool size).
   */
  function generatePassword({ length, upper, lower, digits, symbols, avoid }) {
    const strip = (s) => (avoid ? [...s].filter((c) => !LOOKALIKES.includes(c)).join('') : s);
    const sets = [];
    if (upper) sets.push(strip(UPPER));
    if (lower) sets.push(strip(LOWER));
    if (digits) sets.push(strip(DIGITS));
    if (symbols) sets.push(SYMBOLS);
    if (sets.length === 0) return { error: 'Pick at least one character set.' };
    if (length < sets.length) return { error: `Use a length of at least ${sets.length}, so each set appears once.` };

    const pool = sets.join('');
    const chars = sets.map((set) => set[randomBelow(set.length)]);
    while (chars.length < length) chars.push(pool[randomBelow(pool.length)]);
    shuffle(chars);
    return { value: chars.join(''), bits: length * Math.log2(pool.length) };
  }

  /** Words joined by the separator; optionally capitalized and with one digit at the end. */
  function generatePassphrase(words, { count, separator, capitalize, addDigit }) {
    const picked = [];
    for (let k = 0; k < count; k++) {
      const word = words[randomBelow(words.length)];
      picked.push(capitalize ? word[0].toUpperCase() + word.slice(1) : word);
    }
    let value = picked.join(separator);
    let bits = count * Math.log2(words.length);
    if (addDigit) {
      value += String(randomBelow(10));
      bits += Math.log2(10);
    }
    return { value, bits };
  }

  /**
   * Parses the word list: one word per line. The "NNNN<tab>word" dice-roll format is accepted too.
   * Only lowercase words are kept.
   */
  function parseWordlist(text) {
    const words = [];
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line) continue;
      const word = line.includes('\t') ? line.split('\t').pop().trim() : line;
      if (/^[a-z]+$/.test(word)) words.push(word);
    }
    if (words.length < 2) throw new Error('The word list is empty.');
    return words;
  }

  let wordsPromise = null;
  /** Loads the word list once. Rejects when the file is missing, so passphrase mode is disabled. */
  function loadWords() {
    if (!wordsPromise) {
      wordsPromise = fetch(`${base}lib/eff-short-wordlist.txt`, { credentials: 'same-origin' })
        .then((res) => {
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          return res.text();
        })
        .then(parseWordlist);
    }
    return wordsPromise;
  }

  function strengthLabel(bits) {
    if (bits < 50) return 'Weak';
    if (bits < 70) return 'Fair';
    if (bits < 100) return 'Strong';
    return 'Very strong';
  }

  const output = $('gen-output');
  const copy = $('gen-copy');
  const meter = $('gen-meter');
  const strength = $('gen-strength');
  const passphraseRadio = $('gen-mode-passphrase');

  const selectedMode = () => document.querySelector('input[name="gen-mode"]:checked')?.value ?? 'password';

  /** Shows the result, the copy target and the strength. Nothing here is written as a style attribute. */
  function show(result, error) {
    if (!result) {
      output.value = '';
      copy.dataset.copyText = '';
      copy.disabled = true;
      meter.value = 0;
      strength.textContent = error ?? '';
      return;
    }
    output.value = result.value;
    copy.dataset.copyText = result.value; // site.js reads this attribute when the button is clicked
    copy.disabled = false;
    meter.value = Math.min(result.bits, 128);
    strength.textContent = `About ${Math.round(result.bits)} bits of entropy · ${strengthLabel(result.bits)}`;
  }

  let generation = 0;
  async function regenerate() {
    const run = ++generation;
    if (selectedMode() === 'passphrase') {
      let words;
      try {
        words = await loadWords();
      } catch {
        return; // the mode is disabled; the page already says why
      }
      if (run !== generation) return;
      const count = Math.min(10, Math.max(4, Math.trunc(Number($('gen-words').value)) || 4));
      $('gen-words').value = String(count);
      const result = generatePassphrase(words, {
        count,
        separator: $('gen-separator').value,
        capitalize: $('gen-capitalize').checked,
        addDigit: $('gen-add-digit').checked,
      });
      show(result);
      return;
    }

    const range = $('gen-length');
    const number = $('gen-length-number');
    const raw = Math.trunc(Number(number.value));
    const length = Math.min(128, Math.max(8, Number.isFinite(raw) ? raw : 20));
    range.value = String(length);
    number.value = String(length);
    const result = generatePassword({
      length,
      upper: $('gen-upper').checked,
      lower: $('gen-lower').checked,
      digits: $('gen-digits').checked,
      symbols: $('gen-symbols').checked,
      avoid: $('gen-avoid').checked,
    });
    if (result.error) show(null, result.error);
    else show(result);
  }

  // Length: the slider and the number box show the same value.
  $('gen-length').addEventListener('input', (e) => { $('gen-length-number').value = e.target.value; regenerate(); });
  $('gen-length-number').addEventListener('input', (e) => { $('gen-length').value = e.target.value; regenerate(); });

  // Mode switch: show the options for the chosen mode.
  for (const radio of document.querySelectorAll('input[name="gen-mode"]')) {
    radio.addEventListener('change', () => {
      $('gen-password-options').hidden = selectedMode() !== 'password';
      $('gen-passphrase-options').hidden = selectedMode() !== 'passphrase';
      regenerate();
    });
  }

  // Every other option regenerates at once.
  $('gen-form').addEventListener('change', (e) => {
    if (e.target.matches('input[type="checkbox"], select, input[type="number"]')) regenerate();
  });
  $('gen-words').addEventListener('input', regenerate);

  $('gen-regenerate').addEventListener('click', regenerate);

  // Without the word list, passphrase mode is switched off and the page says so.
  loadWords().then(
    () => { passphraseRadio.disabled = false; },
    () => {
      passphraseRadio.disabled = true;
      $('gen-wordlist-missing').hidden = false;
    },
  ).finally(regenerate);

  regenerate();
})();
