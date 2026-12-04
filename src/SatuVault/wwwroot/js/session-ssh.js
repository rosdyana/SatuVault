// SatuVault: browser SSH terminal. Trades a saved credential (and an authenticator code) or a typed username and
// password for a one-minute ticket, then talks to /ws/ssh over a WebSocket. A saved password or key never reaches
// this script; a typed password is sent once, over HTTPS, to open the session and is cleared from the field at once.
(() => {
  'use strict';

  const meta = (name) => document.querySelector(`meta[name="${name}"]`)?.content ?? '';
  const base = meta('base');
  const csrf = meta('csrf');

  const form = document.getElementById('session-form');
  // Pages without a credential form (not SSH, or no credentials and no manual mode) have nothing to do here.
  if (!form) return;

  const termEl = document.getElementById('term');
  const errorBox = document.getElementById('session-error');
  const banner = document.getElementById('session-banner');
  const bannerText = document.getElementById('session-banner-text');
  const connect = document.getElementById('session-connect');
  const codeInput = form.elements.namedItem('code');

  const showError = (message) => {
    errorBox.textContent = message;
    errorBox.hidden = false;
  };
  const hideError = () => {
    errorBox.hidden = true;
    errorBox.textContent = '';
  };
  const showBanner = (message) => {
    bannerText.textContent = message;
    banner.hidden = false;
  };

  document.getElementById('session-new').addEventListener('click', () => location.reload());

  // Only the panel of the chosen mode is shown and enabled. Disabled fieldsets are neither validated nor submitted.
  const modeOf = () => form.elements.namedItem('mode').value;
  const applyMode = () => {
    for (const panel of form.querySelectorAll('fieldset[data-mode]')) {
      const on = panel.dataset.mode === modeOf();
      panel.hidden = !on;
      panel.disabled = !on;
    }
  };
  form.addEventListener('change', (e) => {
    if (e.target.name === 'mode') {
      hideError();
      applyMode();
    }
  });
  applyMode();

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    hideError();
    connect.disabled = true;
    const manual = modeOf() === 'manual';
    let body;
    if (manual) {
      const username = form.elements.namedItem('username').value.trim();
      const passwordInput = form.elements.namedItem('password');
      const password = passwordInput.value;
      // The typed password is cleared from the field whatever the answer.
      passwordInput.value = '';
      body = { mode: 'manual', protocol: 'ssh', username, password };
    } else {
      const itemId = form.elements.namedItem('itemId').value;
      const code = codeInput.value.trim();
      // Codes are single-use: clear the field whatever the answer.
      codeInput.value = '';
      body = { mode: 'saved', protocol: 'ssh', itemId, code };
    }
    try {
      const res = await fetch(`${base}api/servers/${encodeURIComponent(form.dataset.serverId)}/sessions`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-TOKEN': csrf },
        credentials: 'same-origin',
        body: JSON.stringify(body),
      });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) {
        showError(json.error ?? `Error ${res.status}`);
        connect.disabled = false;
        (manual ? form.elements.namedItem('username') : codeInput)?.focus();
        return;
      }
      form.hidden = true;
      openTerminal(json.ticket);
    } catch {
      showError('Network error. Try again.');
      connect.disabled = false;
    }
  });

  function openTerminal(ticket) {
    const term = new window.Terminal({ cursorBlink: true, fontFamily: 'monospace', scrollback: 5000 });
    const fit = new window.FitAddon.FitAddon();
    term.loadAddon(fit);
    termEl.hidden = false;
    term.open(termEl);

    const scheme = location.protocol === 'https:' ? 'wss://' : 'ws://';
    const ws = new WebSocket(`${scheme}${location.host}${base}ws/ssh?ticket=${encodeURIComponent(ticket)}`);
    ws.binaryType = 'arraybuffer';
    const encoder = new TextEncoder();

    const sendResize = () => {
      if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
    };
    const fitAndSend = () => {
      fit.fit();
      sendResize();
    };

    ws.onopen = () => {
      fitAndSend();
      term.focus();
    };

    ws.onmessage = (ev) => {
      if (ev.data instanceof ArrayBuffer) {
        term.write(new Uint8Array(ev.data));
        return;
      }
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (msg.type === 'error') {
        term.writeln(`\r\n\x1b[31m${msg.message}\x1b[0m`);
        showError(msg.message);
      } else if (msg.type === 'info') {
        term.writeln(`\r\n\x1b[2m${msg.message}\x1b[0m`);
      }
    };

    ws.onclose = () => {
      term.options.disableStdin = true;
      term.writeln('\r\n\x1b[2mDisconnected.\x1b[0m');
      showBanner('Disconnected.');
    };

    term.onData((data) => {
      if (ws.readyState === WebSocket.OPEN) ws.send(encoder.encode(data));
    });

    let resizeTimer;
    window.addEventListener('resize', () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(fitAndSend, 100);
    });
  }
})();
