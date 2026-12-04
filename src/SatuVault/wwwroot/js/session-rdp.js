// SatuVault: browser RDP. Trades a saved credential (and an authenticator code) or a typed username for a gateway grant
// and a relay ticket, then hands them to the vendored IronRDP client (lib/ironrdp). The client connects to SatuVault's
// /ws/rdp on this site; SatuVault relays to the gateway on loopback.
// Saved credential: the stored password never reaches this script. The browser only holds a one-time proxy login, and
// Devolutions Gateway swaps in the real credential for the server connection.
// Typed credential: the password is never sent to SatuVault. This script keeps it only until the connection is
// established, and the browser's RDP client logs in through the gateway, which does not inject a credential.
import '../lib/ironrdp/iron-remote-desktop.js';
import { init, Backend } from '../lib/ironrdp/iron-remote-desktop-rdp.js';

(() => {
  'use strict';

  const meta = (name) => document.querySelector(`meta[name="${name}"]`)?.content ?? '';
  const base = meta('base');
  const csrf = meta('csrf');

  const form = document.getElementById('session-form');
  // Pages without a credential form (not RDP, or no credentials and no manual mode) have nothing to do here.
  if (!form) return;

  const hostEl = document.getElementById('rdp-host');
  const toolbar = document.getElementById('rdp-toolbar');
  const btnCtrlAltDel = document.getElementById('rdp-ctrl-alt-del');
  const btnFullscreen = document.getElementById('rdp-fullscreen');
  const btnDisconnect = document.getElementById('rdp-disconnect');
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

  // IronRDP error kinds (IronErrorKind in iron-remote-desktop's index.d.ts). Backtraces are never shown.
  const KIND_MESSAGES = {
    1: 'The Windows login was rejected.',
    2: 'Logon failed. Check the stored username and password.',
    3: 'Access denied for this account.',
    4: 'The gateway rejected the connection. Its log has the reason.',
    5: 'Could not reach the server. The RDP gateway may be down.',
    6: 'Could not agree on a secure connection with the server.',
  };
  const describe = (err, typed) => {
    let kind;
    try {
      kind = typeof err?.kind === 'function' ? err.kind() : undefined;
    } catch {
      kind = undefined;
    }
    if (kind === 2 && typed) return 'Logon failed. Check the username and password.';
    if (kind in KIND_MESSAGES) return KIND_MESSAGES[kind];
    return typeof err?.message === 'string' && err.message ? err.message : String(err);
  };

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    hideError();
    connect.disabled = true;
    const manual = modeOf() === 'manual';
    let body;
    // Typed credential only: { username, password } for the client. The password is never part of the request body.
    let login = null;
    if (manual) {
      const username = form.elements.namedItem('username').value.trim();
      const passwordInput = form.elements.namedItem('password');
      login = { username, password: passwordInput.value };
      // The typed password is cleared from the field at once, whatever the answer.
      passwordInput.value = '';
      body = { mode: 'manual', protocol: 'rdp', username };
    } else {
      const itemId = form.elements.namedItem('itemId').value;
      const code = codeInput.value.trim();
      // Codes are single-use: clear the field whatever the answer.
      codeInput.value = '';
      body = { mode: 'saved', protocol: 'rdp', itemId, code };
    }
    let grant;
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
      grant = json.rdp;
      if (!grant?.ticket || !grant?.token) {
        showError('Unexpected response from the server.');
        connect.disabled = false;
        return;
      }
    } catch {
      showError('Network error. Try again.');
      connect.disabled = false;
      return;
    }
    form.hidden = true;
    startSession(grant, login);
  });

  /** Builds the client configuration. A typed DOMAIN\user is split into the domain and the user name. */
  function buildConfig(ui, grant, proxyAddress, login) {
    let builder = ui.configBuilder();
    if (login) {
      const m = /^([^\\]+)\\(.+)$/.exec(login.username);
      if (m) builder = builder.withServerDomain(m[1]).withUsername(m[2]);
      else builder = builder.withUsername(login.username);
      builder = builder.withPassword(login.password);
    } else {
      builder = builder.withUsername(grant.proxyUser).withPassword(grant.proxyPassword);
    }
    return builder.withDestination(grant.destination).withProxyAddress(proxyAddress).withAuthToken(grant.token).build();
  }

  function startSession(grant, login) {
    // Same-origin relay; the server records the session end when the relay closes.
    const scheme = location.protocol === 'https:' ? 'wss://' : 'ws://';
    const proxyAddress = `${scheme}${location.host}${base}ws/rdp?ticket=${encodeURIComponent(grant.ticket)}`;

    const el = document.createElement('iron-remote-desktop');
    const finish = (message, isError) => {
      toolbar.hidden = true;
      hostEl.hidden = true;
      el.remove();
      if (isError) showError(message);
      showBanner(isError ? 'The connection ended with an error.' : 'Disconnected.');
    };

    // Start loading the wasm now; the ready handler waits for it before connecting.
    const wasm = init('INFO');
    wasm.catch(() => {});

    // Listener and backend are set before the element is attached.
    el.module = Backend;
    el.scale = 'fit';
    el.flexcenter = 'true';
    el.addEventListener('ready', async (e) => {
      const ui = e.detail.irgUserInteraction;
      try {
        await wasm;
        let info;
        try {
          const config = buildConfig(ui, grant, proxyAddress, login);
          ui.setVisibility(true);
          info = await ui.connect(config);
        } finally {
          // The typed password is not needed once connect has resolved (or failed).
          if (login) login.password = null;
        }
        btnCtrlAltDel.onclick = () => ui.ctrlAltDel();
        btnFullscreen.onclick = () => hostEl.requestFullscreen?.();
        btnDisconnect.onclick = () => ui.shutdown();
        toolbar.hidden = false;
        await info.run();
        finish('Disconnected.', false);
      } catch (err) {
        finish(describe(err, login !== null), true);
      }
    });

    hostEl.hidden = false;
    hostEl.appendChild(el);
  }
})();
