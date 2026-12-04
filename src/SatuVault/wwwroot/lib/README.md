# Vendored browser libraries

Copied from the npm registry tarballs. Nothing here is built or installed by the repo; no scripts from the packages are run.

| Files | Package | Version | Source | License |
|---|---|---|---|---|
| `xterm/xterm.js`, `xterm/xterm.css` | @xterm/xterm | 5.5.0 | https://registry.npmjs.org/@xterm/xterm/-/xterm-5.5.0.tgz (`lib/xterm.js`, `css/xterm.css`) | MIT, see `xterm/LICENSE-xterm` |
| `xterm/addon-fit.js` | @xterm/addon-fit | 0.10.0 | https://registry.npmjs.org/@xterm/addon-fit/-/addon-fit-0.10.0.tgz (`lib/addon-fit.js`) | MIT, see `xterm/LICENSE-addon-fit` |
| `ironrdp/iron-remote-desktop.js` | @devolutions/iron-remote-desktop | 0.12.0 | https://registry.npmjs.org/@devolutions/iron-remote-desktop/-/iron-remote-desktop-0.12.0.tgz (`package/iron-remote-desktop.js`) | MIT OR Apache-2.0 (IronRDP). The tarball ships no LICENSE file. |
| `ironrdp/iron-remote-desktop-rdp.js` | @devolutions/iron-remote-desktop-rdp | 0.8.0 | https://registry.npmjs.org/@devolutions/iron-remote-desktop-rdp/-/iron-remote-desktop-rdp-0.8.0.tgz (`package/iron-remote-desktop-rdp.js`) | MIT OR Apache-2.0 (IronRDP). The tarball ships no LICENSE file. The WebAssembly is inlined as a `data:` URL. |

The xterm files are UMD builds that expose `window.Terminal` and `window.FitAddon.FitAddon`. Used by `Pages/Servers/Session.cshtml` and `js/session-ssh.js`.

The IronRDP files are ES modules. `iron-remote-desktop.js` registers the `<iron-remote-desktop>` element; `iron-remote-desktop-rdp.js` exports `init` and `Backend`. Used by `js/session-rdp.js` (browser RDP, which needs `Gateway` settings; see `docs/DEPLOY-GATEWAY.md`). The page's CSP allows `'wasm-unsafe-eval'` and `data:` for the inlined WebAssembly.

To update: download the new tarball, copy the same files over, and update this table.
