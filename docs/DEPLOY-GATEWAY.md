# Browser RDP through Devolutions Gateway

SatuVault can open RDP sessions in the browser. The browser talks only to SatuVault, on the same site it already uses
over HTTPS (port 443). SatuVault relays that WebSocket to **Devolutions Gateway**, which listens on loopback only and
talks RDP to the target. SatuVault does not send the real password to the browser. It registers the connection with
the gateway, and the gateway injects the stored credential into the server connection.

```
Browser (IronRDP, WebAssembly)  --wss://satuvault/ws/rdp (443, same site)-->  SatuVault
                                                                                  |
                                              ws://127.0.0.1:7171/jet/rdp (loopback only)
                                                                                  v
                                 Devolutions Gateway  --RDP 3389-->  Windows server
                                                                                  ^
SatuVault -------------- POST http://127.0.0.1:7171/jet/preflight (real password) +
```

The browser never connects to the gateway. Port 7171 is never opened to users or the network.

Browser RDP is off by default. Without the `Gateway` settings, the session page reports that browser RDP is not
available. The `.rdp` download keeps working either way.

## Quick install (script)

`deploy\Install-Gateway.ps1` does sections 1, 2, 3 and 5 of the manual guide below in one run. Section 4 (firewall)
stays manual: the IIS host to target servers on TCP 3389 is still your rule to set. The gateway port (7171) needs no
rule, because the gateway listens on loopback only. Run it as Administrator on the IIS host, in Windows
PowerShell 5.1 (`powershell.exe`):

```powershell
# Built-in identity (ApplicationPoolIdentity or NetworkService), the default
.\deploy\Install-Gateway.ps1 -SiteName "Default Web Site" -MsiPath C:\Temp\DevolutionsGateway-x86_64-2026.3.x.msi

# Custom identity: use the same account that Install-SatuVault.ps1 used
$cred = Get-Credential CORP\svc-satuvault
.\deploy\Install-Gateway.ps1 -SiteName "Default Web Site" -Identity Custom -Credential $cred -MsiPath C:\Temp\DevolutionsGateway-x86_64-2026.3.x.msi
```

- It installs the MSI only when the gateway service is missing. Download the x64 MSI yourself from the
  [releases page](https://github.com/Devolutions/devolutions-gateway/releases). The script does not download anything.
- It creates the provisioner key pair only when it is missing. Use `-ForceKey` to rotate it.
- It writes `gateway.json` (other keys are kept), copies the public key, restarts the gateway and checks
  `http://127.0.0.1:7171/jet/health`. Use `-Port` to change the port.
- It sets `SatuVault:Gateway` in `appsettings.Production.json` and recycles the app pool. Use `-SkipAppConfig`
  to leave the SatuVault config alone.
- Running it again is safe. Existing keys are kept, and each changed config file is backed up first.
- Use the same `-Identity` (and `-Credential`) that you used for `Install-SatuVault.ps1`. The key protection depends on it.

## 1. Install Devolutions Gateway

Run it on the IIS host. It must be on the same machine as SatuVault, because it only listens on loopback.
The targets must be reachable from that host on TCP 3389.

1. Download the Windows installer (MSI) for the latest 2026.3.x release from the Devolutions Gateway GitHub
   releases page (`https://github.com/Devolutions/devolutions-gateway/releases`). The project is licensed under
   Apache-2.0 / MIT.
2. Install it as a Windows service. The config lives in `%ProgramData%\Devolutions\Gateway\gateway.json`.
3. Configure only the listener shown in step 3.

## 2. Create the provisioner key pair

Run it on the SatuVault server. The key's DPAPI protection must match the identity that the app pool runs as,
or SatuVault cannot read the key. Pick the case that matches `Install-SatuVault.ps1`:

- **Built-in identity** (ApplicationPoolIdentity or NetworkService). Run as Administrator, with
  `--protection dpapi-machine`, and with `ASPNETCORE_ENVIRONMENT=Production` so that `KeyDirectory` comes from
  `appsettings.Production.json`:

  ```powershell
  cd "C:\inetpub\SatuVault"        # the published SatuVault folder
  $env:ASPNETCORE_ENVIRONMENT = 'Production'
  .\SatuVault.exe gateway-keygen --protection dpapi-machine
  Remove-Item Env:ASPNETCORE_ENVIRONMENT
  ```

- **Custom identity** (a domain service account). Run it as that account, with `--protection dpapi-user`. For
  example, open a console as the account with `runas /user:CORP\svc-satuvault cmd`, then run these lines in that
  `cmd` window (they are cmd syntax, not PowerShell):

  ```bat
  cd /d "C:\inetpub\SatuVault"
  set ASPNETCORE_ENVIRONMENT=Production
  SatuVault.exe gateway-keygen --protection dpapi-user
  ```

Without `--protection`, Windows defaults to `dpapi-user` for the account that runs the command, which is wrong for a
built-in identity. Run the command as the account the app pool uses, or let the script do it (see Quick install).

This writes two files into `KeyDirectory` (default `keys`):

- `gateway-provisioner.key`: the private key, DPAPI-protected. Keep it on this server. It signs the
  connection tokens; anyone holding it can make the gateway accept connections.
- `gateway-provisioner.pub.pem`: the public key. Copy it to `C:\ProgramData\Devolutions\Gateway\` for the gateway.

## 3. Configure the gateway

Example `%ProgramData%\Devolutions\Gateway\gateway.json`. Check the key names against the documentation for
the installed version before you rely on them.

```json
{
  "ProvisionerPublicKeyFile": "C:/ProgramData/Devolutions/Gateway/gateway-provisioner.pub.pem",
  "Listeners": [
    { "InternalUrl": "http://127.0.0.1:7171", "ExternalUrl": "http://127.0.0.1:7171" }
  ]
}
```

- **One listener, on loopback.** SatuVault uses it for the preflight call (`/jet/preflight`) and for the relayed
  RDP WebSocket (`/jet/rdp`). Nothing listens on a network interface.
- **No TLS certificate is needed on the gateway.** The browser's TLS ends at IIS on port 443.
- Restart the **Devolutions Gateway** service after editing the file.

## 4. Firewall

| From | To | Port | Why |
|---|---|---|---|
| Browsers (users' networks) | IIS host | 443/TCP | The SatuVault site, including `/ws/rdp` |
| SatuVault (IIS host) | Gateway (same host, 127.0.0.1) | 7171/TCP, loopback | Preflight and the relayed RDP WebSocket. No firewall rule needed |
| IIS host | Target servers | 3389/TCP | RDP (targets must have NLA enabled) |

Port 7171 does not need to be open in the firewall. Do not expose it. Users only need IIS on 443.

## 5. Configure SatuVault

In `appsettings.Production.json` (or the server's configuration source), set:

```json
"SatuVault": {
  "Gateway": {
    "Enabled": true,
    "InternalUrl": "http://127.0.0.1:7171",
    "TokenLifetimeSeconds": 60
  }
}
```

`InternalUrl` is the gateway's loopback base. SatuVault calls `/jet/preflight` there, and opens its relay WebSocket
at the same address with a `ws` scheme (`/jet/rdp`). Browser RDP is enabled only when `Enabled` is true and
`InternalUrl` is a valid `http` or `https` URL. Restart the app pool.

The IIS **WebSocket Protocol** feature must be installed. It is the same requirement as browser SSH (see
[DEPLOY-IIS.md](DEPLOY-IIS.md)).

## Session modes: saved credential or typed login

The session page offers two modes when manual credentials are allowed. Both need `Gateway.Enabled` for RDP.

- **Saved credential.** The stored password is injected by the gateway, as described below. The browser only holds the
  one-time proxy login.
- **Enter credentials.** The user types a username and password. Where the password goes depends on the protocol:
  - **RDP:** the password is never sent to SatuVault. SatuVault only creates an association token for the destination
    (`CreatePassthroughGrant`) and makes no call to `/jet/preflight`, so nothing is provisioned for that connection. The
    gateway forwards the bytes unchanged, and the browser's RDP client (IronRDP) logs in itself with NLA. The password
    typed into the page is held in memory only until the connection is established.
  - **SSH:** the password is sent to SatuVault over HTTPS once, placed in the one-minute server-side ticket, and used by
    the SSH bridge. It is never stored, never logged, and never written to the audit log.

Manual mode can be turned off with `SatuVault:Sessions:AllowManualCredentials` (default `true`):

```json
"SatuVault": {
  "Sessions": { "AllowManualCredentials": false }
}
```

With `false`, the "Enter credentials" option is hidden and the API returns HTTP 400 "Entering credentials manually is disabled".
A manual session's `server.session_start` audit event has `mode: "manual"` and the typed `username`.

Note for RDP manual sessions: the gateway must forward a connection that has no provisioned credentials. This has not been
verified against a running gateway in this repository. Check it with a test server before relying on manual RDP.

## How credential injection works (saved credential mode)

1. A user with access to the server and a linked credential enters an authenticator code on the session page.
2. SatuVault checks the code, writes the `server.session_start` audit event, and reads the stored password.
3. SatuVault makes up a one-time proxy login (`satu-` plus 8 hex characters and a random password). It signs an
   association token (for this one destination) and a scope token (for the preflight call) with the provisioner
   key.
4. SatuVault calls `/jet/preflight` on the loopback listener with the real target username and password plus the
   fake proxy login. The gateway remembers the mapping, keyed by the association token.
5. SatuVault issues a relay ticket (single-use, valid for 60 seconds, bound to the signed-in user). The browser
   receives the ticket, the association token, the destination and the fake proxy login.
6. The browser opens `wss://<this site>/ws/rdp?ticket=...`. SatuVault checks the origin, consumes the ticket, rechecks
   that the user can still see the server, and opens `ws://127.0.0.1:7171/jet/rdp`. It then relays the WebSocket
   frames both ways without reading them. The browser authenticates with the fake login (NLA/CredSSP) and the
   association token, and the gateway logs in to the target with the real credential.

**The real password never reaches the browser.** It is sent once, from SatuVault to the gateway's preflight endpoint
on loopback. Only the fake proxy login is sent to the browser, and it is only valid for that connection.

Idle time counts browser input (`IdleMinutes`). The total session length is capped at `SessionHours`.

Failures in step 4 (gateway down, non-success response, timeout) return HTTP 502 to the browser and write a
`server.gateway_error` audit event. Failures to open the relay WebSocket to the gateway close the browser socket
with the reason "gateway unavailable" and also write `server.gateway_error`. The gateway's response bodies are never
logged.

## Audit

- `server.session_start`: written when the session is authorized (step 2).
- `server.session_end`: written by SatuVault when the relay closes, with `seconds` and a `reason`: `browser closed`,
  `gateway closed`, `idle`, `time limit`, `error`, or `gateway unavailable` (the relay never connected; 0 seconds).
  The browser does not report the end.
- `server.gateway_error`: written when the gateway cannot be reached or preflight fails.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| "The RDP gateway is unavailable." (502 when starting the session) | Gateway service not running, wrong `InternalUrl`, or the gateway rejected preflight. Check the gateway's log and the SatuVault log line "RDP gateway preflight failed with HTTP ...". |
| "Could not reach the server. The RDP gateway may be down." or the session closes at once | Nothing is listening on `127.0.0.1:7171`: the gateway service is stopped, or its listener in `gateway.json` changed. The SatuVault log has "RDP gateway connection failed ..." with the exception type. |
| 401 / 403 from preflight (in the SatuVault log) | The gateway does not have the public key that matches `gateway-provisioner.key`, or the server clock is wrong (tokens are valid for `TokenLifetimeSeconds`). Check `ProvisionerPublicKeyFile`, then restart the gateway. |
| 403 from `/ws/rdp` | The ticket expired (60 seconds) or was already used, or the request origin is not this site (for example, a reverse proxy changed the host). Start a new session. |
| 503 from `/ws/rdp` | Browser RDP is not enabled in the SatuVault configuration. |
| "The gateway rejected the connection" | The gateway refused the association token (for example, a token that already expired, or a destination that is not allowed). Check the gateway log. |
| "The Windows login was rejected" / "Logon failed" | The stored credential is wrong for that server, or the account cannot log on over RDP. Test the credential with a normal RDP client first. |
| "Could not agree on a secure connection" | The target does not allow NLA (CredSSP). Enable NLA on the target. Standard RDP security is not supported. |
| Session page loads but the desktop stays blank | Open the browser console. A `Content-Security-Policy` error means the policy in `Pages/Servers/Session.cshtml.cs` (`RdpCsp`) no longer matches what the page needs. |

Use `SatuVault.exe verify-audit` to confirm the audit chain is intact. The `server.session_end` event comes from
SatuVault's relay, so it is recorded even if the browser closes abruptly. The gateway's logs remain useful for
detail on the RDP connection itself.

## Rotating the provisioner key

Run the script with `-ForceKey` (`.\deploy\Install-Gateway.ps1 -SiteName ... -ForceKey`, with the same `-Identity`
and `-Credential` as before). It runs `gateway-keygen --force` with the protection that matches the identity, copies
the new `gateway-provisioner.pub.pem` to `C:\ProgramData\Devolutions\Gateway\`, restarts the gateway service, and
recycles the SatuVault app pool.

By hand, run the section 2 command again with `--force` added and the same `--protection` value. Then copy the new
`gateway-provisioner.pub.pem` to `C:\ProgramData\Devolutions\Gateway\`, restart the gateway service, and restart the
SatuVault app pool. Connections in progress keep running until they end; new connections use the new key.
