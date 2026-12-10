# Deploying SatuVault on IIS (`https://abc.yyy.com/this_platform`)

## 0. What you need

- Windows Server with IIS, the existing site `abc.yyy.com` on HTTPS.
- **ASP.NET Core 10 Hosting Bundle** (`dotnet-hosting-10.0.x-win.exe`, from [.NET 10 downloads](https://dotnet.microsoft.com/download/dotnet/10.0)).
  Not the plain ASP.NET Core Runtime: without the IIS module the site returns 500.19 / 0x8007000d.
  Run the installer, then `iisreset`. Check it:
  ```powershell
  Test-Path "$env:ProgramFiles\IIS\Asp.Net Core Module\V2\aspnetcorev2.dll"   # must be True
  dotnet --list-runtimes                                                       # must list Microsoft.AspNetCore.App 10.x
  ```
- MySQL 8.0+ reachable from the IIS server, TLS on (`require_secure_transport=ON` recommended).
- An Entra ID app registration (step 3).
- A dedicated Windows service account for the app pool, e.g. `CORP\svc-satuvault`.
  The master key is DPAPI-encrypted **for this account**, so `init` must run as it.

## 1. Build

On any machine with the .NET 10 SDK:

```powershell
dotnet publish src/SatuVault -c Release -r win-x64 --self-contained false -o publish
```

Copy `publish\` to e.g. `D:\apps\satuvault\` on the server.

## 2. MySQL

```sql
CREATE DATABASE satuvault CHARACTER SET utf8mb4;
CREATE USER 'satuvault_app'@'iis-server-ip' IDENTIFIED BY '<long random password>' REQUIRE SSL;
-- an admin account for migrations (can be your DBA account)
```

Create `D:\apps\satuvault\appsettings.Production.json` (readable only by the service account and admins):

```json
{
  "ConnectionStrings": {
    "App":   "Server=mysql01;Database=satuvault;User ID=satuvault_app;Password=...;SslMode=VerifyFull",
    "Admin": "Server=mysql01;Database=satuvault;User ID=dba;Password=...;SslMode=VerifyFull"
  },
  "Entra": { "TenantId": "<tenant id>", "ClientId": "<client id>", "ClientSecret": "<secret>" },
  "SatuVault": { "KeyDirectory": "D:\\apps\\satuvault-keys", "DisplayTimeZone": "SE Asia Standard Time" }
}
```

Apply the schema and the least-privilege grants (the app user can't update or delete audit rows):

```powershell
$env:ASPNETCORE_ENVIRONMENT = "Production"
.\SatuVault.exe migrate --app-user satuvault_app
```

Without `--app-host` the command grants every existing host of that user (for example `'satuvault_app'@'10.0.0.5'` and `'satuvault_app'@'10.0.0.6'`). It never creates the account; add `--app-host <ip>` to grant one existing host only. The grants are per table and run only when `--app-user` is given. Re-run this command after every upgrade: release 002 adds `db_instances`, and 003 adds `personal_items` and `personal_item_versions`, which the app user can only read and write once the grant has been re-applied.

Afterwards remove the `Admin` connection string from the file.

## 3. Entra app registration

1. Entra admin center → App registrations → New: "SatuVault", single tenant.
2. Redirect URI (Web): `https://abc.yyy.com/this_platform/signin-oidc`.
   Front-channel logout URL: `https://abc.yyy.com/this_platform/signout-callback-oidc`.
3. Certificates & secrets → new client secret → put it in `Entra:ClientSecret`.
4. Token configuration → optional claim `email` (ID token).
5. Enterprise applications → SatuVault → Properties → **Assignment required = Yes**, then
   assign the users/groups allowed to sign in. Optionally add a Conditional Access policy.

## 4. Master key and setup token

Run **as the app pool's service account** (DPAPI binds the key to it):

```powershell
runas /user:CORP\svc-satuvault powershell
# in the new window:
cd D:\apps\satuvault
$env:ASPNETCORE_ENVIRONMENT = "Production"
.\SatuVault.exe init --backup E:\offline\satuvault-key-backup.json
```

It asks for a backup passphrase (16+ characters) and prints the **one-time setup token**.

- Move the backup file off the server; keep the passphrase somewhere else (two people).
  Without both, a dead server means every secret is gone.
- `D:\apps\satuvault-keys` must be outside the site folder. Grant only the service account
  (Modify) and Administrators; nobody else.
- If a dedicated account isn't possible: `init --protection dpapi-machine` binds the key to
  the machine instead (any process on it can read the key — weaker).
- `ApplicationPoolIdentity` or `NetworkService` (no service account): you can't `runas` these,
  so run `init` as an administrator with `--protection dpapi-machine` (the script does this):
  ```powershell
  $env:ASPNETCORE_ENVIRONMENT = "Production"
  .\SatuVault.exe init --protection dpapi-machine --backup E:\offline\satuvault-key-backup.json
  ```

## 5. IIS

1. Application pool "SatuVault": .NET CLR version **No Managed Code**, Identity = `CORP\svc-satuvault`,
   Advanced → **Load User Profile = True** (required for DPAPI), Idle time-out 0 (optional).
2. Under the site `abc.yyy.com`: Add Application, alias `this_platform`, physical path
   `D:\apps\satuvault`, pool "SatuVault".
3. The shipped `web.config` runs the app in-process with `ASPNETCORE_ENVIRONMENT=Production`
   and adds HSTS.
4. Browse `https://abc.yyy.com/this_platform`.

### Scripted install (sections 4 and 5)

`deploy\Install-SatuVault.ps1` does the IIS, folder-permission and key steps above and can be re-run
safely. It never deletes or overwrites an existing `master.key`. Run it in **Windows PowerShell 5.1**
as Administrator on the server (PowerShell 7 is not recommended for the IIS module).

```powershell
# Service account (DPAPI binds the key to it):
$cred = Get-Credential CORP\svc-satuvault
.\deploy\Install-SatuVault.ps1 -SiteName "Default Web Site" -AppPath /this_platform `
  -AppDir D:\apps\satuvault -Identity Custom -Credential $cred `
  -BackupPath E:\offline\satuvault-key-backup.json

# No service account: pool identity with a machine-bound key (weaker, see section 4):
.\deploy\Install-SatuVault.ps1 -SiteName "Default Web Site" -AppPath /this_platform `
  -AppDir D:\apps\satuvault -Identity NetworkService `
  -BackupPath E:\offline\satuvault-key-backup.json
```

- `-Identity ApplicationPoolIdentity` or `NetworkService` makes the script run `init --protection dpapi-machine`.
  `-Identity Custom` opens a console as the service account for `init --protection dpapi-user`; enter the
  backup passphrase there and copy the setup token.
- `-BackupPath` is needed only when no `master.key` exists yet. Move the backup off the server afterwards.
- `-HttpsProxy` / `-NoProxy` write `HTTPS_PROXY` / `NO_PROXY` into `web.config`.
- `-ForceTls12` writes `Entra__ForceTls12=true` into `web.config`: TLS 1.2 only for the app's calls to Microsoft sign-in (see Troubleshooting).
- `-EnableStdoutLog` turns on the stdout log for debugging. Rerun without it afterwards.
- `-SkipInit` leaves the key step out. The script does not run MySQL `migrate` or the Entra setup.
- Every step prints `[ok]`, `[skip]`, `[warn]` or `[FAIL] <fix>`. The smoke checks at the end print the
  Entra redirect URIs to register.

## 6. First sign-in

1. Sign in with your Microsoft account → scan the QR code with an authenticator app.
2. Open `https://abc.yyy.com/this_platform/Setup`, enter the setup token and a code → you are admin.
3. Teams → create a team, add members (they must sign in once first).

## Browser SSH (optional)

On a server's page, **Open SSH** opens a terminal in the browser. The session page has two modes:

- **Saved credential.** The user picks a credential linked to that server and enters a fresh authenticator code. SatuVault decrypts the password or key on the IIS host and logs in to the server. The password or key never reaches the browser.
- **Enter credentials.** The user types a username and password. No credential is linked and no authenticator code is asked, because no vault secret is decrypted. The typed password is sent to SatuVault over HTTPS only to open the session, held in the one-minute server-side ticket, and never stored or logged. The page says so.

The manual mode can be switched off with `SatuVault:Sessions:AllowManualCredentials` in `appsettings.json` (default `true`). When it is `false`, the "Enter credentials" option is hidden, and the API refuses manual sessions with HTTP 400 "Entering credentials manually is disabled".

```json
"SatuVault": {
  "Sessions": { "AllowManualCredentials": true }
}
```

- **IIS WebSocket Protocol** is required. The install script warns when it is missing. On Windows Server: `Install-WindowsFeature Web-WebSockets`. On client Windows: `Enable-WindowsOptionalFeature -Online -FeatureName IIS-WebSockets -All`. Then `iisreset`.
- **Outbound TCP** from the IIS host to each target on port 22, or to the server's SSH port if one is set on its Edit page. Allow this from the IIS server only.
- **Host key pinning.** The first successful connection stores the target's host key (`<algorithm> SHA256:<fingerprint>`) on the server record, shown read-only on its Edit page. Later connections must present the same key. If it changes, the session is refused, the browser shows the expected and received fingerprints, and an `server.hostkey_mismatch` audit event is written. If the change is expected, an editor ticks "Clear pinned host key" on the Edit page; the next connection pins the new key.
- Each session writes `server.session_start` and `server.session_end` to the audit log. A session ends after `IdleMinutes` without keystrokes or after `SessionHours` in total. A manual session's `server.session_start` records `mode: "manual"` and the typed username, never the password.
- RDP in the browser is optional and needs Devolutions Gateway on this host (see Browser RDP below). The .rdp download always works.

## Operations

- **Verify the audit trail:** Audit log → Verify integrity, or `SatuVault.exe verify-audit`.
  The app log (`stdout` / Event Log) also records each event's sequence number and MAC as an
  external anchor.
- **Lost phone:** Users → Reset authenticator (needs your own code). The user enrolls again.
- **Lost setup token** (before the first admin is set): as admin on the server, `$env:ASPNETCORE_ENVIRONMENT = "Production"`, then `.\SatuVault.exe reset-setup-token` and use the printed token at `/Setup`. Never rerun `init` for this.
- **Leaver:** Users → Disable. Also remove them from the Entra enterprise app.
- **Backups:** MySQL dump (everything is ciphertext) + the offline key backup. Test a restore:
  `SatuVault.exe restore-key --in backup.json` on a new server as the service account.
- **Updates:** publish, stop the app pool, copy files (keep `appsettings.Production.json`), run
  `migrate --app-user ...` if the release notes say so (new tables need the grant re-applied), start the pool.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| 500.19, sub-status 13 (0x8007000d) | ASP.NET Core Module missing (plain runtime installed, not the Hosting Bundle) | Install `dotnet-hosting-10.0.x-win.exe`, then `iisreset`. Check `aspnetcorev2.dll` (section 0). |
| Error mentioning `DpapiXmlEncryptor` | App pool has Load User Profile = False, so DPAPI cannot load the Data Protection keys | Advanced Settings of the pool: Load User Profile = True, then recycle the pool. |
| `IDX20803` in the stdout log (inner error 10054, "forcibly closed") | The server's outbound TLS to `login.microsoftonline.com` is reset. Often only .NET's TLS 1.3 handshake is reset while `curl.exe` and PowerShell work; check with `curl.exe -s -o NUL -w "%{http_code}" https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration`. | Rerun the script with `-ForceTls12` (or set `"Entra": { "ForceTls12": true }` in `appsettings.Production.json`) and recycle the pool. If curl also fails: `-HttpsProxy`, or ask the network team to allow this server to `login.microsoftonline.com:443`. |
| Need the real error | `web.config` `stdoutLogEnabled` is off by default | Set `stdoutLogEnabled="true"` (or `-EnableStdoutLog`), recycle, read the newest `logs\stdout_*.log`. Turn it off again afterwards; the log can contain sensitive detail. |
| Changes have no effect, or permissions look right but the app fails | Files were edited in a different copy (for example `D:\iis\satuvault` instead of `D:\apps\satuvault`) | Check the application's physical path: `Get-WebApplication -Site "<site>"`. Point it at `D:\apps\satuvault`, and set folder permissions on that folder. |
| `migrate` fails with "Timed out waiting for a lock" | Another session holds a lock on the grant tables or an app table, often an open transaction in a database GUI (for example MySQL Workbench) | Run `SHOW PROCESSLIST;` as root, commit or close the transaction, or `KILL <id>` it, then re-run `migrate --app-user satuvault_app`. |
| `MySQL account '...' does not exist` | The app user has no account on any host, or `--app-host` names a host that does not exist | Create the account first with `CREATE USER`, or pass one of the hosts listed in the error. |
| `No master key at ...` on startup | `init` was not run, or ran as another account / with another KeyDirectory | Run the `init` step (section 4, or the script) and check `SatuVault:KeyDirectory`. Never delete an existing `master.key`. |

## Browser RDP (optional)

To open RDP sessions in the browser, install Devolutions Gateway on this host and set the `SatuVault:Gateway` settings. See [DEPLOY-GATEWAY.md](DEPLOY-GATEWAY.md). The quick way is `deploy\Install-Gateway.ps1` on this host (its Quick install section is at the top of that doc). The browser only connects to this site on 443; SatuVault relays the RDP WebSocket to the gateway on loopback, so no extra port is opened. The app runs fine without it; browser RDP is unavailable while the gateway is disabled.
