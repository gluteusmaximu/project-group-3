# Headroom

Headroom is a Windows network gateway with a local web dashboard. The Python
gateway serves both the dashboard and its API on port `8765`. Traffic
enforcement requires Windows, `pydivert`, and Administrator privileges.

## Quick start (Windows)

Open this project folder in VS Code. In an **Administrator PowerShell** terminal:

```powershell
Set-Location "C:\Users\dawer\Downloads\g"
```

First check whether the gateway is already running:

```powershell
Invoke-RestMethod http://127.0.0.1:8765/api/v1/health
```

If it returns `status: ok`, open the dashboard at
<http://127.0.0.1:8765/>. If `enforcement_state` is `active`, packet
enforcement is running too. Do not start a second copy while the existing one
is healthy.

If the health check cannot connect, start the gateway from the elevated
PowerShell terminal:

```powershell
python .\headroom_gateway.py
```

This opens the gateway's Windows status window and starts the web server. Open
<http://127.0.0.1:8765/> in a browser. To run without the status window instead:

```powershell
python .\headroom_gateway.py --headless
```

Keep the terminal open while running headless; press **Ctrl+C** there to stop
the gateway. Closing the status window also stops the regular (non-headless)
process.

## First-time setup

- Python must be installed and available as `python` in PowerShell.
- Install the gateway dependency if needed:

  ```powershell
  python -m pip install pydivert
  ```

- Run the gateway as **Administrator**. Without elevation, the dashboard/API
  may still work, but enforcement will not become `active`.
- On the sign-in screen, create the first account from the gateway PC at
  `http://127.0.0.1:8765/`. The first account becomes the admin. Choose a
  username of 4–20 letters, digits, or underscores and a password of at least
  8 characters containing a letter and a digit.
- The database is stored in `headroom.db` next to the Python file. Keep it to
  preserve accounts and saved policies; do not share or delete it as part of
  routine startup.

## Searching visible TLS server names

The **Traffic** page lists TCP TLS Server Name Indication (SNI) names the
gateway can read from observed ClientHello handshakes. Enter a Wireshark-style
filter:

```text
tls.handshake.extensions_server_name contains "example.com"
tls.handshake.extensions_server_name == "example.com"
```

`contains` searches for a case-insensitive substring; `==` matches the whole
hostname, also case-insensitively. This is metadata only, not decrypted page
content. Encrypted ClientHello (ECH), QUIC/HTTP3, and ClientHello data split
across packets may prevent a name from being detected. Names are held in
memory (up to 5,000 device/name pairs; the latest 100 per device are shown)
and are cleared when the gateway restarts.

On the **Traffic** page, SNI hostnames are grouped under an estimated base
domain. Click the arrow beside a domain to expand it and see the observed
hostnames, device names/IPs, and last-seen times. This grouping uses a small
built-in list of common multi-part public suffixes, so unusual suffixes may be
grouped imperfectly. Known ad/analytics domains are hidden from the default
list as a display-only best-effort filter; turn on **Show likely ad/analytics
domains** to include them. This filter never blocks traffic or removes the
names from the in-memory SNI data.

On the **Devices** and **Traffic** pages, click the arrow beside a device to
expand its observed websites and services. These are visible TLS server
hostnames, not full URLs or confirmed app-process names; encrypted traffic,
QUIC/HTTP3, and VPNs may hide details.

## Troubleshooting

- **Health check fails:** Confirm the terminal is in this project folder and
  the gateway process is still running.
- **Port 8765 is already in use:** Check
  `http://127.0.0.1:8765/api/v1/health` before launching another copy.
- **Enforcement is unavailable or not active:** Confirm Windows, `pydivert`,
  and Administrator privileges, then restart the gateway elevated.
- **Dashboard asks you to sign in:** Sign in with an existing account. If this
  is a fresh database, create the first admin account locally as described
  above.
