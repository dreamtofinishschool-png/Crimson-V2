# Crimson Network Manager Pro v7

## Install (both computers, Windows 10/11)
1. Extract the ZIP.
2. Install Python 3 from python.org.
3. Double-click `Install.bat` (needs internet once). It adds Desktop and Start menu shortcuts.

To remove it, close Crimson and double-click `Uninstall.bat`.

## Use
- PC being helped: **Crimson Agent**. Leave the window open.
- Your PC: **Crimson Controller**, select the computer (or Add by IP), then **Connect to PC**.
- First time: check that the identity on both screens matches.
- The owner reads you the 6-digit code, you type it, they tick permissions and click Allow.
- The owner ends it with **END SESSION NOW** or Ctrl+Alt+F12.

Allow Python through Windows Firewall on **Private networks only** (TCP 8765, UDP 8766).

## Limits
- Trusted home/office LAN only. Never forward these ports to the internet.
- Primary monitor only. No clipboard or audio. One controller per target at a time.
- Files go controller to target only (100 MB max), saved in `CrimsonReceived`.
- Windows blocks input into administrator (UAC) prompts and the lock screen.
- Restart and shutdown wait 30 seconds; `shutdown /a` on the target cancels.
- Private keys are in `%USERPROFILE%\.crimson`, protected by your Windows account.
- Frame rate is a ceiling (1-30), not a promise.

## Alerts
The Automation page sets CPU, RAM, disk and offline alerts. Alerts never control another PC.

## Not included
Unattended remote actions (the owner approves those).

## Tests
- `py test_core.py`: security, permissions, files, alerts.
- `xvfb-run -a python3 e2e_linux.py` (Linux): two processes, real capture and transfer.

Windows input, tray notifications, the installer and the window layouts are untested.

## Build standalone .exe files (no Python on your PCs)
Upload this folder's contents, including `.github`, to a private GitHub repository. Open Actions >
Build Windows apps > Run workflow, then download `Crimson-Windows`.
