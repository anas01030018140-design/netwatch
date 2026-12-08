# NetWatch - per-app network monitor for Linux

Live traffic graph, per-app / per-host / per-protocol / per-country breakdown, usage stats,
LAN scanner, simple firewall and alerts. A root collector service records traffic from boot
into SQLite; the PySide6 window only reads it. Countries come from an offline GeoIP database.
![NetWatch Screenshot](pasted%20file.png)
## Install

| Distro                              | How                                                         |
|-------------------------------------|-------------------------------------------------------------|
| Arch / CachyOS / Manjaro / Endeavour| `tar xf netwatch-*-arch.tar.gz && cd netwatch-arch && makepkg -si` |
| Ubuntu 24.04+ / Debian 13+ / Mint 22+ / Pop!_OS | `sudo apt install ./netwatch_*_all.deb`        |
| Deepin / UOS / Debian 12 / older Ubuntu | `sudo apt install ./netwatch_*-deepin1_all.deb` (pulls PySide6 with pip into a venv; needs internet) |
| Fedora / openSUSE                   | build the rpm: `rpmbuild -ba netwatch.spec` (see netwatch-rpm bundle) |
| Anything else / older Ubuntu        | `bash install.sh` (detects the distro, falls back to a pip venv for PySide6) |

## Use

    netwatch                       # open the window (or search "NetWatch" in the app menu)
    netwatch-show --watch          # live terminal view
    netwatch-update-geoip          # refresh the offline country database
    systemctl status netwatch-collector

VPN active? Traffic is seen on the NIC and on the tunnel; pick one:
`sudo systemctl edit netwatch-collector` -> `[Service]` / `Environment=NETWATCH_IFACES=wlan0`.

Known limits: SNI is read only when the TLS ClientHello fits in one packet; QUIC SNI is
encrypted and DoH hides DNS answers (such hosts show as IPs). The firewall blocks by IP address.

Log (drawing errors, Qt warnings, native crashes): `~/.cache/netwatch/ui.log`
Wayland problems? try `QT_QPA_PLATFORM=xcb netwatch`

Rebuild packages: `packaging/build.sh` (needs dpkg-deb for the .deb).
