<p align="center">
  <img src="logo.png" alt="Captun logo: a ship's helm drawn as a network" width="128">
</p>

<h1 align="center">Captun</h1>

<p align="center">
  <b>Wi-Fi hotspot and internet sharing, with a captain at the helm.</b><br>
  Share your computer's internet, VPN or proxy with phones, TVs and other devices,<br>
  over a Wi-Fi hotspot, a network cable or USB, and decide where each device's traffic goes.
</p>

<p align="center">
  Windows · Linux · macOS (in progress) — a desktop app, and a web version for servers and phones. Written in Rust.
</p>

---

**Captun** (*captain* + *tun*) turns your computer into a smart hotspot. Phones,
laptops, smart TVs and game consoles connect to it, and you steer every
device: straight to the internet, through a VPN, or through a proxy, with your
own rules, ad and tracker blocking, and speed limits. You can also share
your computer's internet with an Android phone over a USB cable, without
root and without installing any app on the phone. On a server or a Raspberry
Pi with no screen, Captun runs as a service that you manage from any browser,
your phone's included.

> **Status:** under active development. There is no release yet; you can build
> it from source (see [Build from source](#build-from-source)).

## Screenshots

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/screenshots/home.png" alt="Home: the big wheel that starts and stops sharing, the way to share (Wi-Fi hotspot, USB to phone or cable), the Wi-Fi name and password, and the way devices go out">
      <p align="center"><b>Home</b>: start sharing over Wi-Fi, USB or a cable</p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/screenshots/devices.png" alt="Devices: each device with its kind, maker, address and speed, and tags such as an allowance used up or a pause until a set time">
      <p align="center"><b>Devices</b>: who is online, their speeds, allowances and pauses</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/screenshots/device-settings.png" alt="A device's settings: its name, group, outbound, DNS server and internet hours, whether its connections are recorded, its speed limit and its data allowance">
      <p align="center"><b>A device's settings</b>: outbound, internet hours, limits</p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/screenshots/usage.png" alt="Usage: what all devices downloaded and uploaded each day of the last week, as a chart">
      <p align="center"><b>Usage</b>: per hour or day, saved as a spreadsheet</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/screenshots/outbound.png" alt="Outbound: the ways out (this computer's internet, a VPN link, a proxy), each with how fast it answers or that it is not working, and a VPN whose devices moved to its backup">
      <p align="center"><b>Outbound</b>: VPN links and proxies, checked all the time</p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/screenshots/web-sign-in.png" alt="The web version's sign-in page in a browser, asking for the admin password">
      <p align="center"><b>The web version</b>: the same app in any browser</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/screenshots/capture.png" alt="Capture: a recorded device's connections as they happen, each with its time, device, website, result (closed, open, blocked, failed) and how much it downloaded">
      <p align="center"><b>Capture</b>: a device's connections, live</p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/screenshots/capture-details.png" alt="One connection's details: the website and how it was learned, the result, the rule that decided, the outbound, the time to connect, what it carried, and the device">
      <p align="center"><b>A connection's details</b>, saved for Wireshark if you like</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/screenshots/other-devices.png" alt="Settings, Manage from other devices: a switch to open Captun in a browser on other devices, a password and a port, a second switch for devices on Captun's own network, and the addresses to open once it is running">
      <p align="center"><b>Manage from other devices</b>: one switch and a password</p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/screenshots/other-devices-qr.png" alt="One of those addresses as a QR code for a phone's camera, with the address beside it">
      <p align="center"><b>On your phone</b>: scan the code, sign in</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/screenshots/proxy.png" alt="The Proxy page: a switch to let devices and apps use Captun as their proxy, who can use it, the port, the kinds of proxy (SOCKS5 and HTTP) and an optional name and password">
      <p align="center"><b>Proxy server</b>: one switch, without joining the hotspot</p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/screenshots/proxy-running.png" alt="The Proxy page while it runs: this computer's addresses and the port to enter on a device, the kind of proxy, the sign-in, and the device that is using it">
      <p align="center"><b>On the device</b>: enter this address and port</p>
    </td>
  </tr>
</table>

<sub>The screenshots show made-up devices and addresses.</sub>

## What you can do with Captun

- **Share a VPN with devices that cannot run one.** Connect your PC to a VPN
  or proxy once, and your smart TV, console or a guest's phone uses it through
  the hotspot.
- **Give a phone internet over USB.** No mobile data, no Wi-Fi? Plug the
  Android phone into your computer and it goes online through it (reverse
  tethering).
- **Use it without joining the hotspot.** Turn on the proxy server and enter
  this computer's address as the proxy on a phone, a laptop or in a single
  app: it goes online through Captun, under the same rules and outbounds.
- **Run a hotspot with your own rules.** Block ads and trackers for every
  device, keep some websites off-limits, or send only certain websites
  through a proxy.
- **Keep an eye on every device.** See who is connected and how much each
  one uses, approve new devices before they get online, block one, or set a
  speed limit.
- **Run it on a server or a Raspberry Pi.** No screen needed: Captun runs as a
  service that starts with the computer, and you manage it from any browser.

## Features

- **Wi-Fi hotspot** with your own network name and password, and a QR code
  that phones scan to join without typing.
- **Cable sharing:** give devices on a network cable, a switch or access
  points (or a USB network adapter) your internet, with addresses handed out
  automatically (DHCP). One click on Home, next to Wi-Fi and USB.
- **USB to phone (reverse tethering)** for Android: no root, no app on the
  phone; Captun has adb built in. Captun only *gives* internet and never uses
  the phone's.
- **Proxy server:** a device on your network, or a single app, goes online
  through Captun by naming this computer as its HTTP or SOCKS5 proxy (one
  port for both), without joining the hotspot. It is a device like any
  other: it shows up in the device list and gets its own rules, outbound,
  limits and allowance, and the names it asks for go through Captun's DNS
  and blocklist. Off until you turn it on (**Proxy**), with a name and
  password if you like; it answers only devices on your own networks, or
  only this computer if you choose that. It carries websites and apps
  (TCP), not calls and games that need UDP.
- **Device list:** every connected device, with its maker and kind (phone,
  laptop, TV…), its traffic, approval, blocking and a device limit. Pause a
  device's internet for 15 minutes, an hour or until morning, or give it
  internet hours (no internet at night).
- **Per-device outbound:** each device or group goes out the way you choose:
  - any network adapter of your computer (Ethernet, Wi-Fi, a VPN adapter),
  - a **SOCKS5**, **HTTP** or **HTTPS proxy** (chains supported),
  - a **VPN link** you paste: **VLESS** (including REALITY), **VMess**,
    **Trojan**, **Shadowsocks** and **Hysteria2**, run by the bundled
    [Xray-core](https://github.com/XTLS/Xray-core).

  Every outbound is checked every 30 seconds, with how fast it answers; give
  one a backup, and its devices move to the backup while it is not working.
- **Rules:** by device, website name, address range, port, protocol and time
  of day; online blocklists (updated only when you press "Update lists");
  ready-made rules for ad blocking and popular apps.
- **Its own DNS server:** cache, blocklist, custom answers, DNS servers over
  UDP, TCP, DNS over TLS (DoT) or DNS over HTTPS (DoH), per device, and an
  option to make devices use it.
- **Speed limits and data allowances** per device, per group or for every
  device (for example 2 GB a day, then slowed down), and a **Usage** page
  that shows what each device used per hour or per day, and saves it as a CSV
  file for a spreadsheet (for example a monthly report per device).
- **What devices can reach:** keep them away from this computer, from each
  other or from your home network.
- **Capture:** record a device, and every website and app connection it
  opens shows up live, as it happens: where it went, whether it was let
  through and why, which way it went out and how much it carried. Filter,
  open a connection's details, and save what you see as a spreadsheet, as
  JSON or as a file for [Wireshark](https://www.wireshark.org/). Kept in
  memory only; cookies, sign-ins and what forms send are never kept.
- **A desktop app** that starts and talks to the Captun service for you, and
  tells you (as desktop notifications) when a new device joins or waits to be
  allowed, when a device has used 80% or all of its allowance, and what was
  used last week.
- **Starts with the computer**, if you like (Settings → General → **Start
  with the computer**): Captun's service then runs as a service of the
  system (a Windows service, or a systemd unit on Linux), keeps its settings
  itself and turns sharing on when the computer starts, with nobody signed
  in and the app closed. Only your account and administrators can manage it.
- **A web version:** the same pages in any browser, for a computer without a
  screen or to manage Captun from your phone. It signs you in with an admin
  password, uses HTTPS, and runs without the service's rights. In the desktop
  app it is one switch, off until you turn it on (Settings → General →
  **Manage from other devices**): choose a password, then open the address
  the app shows, or scan its QR code. It answers only devices on your own
  networks, and devices on Captun's own hotspot only if you let them.

Planned: HTTPS inspection that works **only with the explicit consent of the
device's user**, given on the device itself (it is not active in this
version).

## How it works

```
 phone ─┐                         ┌─ direct (any network adapter)
 TV    ─┼─ hotspot / cable / USB ─┤  Captun: rules, DNS, limits  ├─ VPN link (VLESS, VMess, Trojan, …)
 laptop ┘                         └─ SOCKS5 / HTTP(S) proxy
```

A small service with administrator rights runs the hotspot, the DNS server
and a packet engine that decides, connection by connection, which way each
device's traffic goes. The desktop app, or the web version in a browser,
shows what is happening and changes the settings. On Windows the engine captures devices' traffic with
[WinDivert](https://github.com/basil00/WinDivert); on Linux it uses a TUN
network adapter and policy routing. The full design is in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Platforms

| | Windows | Linux | macOS |
|---|---|---|---|
| Wi-Fi hotspot | ✅ | ✅ NetworkManager or hostapd | the system's Internet Sharing |
| Cable sharing | ✅ | ✅ | not tested yet |
| USB to phone (Android) | ✅ | ✅ | not tested yet |
| Per-device outbounds and limits | ✅ | experimental | planned |
| Web version (manage from a browser) | planned | ✅ `captun-server` package | planned |

macOS code builds but has not run on a Mac yet. Captun also runs in a
container on newer MikroTik routers (RouterOS 7, ARM64 or x86); that is
experimental and has only been tried on a virtual router. Details:
[Platform status](docs/ARCHITECTURE.md#platform-status).

### Managing Captun from a browser

On a computer with a desktop, Captun is an app. On one without (a server, a
Raspberry Pi with a 64-bit system, a mini PC), install the **captun-server**
package instead (`.deb` or `.rpm`, for x86-64 or ARM64): it runs Captun as
system services that start with the computer, managed from any browser at
`https://<the computer's address>:7373`. The page is the app's own.

Set its admin password first, either on the computer itself:

```bash
sudo -u captun captun-web --data-dir /var/lib/captun-web --set-password
```

or by opening the page from the computer itself, which may set the first
password: over SSH, `ssh -L 7373:127.0.0.1:7373 <computer>` and then open
`https://localhost:7373`. The certificate is one Captun made itself, so the
browser asks to trust it the first time.

## Build from source

You need Rust (stable; MSVC on Windows), Node.js 20 or newer and a C compiler
(libusb and ring are compiled from source: MSVC brings one on Windows, the
Xcode command line tools on macOS, gcc or clang on Linux). On Linux also
`libwebkit2gtk-4.1-dev`.

```bash
node scripts/fetch-xray.mjs        # once: pinned, checksum-verified Xray-core for VPN links
node scripts/fetch-windivert.mjs   # once, Windows: the packet capture driver
cargo build -p captun-daemon
cd apps/desktop && npm install && npx tauri dev
```

`node scripts/release.mjs` builds an installer with the service and Xray-core
next to the app. On Windows it installs for all users in
`C:\Program Files\Captun` and asks for administrator approval once. On Linux it
makes a `.deb`, an `.rpm` and an AppImage. Build them on the oldest system
they should run on, as a program asks for the C library of the system it was
built on: built on Ubuntu 22.04, they run on Ubuntu 22.04, Debian 12, Fedora 37
and newer.

The app starts the service itself (with UAC on Windows, polkit on Linux, the
administrator prompt on macOS). Settings are saved encrypted, readable only
by your account on that computer. Every option is described in
[config/captun.example.toml](config/captun.example.toml).

<details>
<summary>Running the service by hand</summary>

```bash
# Windows (elevated prompt; `whoami /user` shows your SID): the app's key goes
# in the service's data folder, %ProgramData%\Captun, readable by that account
target\debug\captun-daemon.exe --allow-user <your SID>
# Linux and macOS: the app's key goes beside the service's socket, in
# /run/captun (Linux) or /var/run/captun (macOS), for the account that ran sudo
sudo target/debug/captun-daemon
```

Run this way, the service reads a plain config file:
`%ProgramData%\Captun\captun.toml` on Windows, `/etc/captun/captun.toml` on
Linux, `/Library/Application Support/Captun/captun.toml` on macOS, or the file
given with `--config`.
</details>

## What Captun needs on each system

- **Windows:** the installer brings Xray-core and WinDivert (its driver is
  signed by Microsoft); libusb is built into the service. If Windows has no
  driver for the phone's USB debugging connection, the installer adds
  Captun's own, made and signed on your computer for your computer alone,
  and removes it when Captun is uninstalled. See
  [USB driver for phones on Windows](docs/ARCHITECTURE.md#usb-driver-for-phones-on-windows).
- **Linux:** the `.deb` and `.rpm` packages install `ip` (iproute2),
  `iptables`, `iw`, `hostapd` and `sysctl` (procps), and recommend
  NetworkManager and dnsmasq. With the AppImage, install them yourself, for
  example `sudo apt install iproute2 iptables iw hostapd procps network-manager dnsmasq-base`.
- **macOS:** nothing to install.

More in [What Captun needs on each system](docs/ARCHITECTURE.md#what-captun-needs-on-each-system).

## FAQ

**Can I share my VPN connection over a Wi-Fi hotspot?**
Yes. Choose the VPN's network adapter, a proxy, or paste a VPN link (VLESS,
VMess, Trojan, Shadowsocks, Hysteria2) as the outbound for a device or for
everyone.

**Does USB tethering to the phone need root or an app?**
No. Turn on USB debugging on the Android phone and plug it in; Captun's
built-in adb does the rest. The phone uses your computer's internet, never
the other way round.

**Can different devices use different connections?**
Yes. Every device or group can have its own outbound, its own DNS servers,
its own speed limit and its own data allowance, and rules can send single
websites another way.

**Does Captun read my devices' traffic?**
No. It routes traffic and reads only what it needs to apply your rules (such
as the website name a connection asks for). Contents stay encrypted. The
planned HTTPS inspection will work only for a device whose user has agreed
to it on that device.

## Bundled third-party software

Installers include [Xray-core](https://github.com/XTLS/Xray-core) (MPL-2.0),
unmodified, at the version pinned in [scripts/xray.lock.json](scripts/xray.lock.json);
its source is available from that repository at the same tag.

The service includes [libusb](https://github.com/libusb/libusb) 1.0.27
(LGPL-2.1), compiled in from the copy of its source that the
[`libusb1-sys`](https://crates.io/crates/libusb1-sys) 0.7.0 crate carries; the
built-in adb uses it to talk to phones over USB. libusb's own source is
available from its repository at the tag v1.0.27.

Windows installers also include [WinDivert](https://github.com/basil00/WinDivert)
(LGPL-3.0 or GPL-2.0), unmodified, at the version pinned in
[scripts/windivert.lock.json](scripts/windivert.lock.json): the packet capture
driver Captun uses on Windows. Its driver carries Microsoft's Windows Hardware
Compatibility signature.

The app names devices' makers from the IEEE Registration Authority's public
list of hardware address prefixes (MA-L).

## License

Captun is released under the [MIT License](LICENSE). The third-party software
listed above keeps its own license.

---

<sub>Keywords: Wi-Fi hotspot manager,
internet sharing, share VPN over hotspot, reverse tethering, USB tethering
Android without root, per-device routing, SOCKS5 proxy sharing, Xray, V2Ray,
VLESS, Shadowsocks, DNS ad blocker, Windows mobile hotspot, Linux hotspot,
web interface, Raspberry Pi, headless server, data usage limits per device.</sub>
