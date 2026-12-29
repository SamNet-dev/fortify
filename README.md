<p align="center">
  <h1 align="center">⚡ Fortify</h1>
  <p align="center"><strong>Harden everything. Trust nothing.</strong></p>
  <p align="center">Universal security hardener for proxy & VPN servers</p>
  <p align="center">
    <img src="https://img.shields.io/badge/version-1.0-blue" alt="Version">
    <img src="https://img.shields.io/badge/license-MIT-green" alt="License">
    <img src="https://img.shields.io/badge/platform-Linux-lightgrey" alt="Platform">
    <img src="https://img.shields.io/badge/bash-4.4%2B-orange" alt="Bash">
  </p>
</p>

---

Fortify **detects** the proxy and VPN services on your server, **scores** how well they are protected (0–100, A+ to F), and **hardens** them with ready-made profiles or one setting at a time.

> 💡 **Best practice:** install your proxy or VPN backend first with its official installer, then run `fortify` to harden it. The Deploy menu is there for a quick setup.

---

## 🚀 Quick Install

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/SamNet-dev/fortify/main/install.sh)
```

Then run:

```bash
fortify
```

Nothing on your server changes until you choose something in the menu. To see what a profile would do first:

```bash
fortify --profile paranoid --dry-run
```

---

## 📋 What It Looks Like

```
╔══════════════════════════════════════════════════════════════════╗
║  ⚡ Fortify v1.0  Harden everything. Trust nothing.              ║
║  by Sam — SamNet Technologies                                    ║
╠══════════════════════════════════════════════════════════════════╣
║  [1] ✓ 100  Firewall (nftables) 1 ports open                     ║
║  [2] ⚠  50  SSH :22 (default!) password-auth                     ║
║                                                                  ║
║  Security Score: ███████████████░░░░░ 79/100  [B]                ║
║  ┌──────────────────────────────────────────────────────────┐    ║
║  │ ✗ SSH password authentication enabled (brute-force risk) │    ║
║  │ ⚠ SSH using default port 22 (easy target for scanners)   │    ║
║  │ ✓ Firewall active (nft)                                  │    ║
║  └──────────────────────────────────────────────────────────┘    ║
╠══════════════════════════════════════════════════════════════════╣
║  [d] Deploy  [p] Profile  [b] Backup  [n] Notify                 ║
║  [u] Update  [r] Rescan   [h] Help    [q] Quit                   ║
╚══════════════════════════════════════════════════════════════════╝
```

---

## 🛡️ Supported Backends

| Backend | Hardening | Deploy |
|---------|-----------|--------|
| 🔷 **Xray** — standalone, 3X-UI, Marzban | Geo-blocking, port blocking, BitTorrent, private IPs, ads, sniffing | ✅ VLESS + REALITY, 3X-UI, Marzban |
| 🟡 **sing-box** 1.8 and newer | Route rules, geo-blocking, BitTorrent, private IPs, sniffing | ✅ VLESS + REALITY |
| 🔵 **Hysteria 2** | TLS and password check, ACL for private IPs, SMTP | ✅ With ACME or a self-signed certificate |
| 🟢 **WireGuard** | PresharedKeys, file permissions, peer review, add a client | ✅ With NAT and a first client |
| 🟠 **OpenVPN** | tls-crypt, ciphers, client isolation, DNS leaks | ✅ Through [openvpn-install](https://github.com/angristan/openvpn-install) |
| 🟣 **DNSTT** | SMTP block, closes the open SOCKS port, service check | ✅ Through [dnstm-setup](https://github.com/SamNet-dev/dnstm-setup) |
| 🔐 **SSH** | Key-only login, root login, port, algorithms, fail2ban | — |
| 🧱 **Firewall** | nftables or iptables, IPv4 and IPv6 | — |

**View only:** Hiddify, and Xray or sing-box configs that are split over several files. Fortify scores them but does not change them.

---

## 🎯 Key Features

### 📊 Security Scoring
| Score | Grade |
|-------|-------|
| 90–100 | **A+** |
| 80–89 | **A** |
| 70–79 | **B** |
| 60–69 | **C** |
| 40–59 | **D** |
| 0–39 | **F** |

The score comes from what is really active (`sshd -T`, the loaded firewall rules, the running config), not from what Fortify once wrote.

### 🎯 Security Profiles
| Profile | For |
|---------|-----|
| `paranoid` | Maximum lockdown |
| `public-share` | Configs that you share publicly |
| `reseller` | Many users: anti-abuse first |
| `private-use` | You and your friends |

Your own profile: copy one of the files in `/opt/fortify/profiles/` to a new name. Updates keep it.

### 🧱 Anti-Abuse
- **SMTP blocking** — stops spam from your server (ports 25, 465, 587)
- **BitTorrent blocking** — known ports for the whole server, by protocol inside Xray and sing-box. Matching packet contents is available with iptables only. Encrypted torrents cannot be recognised by anyone.
- **Rate limit and connection limit** per IP address
- **Block list and allow list** — single addresses or ranges

### 🌍 Geo-Blocking (Xray and sing-box)
Blocks **destinations** in a country: users of your proxy cannot open sites there. It does not stop people in that country from connecting to your server. Any two-letter country code works.

### 🔐 SSH
- Key-only login, only after Fortify has found an admin account whose key really works
- Port change with a test: if you do not confirm that you can log in on the new port, the old one comes back
- Weak ciphers, MACs and key exchanges off (on AlmaLinux 8 the crypto policy of the system decides)
- fail2ban jail that follows your port

### 🔥 Firewall
- Own nftables table (`inet fortify`) or own iptables chains, so Docker, fail2ban, ufw and firewalld keep their rules
- When ufw or firewalld is active, ports that Fortify opens are opened there too
- Rules come back after a reboot

### 💾 Backups
- Before every change, with checksums
- `fortify --list-backups`, `fortify --restore <name>`
- A service that does not start with a new config gets its old config back

### 📬 Notifications
Telegram, Discord, or any webhook.

---

## 💻 Command Line

```bash
fortify                          # menu
fortify --scan                   # score and findings
fortify --status                 # one line for monitoring
fortify --json                   # report for scripts
fortify --verify                 # are the firewall rules, SSH config and fail2ban in order?

fortify --profile public-share   # apply a profile
fortify --harden-all             # same as --profile paranoid
fortify --profile paranoid --dry-run   # only show what would change

fortify --deploy                 # install a new backend (needs a terminal)
fortify --backup                 # back up all configs
fortify --list-backups
fortify --restore <name>

fortify --update                 # Fortify and the geo-databases
fortify --update-geodat          # only the geo-databases
fortify --uninstall
```

`fortify --uninstall` removes the firewall rules, scheduled jobs and program files. It asks whether to keep the SSH hardening. Your backups always stay.

---

## 🔒 How Fortify Avoids Locking You Out

- The SSH port is always allowed, before every limit and block rule, also after a flush
- Password login is only switched off when an admin account has a key that sshd would accept, with the settings that apply to that account
- `MaxAuthTries` never goes below 4
- A new SSH config is tested with `sshd -t` before it is loaded, and existing sessions stay open
- After every SSH change Fortify checks again that you and the other admins can still log in, and takes the change back if not
- A restored SSH config that does not answer is undone
- Ctrl-C or a lost connection cannot stop a change halfway

No tool can promise that nothing goes wrong. Keep a second session or your provider's console open when you change SSH.

---

## 🖥️ Requirements

- A Linux server with `root` access and Bash 4.4 or newer
- systemd is needed for Deploy. The rest also works with OpenRC, with less testing.
- Missing tools (`jq`, `nftables`, `fail2ban`, …) are installed when they are needed

**Tested on:** Ubuntu 20.04, 22.04, 24.04 and 26.04 · Debian 12 and 13 · AlmaLinux 8 and 9 · Fedora 41

---

## 🧪 Tests

The tests change the firewall, SSH and services of the machine they run on. **Use a throwaway VM or container.** Only `unit_test.sh` is safe anywhere.

```bash
bash tests/unit_test.sh
export FORTIFY_TEST_SANDBOX=1          # "yes, this machine can be thrown away"
bash tests/cli_test.sh                 # commands, dry-run, notifications
bash tests/firewall_test.sh            # real packets; FW=iptables for the other backend
bash tests/ssh_test.sh                 # real logins
bash tests/xray_test.sh                # also: singbox, hysteria, wireguard, openvpn
bash tests/deploy_test.sh xray         # installs a backend and connects a client to it
bash tests/install_test.sh             # install, update, uninstall
bash tests/reboot_test.sh prepare      # reboot, then: reboot_test.sh check
python3 tests/tui_test.py basic        # every menu through a real terminal
```

---

## 📁 Project Structure

```
fortify.sh        Menu, command line, help pages
install.sh        Installer (also used by updates)
core/             utils, tui, firewall, backup, loader, scorer, notify, deployer, updater
modules/          One file per service; _template.sh shows how to add one
profiles/         Security profiles
data/             Port lists, geo lists, log rotation
fail2ban/         Optional fail2ban filter for the Xray access log
tests/            See above
```

---

## 📝 License

MIT License — see [LICENSE](LICENSE) for details.

---

## 👤 Author

**Sam — SamNet Technologies**

- GitHub: [github.com/SamNet-dev](https://github.com/SamNet-dev)

---

<p align="center">
  <strong>⚡ Harden everything. Trust nothing.</strong>
</p>
