# Rusmit

**Fast, native, open-source macOS dual-pane file transfer client & cloud storage manager built in 100% Rust (GPUI).**

[![Latest Release](https://img.shields.io/github/v/release/KirsiYin/rusmit?label=release)](https://github.com/KirsiYin/rusmit/releases/latest)
[![Platforms](https://img.shields.io/badge/platforms-macOS%20%7C%20Windows%20%7C%20Linux-black)](https://github.com/KirsiYin/rusmit/releases/latest)
[![Rust](https://img.shields.io/badge/rust-1.85%2B%20(2024)-orange)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](Cargo.toml)

Rusmit is a lightweight, GPU-accelerated **SFTP, FTP/FTPS, WebDAV, Amazon S3, Backblaze B2, Azure Blob, and Dropbox client for macOS** — built as a modern, open-source alternative to Transmit, ForkLift, Cyberduck, and FileZilla. It ships both a native desktop app (`Rusmit.app`) and a scriptable automation CLI (`rusmit-cli`).

<p align="center">
  <img src="docs/rusmit.png" alt="Rusmit dual-pane file transfer client browsing Local and Dropbox side by side" width="900" />
</p>

---

## What Is Rusmit For?

Use Rusmit whenever you need to browse, upload, download, edit, or synchronize files between your Mac, remote servers, object storage buckets, and cloud drives in one unified dual-pane workspace:

- **Developers & Sysadmins:** Manage remote Linux servers over **SFTP** (SSH keys, `~/.ssh/config`, `ProxyCommand`, `known_hosts`), edit remote config files directly in your editor, and deploy folders recursively without leaving a single window.
- **Cloud & DevOps Workflows:** Browse and transfer files on **Amazon S3**, S3-compatible storage (**MinIO**, **Cloudflare R2**), **Backblaze B2** (Native API v4, Master & Restricted Application Keys), and **Microsoft Azure Blob Storage** with multipart uploads and path-style endpoints.
- **Everyday Cloud & Web Hosting:** Connect to **Dropbox** with 1-click OAuth 2.0 PKCE sign-in (automatic token refresh) or manage websites over **FTP / FTPS Explicit** and **WebDAV / WebDAV HTTPS**.
- **Automation & Scripting:** Run headless transfers, folder syncs, and server checks from shell scripts or CI using `rusmit-cli`.

---

## Key Features

- **Dual-Pane Native macOS UI (GPUI):** Side-by-side local & remote browsing with tabs, List / Icon / Column (Miller) / Cover Flow views, quick filter, Places sidebar, Quick Look (`⌘Y`), and local **Open / Open With…**.
- **Reliable Transfers & Recursive Folders:** Transfer files and nested folder trees across **Local ↔ Remote**, **Remote ↔ Remote (relay)**, and **Local ↔ Local** with an Activity Queue HUD, pause/resume, bandwidth throttling, skip rules, conflict resolution (`Ask`, `Overwrite`, `Skip`, `KeepBoth`, `Resume`), and automatic reconnection after network drops.
- **Built-in Productivity Tools:** Remote file editor (edit locally & save back automatically), Batch Rename (6 modes), Folder Sync, AES-256 ZIP archiving, file checksums, and macOS Keychain-backed Favorites & Groups.
- **Companion CLI (`rusmit-cli`):** Scriptable commands (`protocols`, `validate-url`, `connect`, `ls`, `get`, `put`, `sync`, `fxp`, `favorites`, `raw`) with recursive folder support and JSON output.

---

## Download & Install (macOS, Windows, Linux)

Download the latest prebuilt binaries from [GitHub Releases](https://github.com/KirsiYin/rusmit/releases/latest) (automatically built for macOS, Windows, and Linux via GitHub Actions):

- **macOS (Apple Silicon `arm64`):** Unzip `Rusmit-vX.Y.Z-macos-arm64.zip` and drag `Rusmit.app` into `/Applications/`. If macOS Gatekeeper prompts on first launch (ad-hoc signed, not notarized), run:
  ```bash
  xattr -cr /Applications/Rusmit.app
  ```
- **Windows (`x86_64`):** Unzip `Rusmit-vX.Y.Z-windows-x86_64.zip` and run `rusmit.exe` (or `rusmit-cli.exe`).
- **Linux (`x86_64`):** Extract `Rusmit-vX.Y.Z-linux-x86_64.tar.gz` and run `./rusmit` (or `./rusmit-cli`).

---

## Supported Protocols

### Verified Protocols (Enabled in UI — Tested Live / Docker Testbed)

These protocols are active in the UI and verified against real services or live Docker containers (`infra/docker/docker-compose.yml`):

| Protocol | Status | Notes |
| --- | --- | --- |
| **SFTP** | Verified (Live & Docker) | SSH2 over `rusmit-ssh`, SSH keys, `~/.ssh/config`, `ProxyCommand`, `known_hosts`, auto-reconnect |
| **Dropbox** | Verified (Live) | Dropbox API v2, OAuth 2.0 PKCE (`x-rusmit-oauth://callback` or Copy-Code), Keychain auto-refresh |
| **Backblaze B2** | Verified (Live) | B2 Native API v4 (`api.backblazeb2.com`), Master / Unrestricted / Restricted Application Keys, large file multipart upload, folder copy/rename |
| **FTP / FTPS Explicit** | Verified (Docker `pure-ftpd`) | Plain FTP & Explicit TLS + 11 directory listing dialect parsers (`MLSx`, `UNIX`, `NT`, `VMS`, etc.) |
| **WebDAV / WebDAV HTTPS** | Verified (Docker Apache `mod_dav`) | Full WebDAV CRUD & streaming transfers |
| **Amazon S3 & S3-Compatible** | Verified (Docker `minio`) | AWS SigV4, multipart uploads, path-style addressing (works with AWS S3, MinIO, Cloudflare R2) |
| **Microsoft Azure Blob Storage** | Verified (Docker `azurite`) | Shared Key auth & Blob CRUD |

### Incoming Protocols (Disabled in UI — Mock-Tested Only)

The protocols below have driver scaffolding and in-process mock tests in `rusmit-protocols`, but have **not yet been verified against live services**. They remain disabled in the UI until real-world verification is completed:

- **Google Drive** *(incoming)*
- **Microsoft OneDrive & OneDrive for Business** *(incoming)*
- **Box** *(incoming)*
- **Microsoft Azure File Shares** *(incoming)*
- **FTPS Implicit** *(incoming)*
- **Amazon S3 IAM Role (STS)** & **DreamObjects** *(incoming)*
- **OpenStack Swift / Rackspace Cloud Files** *(incoming)*

---

## Build, Test & Package from Source

### 1. Local Dropbox OAuth2 Configuration (Optional)

Copy `.env.example` to `.env` (`.env` is gitignored) and configure your own Dropbox App Key before building locally:

```bash
cp .env.example .env
# Edit .env and set DEFAULT_DROPBOX_CLIENT_ID=<your_dropbox_app_key>
```

### 2. Local Multi-Protocol Docker Testbed (Optional)

Start the loopback-only (`127.0.0.1`) containers for live SFTP, FTPS, MinIO S3, WebDAV, and Azurite integration tests:

```bash
docker compose -f infra/docker/docker-compose.yml up -d --wait
docker compose -f infra/docker/docker-compose.yml ps
```

### 3. Verify, Test & Package `Rusmit.app`

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
RUSMIT_ISOLATED=1 cargo test --workspace
cargo run -p rusmit-gpui --bin package-app -- --fast
open target/bundle/Rusmit.app
cargo run -p rusmit-cli -- protocols --json
```

---

## Architecture (`Engine-first + GPUI`)

Rusmit separates its asynchronous protocol, transfer queue, folder synchronization, favorites, and CLI engine from the native GPU-accelerated GPUI desktop interface:

```text
.
├── Cargo.toml                              # 10-crate Rust workspace manifest
├── rust-toolchain.toml                     # Pinned stable toolchain + rustfmt + clippy
├── .env.example                            # Local build OAuth2 defaults template
├── crates/
│   ├── rusmit-core/                        # RusmitError, CancellationToken, TranscriptSink, Encoding, Zip, Trust, Predicates
│   ├── rusmit-vfs/                         # VfsNode, FilePermissions, ConflictMode, VfsPath, LocalFileManager, FsWatcher, ChecksumStream
│   ├── rusmit-ssh/                         # OpenSSH config parser, ProxyCommand/Jump, Keys/PKCS#11, known_hosts/SSHFP, PortForward
│   ├── rusmit-protocols/                   # RemoteConnection trait, protocol drivers, REST backoff, 11 FTP dialect parsers
│   ├── rusmit-queue/                       # ConnectionPool, BandwidthThrottle, ActivityQueue, ConflictResolver, FXP planner
│   ├── rusmit-sync/                        # Folder comparison/sync engine + user-owned AES-GCM config vault
│   ├── rusmit-favorites/                   # Favorites, Places, and History persistence, URL action parser, and Bonjour mDNS discovery
│   ├── rusmit-cli/                         # Scriptable CLI (protocols, validate-url, connect, ls, get, put, sync, fxp, favorites, raw)
│   ├── rusmit-gpui/                        # Native macOS GPUI dual-pane client + package-app .app bundler
│   └── rusmit-testkit/                     # 5-scenario verification harness, mock protocol servers, and Docker smoke suite
└── infra/
    └── docker/                             # Local OrbStack/Docker testbed (SFTP, FTPS, MinIO S3, WebDAV, Azurite)
```
