# Rusmit

**Rusmit** (`target/bundle/Rusmit.app`, bundle ID `dev.rusmit.app`) is a 100% Rust dual-pane file transfer client and scriptable automation CLI built on an **`Engine-first + GPUI`** architecture for macOS.

## Architecture (`Engine-first + GPUI`)

Rusmit separates its asynchronous protocol, transfer queue, folder synchronization, favorites, and CLI engine from the native GPU-accelerated GPUI desktop interface:

1. **Engine & Protocol Core** (`rusmit-core`, `rusmit-vfs`, `rusmit-ssh`, `rusmit-protocols`, `rusmit-queue`, `rusmit-sync`, `rusmit-favorites`, `rusmit-cli`)
2. **Native macOS GPUI Application** (`rusmit-gpui`, dual-pane workspace, tabs, virtualized file browser, Quick Look, remote editor, activity queue HUD, and `.app` packager)
3. **End-to-End Verification & Multi-Protocol Testbed** (`rusmit-testkit`, 5-scenario behavioral harness, mock servers, and live container smoke tests)

### Workspace Layout

```text
.
├── Cargo.toml                              # 10-crate Rust workspace manifest
├── rust-toolchain.toml                     # Pinned stable toolchain + rustfmt + clippy
├── crates/
│   ├── rusmit-core/                        # RusmitError, CancellationToken, TranscriptSink, Encoding, Zip, Trust, Predicates
│   ├── rusmit-vfs/                         # VfsNode, FilePermissions, ConflictMode, VfsPath, LocalFileManager, FsWatcher, ChecksumStream
│   ├── rusmit-ssh/                         # OpenSSH config parser, ProxyCommand/Jump, Keys/PKCS#11, known_hosts/SSHFP, PortForward
│   ├── rusmit-protocols/                   # 11 protocol families, RemoteConnection trait, REST backoff, 11 FTP dialect parsers
│   ├── rusmit-queue/                       # ConnectionPool, BandwidthThrottle, ActivityQueue, ConflictResolver, FXP planner
│   ├── rusmit-sync/                        # Folder comparison/sync engine + user-owned AES-GCM config vault
│   ├── rusmit-favorites/                   # Favorites, Places, and History persistence, URL action parser, and Bonjour mDNS discovery
│   ├── rusmit-cli/                         # Scriptable CLI (protocols, validate-url, connect, ls, get, put, sync, fxp, favorites, raw)
│   ├── rusmit-gpui/                        # Native macOS GPUI dual-pane client + package-app .app bundler
│   └── rusmit-testkit/                     # 5-scenario verification harness, mock protocol servers, and Docker smoke suite
└── infra/
    └── docker/                             # Local OrbStack/Docker testbed (SFTP, FTPS, MinIO S3, WebDAV, Azurite)
```

### Supported Protocols (Verified Live / Docker Testbed)

The following protocols are enabled in the UI and have been verified against real services or live Docker servers (`infra/docker/docker-compose.yml`):

1. **SFTP** — SSH2 subsystem over `rusmit-ssh` *(verified live & with Docker `atmoz/sftp`)*
2. **Dropbox** — Dropbox API v2 with OAuth 2.0 PKCE, macOS `x-rusmit-oauth://callback`, and automatic token refresh *(verified live)*
3. **FTP / FTPS Explicit** — Plain FTP and Explicit TLS + 11 directory listing dialect parsers (`MLSx`, `UNIX`, `NT`, `VMS`, `OS/400`, `NetWare`, `MacOS`, `VanDyke`, `DiskXtender`, `Connect:Enterprise`, `NLST`) *(verified with Docker `stilliard/pure-ftpd`)*
4. **WebDAV / WebDAV HTTPS** — Standard WebDAV CRUD *(verified with Docker Apache `httpd` `mod_dav`)*
5. **Amazon S3 & S3-Compatible (MinIO, R2, etc.)** — SigV4, multipart uploads, path-style addressing *(verified with Docker `pgsty/minio`)*
6. **Microsoft Azure Blob Storage** — Shared Key / Blob CRUD *(verified with Docker `azurite`)*

### Incoming Protocols (Disabled in UI — Mock-Tested Only)

The protocols below have protocol driver scaffolding and in-process mock tests in `rusmit-protocols`, but have **not yet been verified against live services**, so they are currently disabled in the UI until end-to-end verification is completed:

- **Google Drive** *(incoming)*
- **Microsoft OneDrive & OneDrive for Business** *(incoming)*
- **Box** *(incoming)*
- **Backblaze B2** *(incoming)*
- **Microsoft Azure File Shares** *(incoming)*
- **FTPS Implicit** *(incoming)*
- **Amazon S3 IAM Role (STS)** & **DreamObjects** *(incoming)*
- **OpenStack Swift / Rackspace Cloud Files** *(incoming)*

---

## Build, Test & Package

### Local OAuth2 Configuration (Optional — for Dropbox)

Copy `.env.example` to `.env` (`.env` is gitignored) and set your Dropbox App Key before building locally:

```bash
cp .env.example .env
# Edit .env and set DEFAULT_DROPBOX_CLIENT_ID=<your_dropbox_app_key>
```

### Live Docker Testbed

Start the local multi-protocol containers (`127.0.0.1` loopback-only) for live protocol integration tests:

```bash
docker compose -f infra/docker/docker-compose.yml up -d --wait
docker compose -f infra/docker/docker-compose.yml ps
```

### Verify, Test & Package `Rusmit.app`

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
RUSMIT_ISOLATED=1 cargo test --workspace
cargo run -p rusmit-gpui --bin package-app -- --fast
open target/bundle/Rusmit.app
cargo run -p rusmit-cli -- protocols --json
```
