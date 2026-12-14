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

### Supported Protocol Families (11)

1. **FTP / FTPS** (Plain FTP, Explicit TLS, Implicit TLS + 11 directory listing dialect parsers: `MLSx`, `UNIX`, `NT`, `VMS`, `OS/400`, `NetWare`, `MacOS`, `VanDyke`, `DiskXtender`, `Connect:Enterprise`, `NLST`)
2. **SFTP** (SSH2 subsystem over `rusmit-ssh`)
3. **WebDAV / WebDAV HTTPS**
4. **Amazon S3 & S3-Compatible** (SigV4, IAM Role STS, DreamObjects, MinIO)
5. **Backblaze B2**
6. **Microsoft Azure Blob & File Shares**
7. **OpenStack Swift / Rackspace Cloud Files**
8. **Google Drive**
9. **Dropbox**
10. **Box**
11. **Microsoft OneDrive & OneDrive for Business**

---

## Build, Test & Package

Start the local multi-protocol containers (`127.0.0.1` loopback-only) for live protocol integration tests:

```bash
docker compose -f infra/docker/docker-compose.yml up -d --wait
docker compose -f infra/docker/docker-compose.yml ps
```

Verify, test, and package `Rusmit.app`:

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
RUSMIT_ISOLATED=1 cargo test --workspace
cargo run -p rusmit-gpui --bin package-app -- --json
open target/bundle/Rusmit.app
cargo run -p rusmit-cli -- protocols --json
```
