# Sentinel support matrix

Build targets, cross-compilation, runtime support, and the `libyara` feature's
interaction with musl. Verified 2026-12-15 on the dev host (CachyOS x86_64,
OpenSSL 4.1.1, zig 0.17.1).

## 1. Build targets

Release binaries, workspace default features (no `libyara`):

| Target | Libc | sentinel-server | sentinel-agent | Verification |
|---|---|---|---|---|
| `x86_64-unknown-linux-gnu` | glibc | dev default | dev default | build + 134/134 tests + full e2e/soak |
| `x86_64-unknown-linux-musl` | musl static | 29.5 MB | 5.8 MB | build + runtime smoke (health 200) |
| `aarch64-unknown-linux-musl` | musl static | 24.4 MB | 5.0 MB | cross-build + ELF inspection |
| `armv7-unknown-linux-musleabihf` | musl static | 23.3 MB | 4.8 MB | cross-build + ELF inspection |

All musl binaries are statically linked (`file`: "statically linked"; `ldd`:
"not a dynamic executable") and stripped by zig cc. aarch64/armv7 are
build-verified only — the dev host has no qemu-user; run them on real hardware
or add qemu-user to extend the matrix.

## 2. Cross-compilation toolchain (rootless)

No system `musl-gcc` or sudo needed: zig doubles as the C cross-compiler for
the C dependencies (rusqlite-bundled sqlite3.c, ring), and cargo-zigbuild
wires it into cargo.

```sh
rustup target add x86_64-unknown-linux-musl \
                 aarch64-unknown-linux-musl \
                 armv7-unknown-linux-musleabihf
cargo install cargo-zigbuild
# zig >= 0.17 on PATH (dev host: ~/.local/opt/zig)
PATH="$HOME/.local/opt/zig:$PATH" \
  cargo zigbuild --release --workspace --target <triple>
```

Package the cross artifacts like any other build: `cargo deb --target <triple>`
/ `cargo generate-rpm --target <triple>` (see README § Packaging).

## 3. The `libyara` feature on musl

yara-x (the default scan engine) is pure Rust — every target above builds it
unchanged. The optional `libyara` fallback engine (G3) vendors libyara 4.5.5
via the `libyara` cargo feature, which compiles C and links OpenSSL for the PE
authenticode parser:

- **gnu targets**: works out of the box against the host OpenSSL.
- **musl targets**: zig's musl sysroot has no OpenSSL headers →
  `openssl/crypto.h file not found` in the yara-sys cc build. Fix: disable
  libyara's OpenSSL dependency with
  `YARA_CRYPTO_LIB=*** cargo zigbuild --release -p sentinel-server
  --features sentinel-server/libyara --target x86_64-unknown-linux-musl`.
  The hash module stays; the PE authenticode (signature-verification) parser
  is the only loss. Verified: builds (29.9 MB static) and the fallback engine
  routes incompatible rules at runtime ("libyara fallback engine active:
  2 rule(s) routed away from yara-x").
- **musl + full OpenSSL**: build OpenSSL for musl and point
  `YARA_OPENSSL_DIR` at it (untested).
- yara-sys's non-vendored path panics on musl without `yara-static`;
  sentinel uses `vendored`, so that path never applies.

## 4. Runtime support

- **OS**: Linux with `/proc` mounted (inventory: sockets, processes) and
  inotify (FIM real-time mode). journald is an optional agent source
  (`journalctl -f` / `--cursor-file` resume), off by default.
- **Libc**: glibc (any current distro) or musl static (no libc dependency at
  all — runs on any Linux kernel, busybox init, containers, minimal images).
- **Distro feeds**: debsecan for Debian/Ubuntu; rpm-based distros rely on the
  SCA package inventory (`rpm -qa` / `pacman -Q`) + native version comparison.
- **Packaging**: `.deb` (Debian/Ubuntu, systemd unit + example config +
  postinst) and `.rpm` equivalents; systemd units are optional at runtime
  (`MemoryMax` caps are conveniences, not requirements).
- **Weird systems** (busybox, containers): the static musl agent/server
  binaries need nothing beyond a Linux kernel; `/proc` parsing degrades to
  "no inventory data" if procfs is absent.

## 5. Resource budgets (hard gates)

- Server: ≤ 150 MB RSS idle, ≤ 300 MB under bursty log+FIM load with 50
  agents. Soak #8 measured 38–54 MB over 68.6 h.
- Agent: ≤ 30 MB RSS idle on a small Linux box (musl static build).