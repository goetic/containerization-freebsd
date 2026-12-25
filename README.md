# containerization-freebsd

FreeBSD virtual machines on macOS, in Rust, through Apple's Virtualization
framework. It is a counterpart to Apple's [Containerization] for FreeBSD
guests, built on [virtualization].

Guests boot the stock 15.1 kernel from FreeBSD's arm64 VM image through UEFI.
Each guest's disk is an APFS copy-on-write clone.

## Status

Pre-release.

## Requirements

- macOS 27.3 or later on Apple silicon, since FreeBSD's VM image is arm64.
- Swift 6.2 or later, from Xcode or its command line tools, because
  [virtualization] builds a Swift package.
- A binary that starts machines must be signed with the
  `com.apple.security.virtualization` entitlement, and a rebuild drops the
  signature. `bin/dev/sign` signs with `virtualization.entitlements`.
- Every binary that links the library, test binaries included, needs an
  rpath to `/usr/lib/swift`, where virtualization finds the Swift runtime.
  Without it, dyld fails at launch. Cargo doesn't propagate a dependency's
  link arguments, so add it to the caller's `.cargo/config.toml`, as this
  repository does:

  ```toml
  [target.'cfg(target_os = "macos")']
  rustflags = ["-C", "link-arg=-Wl,-rpath,/usr/lib/swift"]
  ```

- Host connections to a container's own interface address are subject to
  macOS's Local Network privacy, which denies them without a prompt to
  launchd agents and the processes they start ([TN3179]).

## Guest additions

- A single-port virtio console, `/dev/ttyV0.0` in the guest, which the agent
  serves. A multiport console device stalls rc under Virtualization.
- The guest bundle, installed from the seed volume on the first boot. It holds
  the agent, which rc starts, and the patched virtiofs modules.
- No graphics, entropy or USB devices. FreeBSD hangs attaching vtgpu(4), and
  the others are suspected of stalling rc or aborting the VM.
- `hw.vtnet.csum_disable=1` and `hw.vtnet.mq_disable=1` in
  `/efi/freebsd/loader.env` on the disk's EFI partition, because Apple's
  virtio-net rejects the offloads vtnet(4) asks for by default.
- `kern.racct.enable=1` in the same file, for the racct accounting that
  rctl(8) limits and jail statistics need.
- NAT networking, only when requested.
- Host directories over virtio-fs. FreeBSD 15.1 can mount them only with the
  patched modules in `guest/`.

## Layout

| Path | What |
| --- | --- |
| `crates/containerization-freebsd` | The library: VM images, machines and the agent client; ZFS, jails, builds and containers in the guest; OCI images. |
| `crates/containerization-freebsd-protocol` | The protocol between host and agent. |
| `crates/containerization-freebsd-agent` | The guest agent. |
| `crates/containerization-freebsd-sys` | The agent's system calls, its only unsafe code. |
| `crates/containerization-freebsd-test` | The integration suite. |
| `guest/` | The guest bundle: rc.d scripts for the agent and modules, build scripts, and a directory of pins and virtiofs patches for each FreeBSD version. |

## Development

The integration suite boots VMs, so its binary must carry
`com.apple.security.virtualization`. `bin/dev/test-integration` builds, signs
and runs it, and is slow. Before the suite runs, nextest's setup scripts:

- download FreeBSD's VM image, the userland and the pinned guest bundle into
  `~/.cache/containerization-freebsd-tests` (`bin/dev/fetch-image`);
- build the guest bundle from the working tree
  (`bin/dev/build-guest-bundle`), which needs Homebrew's `llvm`, `lld`,
  `gnu-tar` and `xz`.

The suite boots the bundle built from the working tree, so the agent can
change without a release. `bin/dev/test-integration --pinned-bundle` boots
the bundle that `release.rs` pins instead, and skips building one.

To release a bundle for a FreeBSD version, such as 15.1:

1. Set the agent crate's version, such as 0.2.0.
2. Tag `guest-15.1-0.2.0-rc.1`. CI builds the bundle and publishes it as a
   pre-release, deleting the FreeBSD version's earlier ones.
3. Pin the bundle in `release.rs`: the release's `agent` is `0.2.0-rc.1`, and
   `bundle_sha256` is in the `.sha256` file published beside the bundle. Run
   the suite against it with `bin/dev/test-integration --pinned-bundle`, and
   repeat from step 2 with `-rc.2` if the agent must change.
4. Tag `guest-15.1-0.2.0`, which publishes the final release, and pin it the
   same way. CI rebuilds the bundle, so run the suite against this one too.
5. Publish the crates from the commit that pins the final release.

To sign with a team's identity, set `DEVELOPMENT_TEAM` in `.local/envrc`.
Without it, `bin/dev/sign` signs ad hoc.

## License

MIT. See [LICENSE.md](LICENSE.md).


[Containerization]: https://github.com/apple/containerization
[virtualization]: https://github.com/synchronal/virtualization
[TN3179]: https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy