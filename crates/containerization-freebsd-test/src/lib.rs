//! Paths shared by the integration suites.

use containerization_freebsd::release;
use std::path::PathBuf;

/// The FreeBSD release the suites boot.
pub const RELEASE: release::Release = release::FREEBSD_15_1;

/// The cache directory, kept across runs. It holds FreeBSD's VM image, the
/// guest bundle and the userland for jails, downloaded once (about 900 MB in
/// all), and the image store the OCI suite pulls into.
pub fn cache() -> PathBuf {
  PathBuf::from(std::env::var_os("HOME").expect("HOME is set")).join(".cache/containerization-freebsd-tests")
}

/// The cached base disk. The suites never download it; `bin/dev/fetch-image`
/// does.
pub fn base_disk() -> PathBuf {
  cached(&RELEASE.base_disk_file())
}

/// Names a guest bundle for the suites to boot instead of the working tree's.
/// `bin/dev/test-integration --pinned-bundle` sets it to the pinned release's.
const BUNDLE_VARIABLE: &str = "CONTAINERIZATION_FREEBSD_TEST_BUNDLE";

/// The guest bundle the suites boot: the one that
/// `CONTAINERIZATION_FREEBSD_TEST_BUNDLE` names, or else the one nextest
/// builds from the working tree with `bin/dev/build-guest-bundle` before the
/// suites. The working tree's is the default because the suites test what the
/// next release would ship.
pub fn bundle() -> PathBuf {
  if let Some(named) = std::env::var_os(BUNDLE_VARIABLE) {
    let named = PathBuf::from(named);
    assert!(
      named.exists(),
      "{BUNDLE_VARIABLE} names {}, which is missing",
      named.display()
    );
    return named;
  }
  let local = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tmp/guest-bundle.tar.xz");

  assert!(
    local.exists(),
    "{} is missing: run bin/dev/build-guest-bundle",
    local.display()
  );
  local
}

/// The cached userland for jails, `base.txz`, which `bin/dev/fetch-image`
/// also downloads.
pub fn userland() -> PathBuf {
  cached(&RELEASE.userland_file())
}

fn cached(name: &str) -> PathBuf {
  let path = cache().join(name);

  assert!(path.exists(), "{} is missing: run bin/dev/fetch-image", path.display());
  path
}
