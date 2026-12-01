//! Downloads and verifies FreeBSD's VM image (decompressed), the pinned guest
//! bundle, and the userland for jails into the suites' cache. Prints the
//! FreeBSD version, then the path of each, for `bin/dev/build-guest-bundle`.
//! Run it through `bin/dev/fetch-image`.

use containerization_freebsd::release;
use containerization_freebsd_test::{RELEASE, cache};
use std::process::ExitCode;

fn main() -> ExitCode {
  let cache = cache();

  eprintln!(
    "fetching {}, {}, and {} into {}",
    RELEASE.image_file(),
    RELEASE.bundle_file(),
    RELEASE.userland_file(),
    cache.display()
  );
  let fetched = [release::base_disk, release::bundle, release::userland]
    .iter()
    .map(|fetch| fetch(&RELEASE, &cache))
    .collect::<Result<Vec<_>, _>>();

  match fetched {
    Ok(paths) => {
      println!("{}", RELEASE.version);
      for path in paths {
        println!("{}", path.display());
      }
      ExitCode::SUCCESS
    }
    Err(error) => {
      eprintln!("fetch-image: {error}");
      ExitCode::FAILURE
    }
  }
}
