//! FreeBSD releases: downloads of a release's VM image, its userland, and the
//! guest bundle built for it, each verified against a published or pinned
//! sha256.

use crate::{digest, error, http};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use url::Url;

pub const FREEBSD_15_1: Release = Release {
  version: "15.1",
  userland_sha256: "5b7a46a0abfbe23a1d4454b5600e2efcfce16b705bc7e9c851c37470c035ef98",
  agent: "0.1.0-rc.1",
  bundle_sha256: "381cef5f031c869c7b92f109a109a4b80c216368000efd1dbbbe2a3445efec0a",
};

/// A FreeBSD release and the guest bundle pinned for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
  /// The version without its suffix, such as `15.1`.
  pub version: &'static str,
  pub userland_sha256: &'static str,
  /// The version in the guest bundle's tag, after FreeBSD's.
  pub agent: &'static str,
  pub bundle_sha256: &'static str,
}

impl Release {
  /// The release's full name, such as `15.1-RELEASE`.
  pub fn name(&self) -> String {
    format!("{}-RELEASE", self.version)
  }

  /// The compressed VM image's file name, as FreeBSD publishes it.
  pub fn image_file(&self) -> String {
    format!("{}.xz", self.base_disk_file())
  }

  /// The decompressed VM image's file name in the cache.
  pub fn base_disk_file(&self) -> String {
    format!("FreeBSD-{}-arm64-aarch64-BASIC-CLOUDINIT-zfs.raw", self.name())
  }

  /// The file name of the guest bundle, which holds the agent and the
  /// virtiofs modules, as this repository's CI publishes it.
  pub fn bundle_file(&self) -> String {
    format!("freebsd-{}-arm64-guest-{}.tar.xz", self.version, self.agent)
  }

  /// The file name of the base system, the jails' userland, in the cache.
  pub fn userland_file(&self) -> String {
    format!("FreeBSD-{}-arm64-base.txz", self.name())
  }

  fn image_directory_url(&self) -> String {
    format!(
      "https://download.freebsd.org/releases/VM-IMAGES/{}/aarch64/Latest",
      self.name()
    )
  }

  fn bundle_url(&self) -> String {
    format!(
      "https://github.com/goetic/containerization-freebsd/releases/download/guest-{}-{}/{}",
      self.version,
      self.agent,
      self.bundle_file()
    )
  }

  fn userland_url(&self) -> String {
    format!(
      "https://download.freebsd.org/releases/arm64/aarch64/{}/base.txz",
      self.name()
    )
  }
}

/// Downloads `url` to `destination` unless it is there already, and checks
/// its sha256 against `expected`, if given. A download is hashed as it is
/// written, and a file already there is read to hash it. A file whose
/// sha256 differs is removed.
fn fetch(url: &str, destination: &Path, expected: Option<&str>) -> error::Result<()> {
  let actual = if destination.exists() {
    match expected {
      Some(_) => digest::sha256_file(destination)?.0,
      None => return Ok(()),
    }
  } else {
    let partial = destination.with_extension("partial");
    let agent = http::agent();
    let parsed = Url::parse(url).map_err(|error| error::Error::Invalid(format!("{url:?} is not a URL: {error}")))?;
    let mut get = http::Request::new(http::Method::Get, parsed);
    let what = get.to_string();
    let downloaded = http::download(&partial, None, &what, |from| {
      get.from = from;
      http::send(&agent, &get, None)?.content(&get)
    })?;
    std::fs::rename(&partial, destination)
      .map_err(error::Error::io(format!("moving {} into place", destination.display())))?;
    downloaded.sha256
  };

  match expected {
    Some(expected) if actual != expected => {
      let _ = std::fs::remove_file(destination);
      Err(error::Error::Checksum {
        path: destination.to_path_buf(),
        actual,
        expected: expected.to_string(),
      })
    }
    _ => Ok(()),
  }
}

/// `release`'s decompressed base disk in `cache`, downloaded, verified, and
/// decompressed if the cache lacks it.
pub fn base_disk(release: &Release, cache: &Path) -> error::Result<PathBuf> {
  base_disk_from(&release.image_directory_url(), release, cache)
}

/// `base_disk`, from the release directory URL `directory`.
fn base_disk_from(directory: &str, release: &Release, cache: &Path) -> error::Result<PathBuf> {
  let image = release.image_file();
  let raw = cache.join(release.base_disk_file());

  if raw.exists() {
    return Ok(raw);
  }

  std::fs::create_dir_all(cache).map_err(error::Error::io(format!("making {}", cache.display())))?;
  let sums = cache.join(format!("FreeBSD-{}-CHECKSUM.SHA256", release.name()));
  let compressed = cache.join(&image);

  fetch(&format!("{directory}/CHECKSUM.SHA256"), &sums, None)?;
  let sums = std::fs::read_to_string(&sums).map_err(error::Error::io("reading CHECKSUM.SHA256"))?;
  let expected = published_sha256(&sums, &image)
    .ok_or_else(|| error::Error::Guest(format!("CHECKSUM.SHA256 does not list {image}")))?;
  fetch(&format!("{directory}/{image}"), &compressed, Some(expected))?;

  let partial = raw.with_extension("partial");
  decompress_sparse(&compressed, &partial)?;
  std::fs::rename(&partial, &raw).map_err(error::Error::io("moving the base disk into place"))?;

  Ok(raw)
}

/// `release`'s guest bundle in `cache`, downloaded and verified if the cache
/// lacks it.
pub fn bundle(release: &Release, cache: &Path) -> error::Result<PathBuf> {
  pinned(
    cache,
    &release.bundle_file(),
    &release.bundle_url(),
    release.bundle_sha256,
  )
}

/// `release`'s `base.txz` in `cache`, downloaded and verified if the cache
/// lacks it. A jail's root starts as this userland.
pub fn userland(release: &Release, cache: &Path) -> error::Result<PathBuf> {
  pinned(
    cache,
    &release.userland_file(),
    &release.userland_url(),
    release.userland_sha256,
  )
}

fn pinned(cache: &Path, name: &str, url: &str, sha256: &str) -> error::Result<PathBuf> {
  let path = cache.join(name);

  if !path.exists() {
    std::fs::create_dir_all(cache).map_err(error::Error::io(format!("making {}", cache.display())))?;
    fetch(url, &path, Some(sha256))?;
  }
  Ok(path)
}

/// The sha256 that `CHECKSUM.SHA256`'s `sums` lists for `name`, on a line
/// `SHA256 (name) = …`.
fn published_sha256<'a>(sums: &'a str, name: &str) -> Option<&'a str> {
  sums
    .lines()
    .find(|line| line.contains(&format!("({name})")))
    .and_then(|line| line.rsplit(' ').next())
}

/// Decompresses the xz file `source` to `destination`, seeking over zeroed
/// chunks so the result is sparse.
fn decompress_sparse(source: &Path, destination: &Path) -> error::Result<()> {
  let decompressing = || format!("decompressing {}", source.display());
  let input = File::open(source).map_err(error::Error::io(decompressing()))?;
  let mut decoder = xz2::read::XzDecoder::new(BufReader::new(input));
  let mut output = File::create(destination).map_err(error::Error::io(decompressing()))?;
  let mut chunk = vec![0u8; 1 << 20];
  let mut length = 0u64;

  loop {
    let mut filled = 0;

    while filled < chunk.len() {
      match decoder.read(&mut chunk[filled..]) {
        Ok(0) => break,
        Ok(read) => filled += read,
        Err(error) => return Err(error::Error::io(decompressing())(error)),
      }
    }

    if filled == 0 {
      break;
    }

    let data = &chunk[..filled];
    if data.iter().all(|&byte| byte == 0) {
      output
        .seek(SeekFrom::Current(filled as i64))
        .map_err(error::Error::io(decompressing()))?;
    } else {
      output
        .write_all(data)
        .map_err(error::Error::io(decompressing()))?;
    }
    length += filled as u64;
  }

  output
    .set_len(length)
    .map_err(error::Error::io(decompressing()))
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::testing;

  #[test]
  fn reads_the_sha256_published_for_an_image() {
    let sums = "SHA256 (other.raw.xz) = 1111\nSHA256 (FreeBSD-15.1-RELEASE-arm64-aarch64-BASIC-CLOUDINIT-zfs.raw.xz) = \
                abcd\n";

    assert_eq!(published_sha256(sums, &FREEBSD_15_1.image_file()), Some("abcd"));
    assert_eq!(published_sha256(sums, "missing.raw.xz"), None);
  }

  #[test]
  fn derives_a_releases_urls() {
    assert_eq!(
      FREEBSD_15_1.image_directory_url(),
      "https://download.freebsd.org/releases/VM-IMAGES/15.1-RELEASE/aarch64/Latest"
    );
    assert_eq!(
      FREEBSD_15_1.userland_url(),
      "https://download.freebsd.org/releases/arm64/aarch64/15.1-RELEASE/base.txz"
    );
    let candidate = Release {
      agent: "0.2.0-rc.1",
      ..FREEBSD_15_1
    };
    assert_eq!(
      candidate.bundle_url(),
      "https://github.com/goetic/containerization-freebsd/releases/download/guest-15.1-0.2.0-rc.1/\
       freebsd-15.1-arm64-guest-0.2.0-rc.1.tar.xz"
    );
  }

  #[test]
  fn caches_each_release_apart() {
    let next = Release {
      version: "15.2",
      ..FREEBSD_15_1
    };
    let cache = tempfile::tempdir().unwrap();

    for (release, data) in [(&FREEBSD_15_1, b"first"), (&next, b"other")] {
      let source = tempfile::tempdir().unwrap();
      let url = publish(release, source.path(), data, None);
      let raw = base_disk_from(&url, release, cache.path()).unwrap();
      assert_eq!(std::fs::read(raw).unwrap(), data);
    }
    assert_ne!(FREEBSD_15_1.bundle_file(), next.bundle_file());
    assert_ne!(FREEBSD_15_1.userland_file(), next.userland_file());
  }

  #[test]
  fn decompresses_runs_of_zeros_to_holes_of_the_same_length() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    let mut data = vec![0u8; 3 << 20];
    data[..5].copy_from_slice(b"start");
    data.extend_from_slice(b"end");

    let mut encoder = xz2::write::XzEncoder::new(Vec::new(), 1);
    encoder.write_all(&data).unwrap();
    std::fs::write(directory.join("in.xz"), encoder.finish().unwrap()).unwrap();

    decompress_sparse(&directory.join("in.xz"), &directory.join("out")).unwrap();
    let out = std::fs::read(directory.join("out")).unwrap();

    assert_eq!(out, data);
  }

  /// Writes a directory for `release` holding `data` as the image, with a
  /// `CHECKSUM.SHA256` listing `listed` or else its true sha256. Returns the
  /// URL of a server for the directory.
  fn publish(release: &Release, directory: &Path, data: &[u8], listed: Option<&str>) -> String {
    let image = release.image_file();
    let mut encoder = xz2::write::XzEncoder::new(Vec::new(), 1);
    encoder.write_all(data).unwrap();
    std::fs::write(directory.join(&image), encoder.finish().unwrap()).unwrap();

    let sha256 = match listed {
      Some(listed) => listed.to_string(),
      None => digest::sha256_file(&directory.join(&image)).unwrap().0,
    };
    std::fs::write(
      directory.join("CHECKSUM.SHA256"),
      format!("SHA256 ({image}) = {sha256}\n"),
    )
    .unwrap();

    testing::serve_files(directory.to_path_buf())
  }

  #[test]
  fn downloads_verifies_and_decompresses_the_image_once() {
    let source = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let url = publish(&FREEBSD_15_1, source.path(), b"disk", None);

    let raw = base_disk_from(&url, &FREEBSD_15_1, cache.path()).unwrap();
    assert_eq!(std::fs::read(&raw).unwrap(), b"disk");

    std::fs::remove_file(source.path().join(FREEBSD_15_1.image_file())).unwrap();
    assert_eq!(base_disk_from(&url, &FREEBSD_15_1, cache.path()).unwrap(), raw);
  }

  #[test]
  fn refuses_and_discards_an_image_whose_sha256_differs() {
    let source = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let url = publish(&FREEBSD_15_1, source.path(), b"disk", Some("0000"));

    let error = base_disk_from(&url, &FREEBSD_15_1, cache.path()).unwrap_err();
    assert!(matches!(error, error::Error::Checksum { .. }), "{error}");
    assert!(!cache.path().join(FREEBSD_15_1.image_file()).exists());
    assert!(!cache.path().join(FREEBSD_15_1.base_disk_file()).exists());
  }

  #[test]
  fn fails_when_the_release_is_missing() {
    let (source, cache) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let empty = testing::serve_files(source.path().to_path_buf());

    let error = base_disk_from(&empty, &FREEBSD_15_1, cache.path()).unwrap_err();
    assert!(
      matches!(&error, error::Error::Command { failure, .. } if failure.starts_with("HTTP 404")),
      "{error}"
    );
  }
}
