//! ZFS pools, datasets, snapshots, clones, and their properties in the guest,
//! via the agent.
//! Names are passed as argv, never through a shell.

use crate::agent::{self, Spawn};
use crate::error;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

/// Extracting a base system from a share takes about a minute.
const EXTRACTING: Duration = Duration::from_secs(600);

pub struct Zfs<'a> {
  agent: &'a agent::Agent,
}

impl<'a> Zfs<'a> {
  pub fn new(agent: &'a agent::Agent) -> Self {
    Self { agent }
  }

  /// Creates a pool on `device`, mounted at `/<pool>`, with `compression=lz4`
  /// and `atime=off`.
  pub fn create_pool(&self, pool: &str, device: &str) -> error::Result<()> {
    self.check(
      &[
        "zpool",
        "create",
        "-O",
        "compression=lz4",
        "-O",
        "atime=off",
        pool,
        device,
      ],
      agent::QUICK,
    )
  }

  /// Force-imports a pool, which may have been last imported by another
  /// machine, such as one on a disk the caller keeps across machines. That
  /// machine has stopped: `Machine::start` refuses a disk image that a
  /// running machine has attached.
  pub fn import_pool(&self, pool: &str) -> error::Result<()> {
    self.check(&["zpool", "import", "-f", pool], agent::QUICK)
  }

  /// Whether `pool` is imported.
  pub fn has_pool(&self, pool: &str) -> error::Result<bool> {
    self.succeeds(&["zpool", "list", "-H", pool])
  }

  /// Whether a dataset or snapshot exists.
  pub fn exists(&self, name: &str) -> error::Result<bool> {
    self.succeeds(&["zfs", "list", "-H", "-t", "all", name])
  }

  /// Creates `dataset` and any missing parents.
  pub fn create(&self, dataset: &str) -> error::Result<()> {
    self.check(&["zfs", "create", "-p", dataset], agent::QUICK)
  }

  /// Creates `dataset` if needed, ensures ZFS mounts it, and returns the
  /// directory it is mounted at. A dataset whose mountpoint is `none` or
  /// `legacy`, as under the pool of FreeBSD's VM image, gets `/<dataset>`,
  /// which its children inherit.
  pub fn create_mounted(&self, dataset: &str) -> error::Result<String> {
    self.agent.mount_dataset(dataset)
  }

  /// `snapshot` is `<dataset>@<name>`.
  pub fn snapshot(&self, snapshot: &str) -> error::Result<()> {
    self.check(&["zfs", "snapshot", snapshot], agent::QUICK)
  }

  /// Clones `snapshot` to `dataset`, creating missing parents.
  pub fn clone(&self, snapshot: &str, dataset: &str) -> error::Result<()> {
    self.check(&["zfs", "clone", "-p", snapshot, dataset], agent::QUICK)
  }

  /// Sets `properties`, each `name=value`, on `name`, a dataset or snapshot.
  /// Besides ZFS's own properties, such as `quota=1G`, a caller can record
  /// its own data in user properties, named `module:property`. A value
  /// holding a newline can't be read back.
  pub fn set(&self, name: &str, properties: &[&str]) -> error::Result<()> {
    let mut argv = vec!["zfs", "set"];
    argv.extend_from_slice(properties);
    argv.push(name);
    self.check(&argv, agent::QUICK)
  }

  /// The values of `properties` on `name`, a dataset or snapshot, in order,
  /// with sizes in bytes. A user property is `None` unless `name` has it set
  /// or inherits it from a parent; a snapshot inherits from its dataset.
  pub fn get(&self, name: &str, properties: &[&str]) -> error::Result<Vec<Option<String>>> {
    if properties.is_empty() {
      return Ok(Vec::new());
    }
    let ran = self.agent.check(
      &[
        "zfs",
        "get",
        "-H",
        "-p",
        "-o",
        "property,value,source",
        &properties.join(","),
        name,
      ],
      agent::QUICK,
    )?;

    values(&ran.stdout, properties)
  }

  /// The datasets and snapshots under `dataset`, itself included, that have
  /// `property` set rather than inherited, each with its value.
  pub fn find(&self, dataset: &str, property: &str) -> error::Result<Vec<(String, String)>> {
    let ran = self.agent.check(
      &[
        "zfs",
        "get",
        "-H",
        "-p",
        "-r",
        "-t",
        "filesystem,snapshot",
        "-s",
        "local",
        "-o",
        "name,value",
        property,
        dataset,
      ],
      agent::QUICK,
    )?;

    ran
      .lines()
      .into_iter()
      .map(|line| {
        line
          .split_once('\t')
          .map(|(name, value)| (name.to_string(), value.to_string()))
          .ok_or_else(|| error::Error::Guest(format!("zfs get printed {line:?}")))
      })
      .collect()
  }

  /// Clears `property` on `name`, which then inherits it; a user property
  /// that no parent sets becomes unset.
  pub fn inherit(&self, name: &str, property: &str) -> error::Result<()> {
    self.check(&["zfs", "inherit", property, name], agent::QUICK)
  }

  /// Renames a dataset, with its snapshots and descendants. Clones of its
  /// snapshots keep them as their origins. ZFS remounts the dataset, so this
  /// fails while a process is using it.
  pub fn rename(&self, dataset: &str, to: &str) -> error::Result<()> {
    self.check(&["zfs", "rename", dataset, to], agent::QUICK)
  }

  /// Destroys a dataset and its descendants, or a snapshot. Fails if a clone
  /// depends on it, since `-r` doesn't destroy dependents.
  pub fn destroy(&self, name: &str) -> error::Result<()> {
    self.check(&["zfs", "destroy", "-r", name], agent::QUICK)
  }

  /// The full names of `dataset`, its snapshots, and the filesystems and
  /// snapshots under it.
  fn names_under(&self, dataset: &str) -> error::Result<Vec<String>> {
    let ran = self.agent.check(
      &[
        "zfs",
        "list",
        "-H",
        "-o",
        "name",
        "-t",
        "filesystem,snapshot",
        "-r",
        dataset,
      ],
      agent::QUICK,
    )?;

    Ok(ran.lines().into_iter().map(str::to_string).collect())
  }

  /// The full names of the filesystems directly under `dataset`.
  pub fn children(&self, dataset: &str) -> error::Result<Vec<String>> {
    let ran = self.agent.check(
      &[
        "zfs",
        "list",
        "-H",
        "-o",
        "name",
        "-t",
        "filesystem",
        "-r",
        "-d",
        "1",
        dataset,
      ],
      agent::QUICK,
    )?;

    Ok(
      ran
        .lines()
        .into_iter()
        .filter(|name| *name != dataset)
        .map(str::to_string)
        .collect(),
    )
  }

  /// The directory that `dataset`'s `mountpoint` property names. Fails if
  /// the property is `none` or `legacy`, since ZFS then doesn't mount the
  /// dataset.
  pub fn mountpoint(&self, dataset: &str) -> error::Result<String> {
    mounted_at(dataset, &self.mountpoint_property(dataset)?)
  }

  fn mountpoint_property(&self, dataset: &str) -> error::Result<String> {
    let ran = self.agent.check(
      &["zfs", "get", "-H", "-o", "value", "mountpoint", dataset],
      agent::QUICK,
    )?;

    Ok(ran.stdout.trim().to_string())
  }

  /// Extracts `archive`, a guest path such as the userland on a share, into
  /// `dataset`'s mountpoint.
  pub fn extract(&self, archive: &str, dataset: &str) -> error::Result<()> {
    let mountpoint = self.mountpoint(dataset)?;

    self.check(&["tar", "-xf", archive, "-C", &mountpoint], EXTRACTING)
  }

  fn check(&self, argv: &[&str], timeout: Duration) -> error::Result<()> {
    self.agent.check(argv, timeout).map(|_| ())
  }

  fn succeeds(&self, argv: &[&str]) -> error::Result<bool> {
    Ok(self.agent.run(argv, agent::QUICK)?.exit.success())
  }
}

/// Datasets under `store`, each a clone of the snapshot below it, or a new
/// dataset at the bottom, and snapshotted as `<dataset>@<tag>` once filled.
/// A dataset's name says what fills it, so an existing snapshot is reused
/// rather than filled again. Builds and unpacked image layers are such
/// chains. Two chains in one store must not be filled concurrently.
pub(crate) struct SnapshotChain<'a> {
  zfs: &'a Zfs<'a>,
  store: &'a str,
  tag: &'static str,
  /// Where the store is mounted. Each dataset inherits a mountpoint under it.
  mountpoint: String,
  /// The datasets and snapshots that were in the store when the chain was
  /// opened.
  existing: HashSet<String>,
}

/// Whether `SnapshotChain::link` reused an existing snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cache {
  Hit,
  Miss,
}

/// What `SnapshotChain::link` does with a snapshot already in the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Existing {
  Reuse,
  Replace,
}

impl<'a> SnapshotChain<'a> {
  /// Creates and mounts `store` if needed, and notes the datasets and
  /// snapshots already in it, so that no link needs to ask the guest.
  pub(crate) fn open(zfs: &'a Zfs<'a>, store: &'a str, tag: &'static str) -> error::Result<Self> {
    let mountpoint = zfs.create_mounted(store)?;
    let existing = zfs.names_under(store)?.into_iter().collect();

    Ok(Self {
      zfs,
      store,
      tag,
      mountpoint,
      existing,
    })
  }

  /// Where the store is mounted.
  pub(crate) fn mountpoint(&self) -> &str {
    &self.mountpoint
  }

  /// The snapshot of `<store>/<name>`, on top of the snapshot `below`. If it
  /// didn't exist when the chain was opened, or `existing` is `Replace`,
  /// makes the dataset, runs `fill` with the dataset and the directory it is
  /// mounted at, and snapshots it; if `fill` fails, the dataset is destroyed.
  /// A replaced snapshot's dataset is renamed to `<name>-replaced-<n>`
  /// rather than destroyed, since clones, such as the links above it, can
  /// depend on it.
  pub(crate) fn link(
    &self,
    below: Option<&str>,
    name: &str,
    existing: Existing,
    fill: impl FnOnce(&str, &str) -> error::Result<()>,
  ) -> error::Result<(String, Cache)> {
    let dataset = format!("{}/{name}", self.store);
    let snapshot = format!("{dataset}@{}", self.tag);
    if !self.existing.contains(&snapshot) {
      self.make(below, name, fill)?;
      return Ok((snapshot, Cache::Miss));
    }

    match existing {
      Existing::Reuse => Ok((snapshot, Cache::Hit)),
      Existing::Replace => {
        // Made under another name first, so that the old snapshot stays if
        // `fill` fails.
        let replacement = self.make(below, &format!("{name}-replacement"), fill)?;
        let aside = (1u64..)
          .map(|n| format!("{dataset}-replaced-{n}"))
          .find(|aside| !self.existing.contains(aside))
          .expect("the store holds finitely many datasets");
        self.zfs.rename(&dataset, &aside)?;
        self.zfs.rename(&replacement, &dataset)?;
        Ok((snapshot, Cache::Miss))
      }
    }
  }

  /// Makes `<store>/<name>` on top of the snapshot `below`, fills it, and
  /// snapshots it, as `link` describes. Returns the dataset.
  fn make(
    &self,
    below: Option<&str>,
    name: &str,
    fill: impl FnOnce(&str, &str) -> error::Result<()>,
  ) -> error::Result<String> {
    let dataset = format!("{}/{name}", self.store);
    // An earlier attempt that failed without cleaning up, such as when the
    // guest stopped, can leave the dataset behind.
    if self.existing.contains(&dataset) {
      self.zfs.destroy(&dataset)?;
    }
    match below {
      Some(below) => self.zfs.clone(below, &dataset)?,
      None => self.zfs.create(&dataset)?,
    }
    let root = format!("{}/{name}", self.mountpoint.trim_end_matches('/'));
    fill(&dataset, &root).inspect_err(|_| {
      let _ = self.zfs.destroy(&dataset);
    })?;
    self.zfs.snapshot(&format!("{dataset}@{}", self.tag))?;
    Ok(dataset)
  }
}

/// The values of `properties`, in order, from `zfs get -H -o
/// property,value,source` output. A user property, whose name holds a colon,
/// has the source `-` only when it isn't set; ZFS's read-only properties,
/// such as `used`, always have it.
fn values(output: &str, properties: &[&str]) -> error::Result<Vec<Option<String>>> {
  let mut printed = HashMap::new();
  for line in output.lines() {
    let (property, value, source) = line
      .split_once('\t')
      .and_then(|(property, rest)| {
        rest
          .rsplit_once('\t')
          .map(|(value, source)| (property, value, source))
      })
      .ok_or_else(|| error::Error::Guest(format!("zfs get printed {line:?}")))?;
    let unset = property.contains(':') && source == "-";
    printed.insert(property, (!unset).then(|| value.to_string()));
  }

  properties
    .iter()
    .map(|property| {
      printed
        .remove(property)
        .ok_or_else(|| error::Error::Guest(format!("zfs get printed nothing for {property}")))
    })
    .collect()
}

/// The directory `dataset` is mounted at, given its `mountpoint` property
/// `value`.
fn mounted_at(dataset: &str, value: &str) -> error::Result<String> {
  if unmounted(value) {
    return Err(error::Error::Invalid(format!(
      "{dataset} has mountpoint={value}, so ZFS doesn't mount it: give it, or a dataset it is under, a mountpoint"
    )));
  }
  Ok(value.to_string())
}

/// Whether a `mountpoint` value means ZFS doesn't mount the dataset.
fn unmounted(value: &str) -> bool {
  matches!(value, "none" | "legacy")
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn refuses_a_mountpoint_zfs_does_not_mount() {
    for value in ["none", "legacy"] {
      let result = mounted_at("zroot/cfbsd", value);

      assert!(
        matches!(&result, Err(error::Error::Invalid(message)) if message.starts_with(&format!("zroot/cfbsd has mountpoint={value},"))),
        "{result:?}"
      );
    }
    assert_eq!(mounted_at("images/jails", "/images/jails").unwrap(), "/images/jails");
  }

  #[test]
  fn reads_values_in_the_order_asked_and_none_for_an_unset_user_property() {
    let output = "used\t1024\t-\n\
                  cfbsd:unset\t-\t-\n\
                  cfbsd:dash\t-\tlocal\n\
                  cfbsd:tag\tweb:latest\tinherited from images/builds\n\
                  cfbsd:config\t{\"Env\":\t[]}\tlocal\n";

    assert_eq!(
      values(
        output,
        &["cfbsd:tag", "cfbsd:config", "cfbsd:unset", "used", "cfbsd:dash"]
      )
      .unwrap(),
      [
        Some("web:latest".into()),
        Some("{\"Env\":\t[]}".into()),
        None,
        Some("1024".into()),
        Some("-".into())
      ]
    );
  }

  #[test]
  fn fails_on_a_property_zfs_get_left_out_or_a_line_it_cannot_split() {
    assert!(matches!(
      values("used\t1024\t-\n", &["used", "referenced"]),
      Err(error::Error::Guest(message)) if message.contains("referenced")
    ));
    assert!(matches!(
      values("used 1024 -\n", &["used"]),
      Err(error::Error::Guest(_))
    ));
  }
}
