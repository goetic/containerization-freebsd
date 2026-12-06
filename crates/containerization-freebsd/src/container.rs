//! Containers: each is a persistent jail on its own ZFS clone, with a main
//! process, hostname, network, resolver, hosts file, mounts, and Unix sockets
//! relayed to and from the host. Unlike Containerization's VM per Linux
//! container, these share one machine; for a VM each, create a machine per
//! container.

use crate::agent::{self, Spawn};
use crate::jail::{self, mount, network};
use crate::{copy, error, socket, zfs};
use containerization_freebsd_protocol::message;
use std::mem;
use std::path::Path;
use std::sync::{Mutex, PoisonError};

/// The settings a container is created with.
#[derive(Clone, Debug, Default)]
pub struct Configuration {
  /// The main process, started by `Container::start`. Its working directory
  /// is a path in the container, and its user a name from the container's
  /// `/etc/passwd`, or a uid.
  pub process: message::Exec,
  /// Defaults to the container's id.
  pub hostname: Option<String>,
  pub network: network::Network,
  /// Without one, a networked container gets the guest's resolv.conf unless
  /// its root has its own.
  pub dns: Option<Dns>,
  /// Lines appended to the root's `/etc/hosts`.
  pub hosts: Vec<Host>,
  /// Extra jail(8) parameters, in `jail::Jail::start`'s form. `mount.devfs` is
  /// always set.
  pub parameters: Vec<String>,
  /// Mounted in this order, before resolv.conf and hosts are written, and
  /// kept until the container stops.
  pub mounts: Vec<mount::Mount>,
  /// An rctl `pcpu` limit, in CPUs, on all the container's processes
  /// together; like the `cpus` that sizes a Containerization container's VM.
  /// `None`: unlimited.
  pub cpus: Option<u32>,
  /// An rctl `memoryuse` (resident memory) limit on all the container's
  /// processes together, like `memoryInBytes`. `None`: unlimited.
  pub memory_in_bytes: Option<u64>,
  /// The root file system's capacity, like the rootfs size Containerization's
  /// `ContainerManager` creates a container with: a ZFS `refquota` on the
  /// container's clone, which counts the image's data and what the container
  /// writes, after compression. Creating fails if the image alone is larger.
  /// `None`: unlimited, within the pool.
  pub rootfs_size_in_bytes: Option<u64>,
  /// A ZFS `quota` on the container's clone, which counts only what the
  /// container writes, like the writable layer's size in Containerization.
  /// `None`: unlimited, within the pool.
  pub writable_layer_size_in_bytes: Option<u64>,
  /// Relayed between the host and paths in the container from `start` until
  /// the container stops.
  pub sockets: Vec<socket::UnixSocket>,
}

/// A container's `/etc/resolv.conf`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dns {
  pub nameservers: Vec<String>,
  pub domain: Option<String>,
  pub search: Vec<String>,
  pub options: Vec<String>,
}

/// An `/etc/hosts` line: an address and its names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
  pub address: String,
  pub names: Vec<String>,
}

/// A container: a jail named by its id, on its own clone. The main process
/// carries the container's stdio, terminal, signals and exit status.
/// Dropping the container kills that process but leaves the jail and clone;
/// remove them with `delete`, or later with `Containers::delete`.
pub struct Container<'a> {
  agent: &'a agent::Agent,
  jail: jail::Jail<'a>,
  dataset: String,
  process: message::Exec,
  sockets: Vec<socket::UnixSocket>,
  main: Option<agent::channel::Process>,
  relays: Mutex<Vec<socket::SocketRelay>>,
}

impl<'a> Container<'a> {
  /// Clones the snapshot `from` as `dataset` and starts container `id`'s jail
  /// on it. Ids are unique in the guest: ASCII letters, digits, `-` and `_`,
  /// starting with a letter or digit, and not all digits, which jail(8) would
  /// take as a jid.
  pub fn create(
    agent: &'a agent::Agent,
    id: &str,
    from: &str,
    dataset: &str,
    configuration: Configuration,
  ) -> error::Result<Self> {
    check_id(id)?;
    let zfs = zfs::Zfs::new(agent);
    zfs.clone(from, dataset)?;

    match set_up(agent, id, dataset, &configuration) {
      Ok(jail) => Ok(Self {
        agent,
        jail,
        dataset: dataset.to_string(),
        process: configuration.process,
        sockets: configuration.sockets,
        main: None,
        relays: Mutex::default(),
      }),
      Err(error) => {
        let _ = zfs.destroy(dataset);
        Err(error)
      }
    }
  }

  pub fn id(&self) -> &str {
    self.jail.name()
  }

  pub fn dataset(&self) -> &str {
    &self.dataset
  }

  /// Relays the container's sockets and starts its main process. Fails if
  /// the container has already started.
  pub fn start(&mut self) -> error::Result<()> {
    if self.main.is_some() {
      return Err(error::Error::Invalid(format!(
        "container {} has started already",
        self.id()
      )));
    }
    let relays = self
      .sockets
      .iter()
      .map(|socket| self.jail.relay_socket(socket))
      .collect::<error::Result<_>>()?;
    *self
      .relays
      .get_mut()
      .unwrap_or_else(PoisonError::into_inner) = relays;
    self.main = Some(self.jail.spawn(self.process.clone())?);
    Ok(())
  }

  pub fn main_process(&self) -> Option<&agent::channel::Process> {
    self.main.as_ref()
  }

  /// Starts another process in the container. This is `spawn` under the name
  /// Containerization gives it.
  pub fn exec(&self, exec: message::Exec) -> error::Result<agent::channel::Process> {
    self.spawn(exec)
  }

  /// Like `jail::Jail::connect`, in the container.
  pub fn connect(&self, port: u16) -> error::Result<agent::channel::Relay> {
    self.jail.connect(port)
  }

  /// Like `jail::Jail::connect_unix`, in the container.
  pub fn connect_unix(&self, path: &str) -> error::Result<agent::channel::Relay> {
    self.jail.connect_unix(path)
  }

  /// Like `jail::Jail::copy_in`, into the container.
  pub fn copy_in(&self, source: &Path, destination: &str, mode: u32, parents: copy::Parents) -> error::Result<()> {
    self.jail.copy_in(source, destination, mode, parents)
  }

  /// Like `jail::Jail::copy_out`, out of the container.
  pub fn copy_out(&self, source: &str, destination: &Path, parents: copy::Parents) -> error::Result<()> {
    self.jail.copy_out(source, destination, parents)
  }

  /// `jail::Jail::statistics`, plus the ZFS I/O counters of the container's
  /// dataset.
  pub fn statistics(&self) -> error::Result<message::Statistics> {
    self.jail.statistics_with(Some(&self.dataset))
  }

  /// Closes the socket relays and stops the jail: its processes get SIGTERM
  /// and 10 seconds to exit before they are killed. The main process's last
  /// output and exit stay readable. Stopping a stopped container is a no-op.
  pub fn stop(&self) -> error::Result<()> {
    self.close_relays()?;
    stop(self.agent, self.id())
  }

  /// Stops the container and destroys its clone.
  pub fn delete(self) -> error::Result<()> {
    self.close_relays()?;
    delete(self.agent, self.id(), &self.dataset)
  }

  fn close_relays(&self) -> error::Result<()> {
    let relays = mem::take(&mut *self.relays.lock().unwrap_or_else(PoisonError::into_inner));

    relays.into_iter().try_for_each(socket::SocketRelay::close)
  }
}

impl Spawn for Container<'_> {
  /// Starts a process in the container, like `jail::Jail::spawn`.
  fn spawn(&self, exec: message::Exec) -> error::Result<agent::channel::Process> {
    self.jail.spawn(exec)
  }
}

/// The containers of one machine, each cloned as `<store>/<id>`.
pub struct Containers<'a> {
  agent: &'a agent::Agent,
  zfs: zfs::Zfs<'a>,
  store: String,
}

impl<'a> Containers<'a> {
  /// Manages containers under the dataset `store`, such as
  /// `images/containers`. `create` creates the store, mounted, if missing.
  pub fn new(agent: &'a agent::Agent, store: &str) -> Self {
    Self {
      agent,
      zfs: zfs::Zfs::new(agent),
      store: store.to_string(),
    }
  }

  /// Creates container `id` on a clone of the snapshot `from`, as
  /// `Container::create` does.
  pub fn create(&self, id: &str, from: &str, configuration: Configuration) -> error::Result<Container<'a>> {
    self.zfs.create_mounted(&self.store)?;
    Container::create(self.agent, id, from, &self.dataset(id), configuration)
  }

  /// Lists the ids of the store's containers, running or not.
  pub fn list(&self) -> error::Result<Vec<String>> {
    if !self.zfs.exists(&self.store)? {
      return Ok(Vec::new());
    }
    let prefix = format!("{}/", self.store);

    Ok(
      self
        .zfs
        .children(&self.store)?
        .iter()
        .filter_map(|child| child.strip_prefix(&prefix).map(str::to_string))
        .collect(),
    )
  }

  /// Deletes container `id`, stopping its jail if running. For when the
  /// `Container` value is gone, such as after its owner exited without
  /// deleting it.
  pub fn delete(&self, id: &str) -> error::Result<()> {
    check_id(id)?;
    delete(self.agent, id, &self.dataset(id))
  }

  fn dataset(&self, id: &str) -> String {
    format!("{}/{id}", self.store)
  }
}

impl Dns {
  /// Formats the settings as resolv.conf(5).
  fn resolv_conf(&self) -> String {
    let mut text = String::new();

    if let Some(domain) = &self.domain {
      text.push_str(&format!("domain {domain}\n"));
    }
    if !self.search.is_empty() {
      text.push_str(&format!("search {}\n", self.search.join(" ")));
    }
    for nameserver in &self.nameservers {
      text.push_str(&format!("nameserver {nameserver}\n"));
    }
    if !self.options.is_empty() {
      text.push_str(&format!("options {}\n", self.options.join(" ")));
    }
    text
  }
}

fn hosts(hosts: &[Host]) -> String {
  hosts
    .iter()
    .map(|host| format!("{} {}\n", host.address, host.names.join(" ")))
    .collect()
}

fn check_id(id: &str) -> error::Result<()> {
  let allowed = |character: char| character.is_ascii_alphanumeric() || character == '-' || character == '_';
  let valid = id.starts_with(|character: char| character.is_ascii_alphanumeric())
    && id.chars().all(allowed)
    && !id.chars().all(|character| character.is_ascii_digit());

  if valid {
    Ok(())
  } else {
    Err(error::Error::Invalid(format!("{id:?} can't name a container")))
  }
}

/// Sets the quotas on `dataset`, starts the jail for container `id` on it,
/// applies its limits and mounts, and writes its files.
fn set_up<'a>(
  agent: &'a agent::Agent,
  id: &str,
  dataset: &str,
  configuration: &Configuration,
) -> error::Result<jail::Jail<'a>> {
  let zfs = zfs::Zfs::new(agent);
  let quotas = quotas(configuration);
  if !quotas.is_empty() {
    zfs.set(dataset, &quotas.iter().map(String::as_str).collect::<Vec<_>>())?;
  }
  let root = zfs.mountpoint(dataset)?;
  let hostname = format!("host.hostname={}", configuration.hostname.as_deref().unwrap_or(id));
  let mut parameters = vec!["mount.devfs", hostname.as_str()];
  parameters.extend(configuration.parameters.iter().map(String::as_str));
  let jail = jail::Jail::start(agent, id, &root, &configuration.network, &parameters)?;
  // Set limits even when there are none, to lift rctl rules an earlier jail
  // of the same name left.
  let furnished = jail
    .limit(configuration.cpus, configuration.memory_in_bytes)
    .and_then(|()| {
      configuration
        .mounts
        .iter()
        .try_for_each(|mount| jail.mount(mount))
    })
    .and_then(|()| write_files(&jail, configuration));

  match furnished {
    Ok(()) => Ok(jail),
    Err(error) => {
      let _ = jail.stop();
      Err(error)
    }
  }
}

/// ZFS properties, as `name=value`, for the disk sizes `configuration` gives.
fn quotas(configuration: &Configuration) -> Vec<String> {
  [
    ("refquota", configuration.rootfs_size_in_bytes),
    ("quota", configuration.writable_layer_size_in_bytes),
  ]
  .into_iter()
  .filter_map(|(property, bytes)| bytes.map(|bytes| format!("{property}={bytes}")))
  .collect()
}

fn write_files(jail: &jail::Jail, configuration: &Configuration) -> error::Result<()> {
  if let Some(dns) = &configuration.dns {
    write(jail, "/etc/resolv.conf", &dns.resolv_conf(), false)?;
  }
  if !configuration.hosts.is_empty() {
    write(jail, "/etc/hosts", &hosts(&configuration.hosts), true)?;
  }
  Ok(())
}

/// Writes or appends `text` to `path` from inside the jail, so symlinks in
/// the jail's root resolve within it.
fn write(jail: &jail::Jail, path: &str, text: &str, append: bool) -> error::Result<()> {
  let script = if append { r#"cat >> "$0""# } else { r#"cat > "$0""# };
  let process = jail.spawn(message::Exec::new(["/bin/sh", "-c", script, path]))?;
  process.write(text.as_bytes())?;
  process.close_input()?;
  process.finish(
    &format!("writing {path} in jail {}", jail.name()),
    Some(agent::QUICK),
    &mut std::io::sink(),
  )
}

fn stop(agent: &agent::Agent, id: &str) -> error::Result<()> {
  match jail::Jail::find(agent, id)? {
    Some(jail) => jail.stop(),
    None => Ok(()),
  }
}

fn delete(agent: &agent::Agent, id: &str, dataset: &str) -> error::Result<()> {
  let zfs = zfs::Zfs::new(agent);

  match jail::Jail::find(agent, id)? {
    Some(jail) => jail.stop()?,
    // The jail may be gone while its rctl rules and mounts remain: removed
    // outside this crate, or a stop failed while it was dying.
    None => jail::clean_up(agent, id, &zfs.mountpoint(dataset)?)?,
  }
  zfs.destroy(dataset)
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn writes_resolv_conf_with_each_part_given() {
    let dns = Dns {
      nameservers: vec!["10.66.0.1".into(), "192.0.2.53".into()],
      domain: Some("example".into()),
      search: vec!["one.example".into(), "two.example".into()],
      options: vec!["ndots:2".into(), "edns0".into()],
    };

    assert_eq!(
      dns.resolv_conf(),
      "domain example\nsearch one.example two.example\nnameserver 10.66.0.1\nnameserver 192.0.2.53\noptions ndots:2 edns0\n"
    );
    assert_eq!(Dns::default().resolv_conf(), "");
  }

  #[test]
  fn writes_a_hosts_line_for_each_address() {
    let lines = hosts(&[
      Host {
        address: "192.0.2.1".into(),
        names: vec!["db.test".into(), "db".into()],
      },
      Host {
        address: "2001:db8::1".into(),
        names: vec!["cache".into()],
      },
    ]);

    assert_eq!(lines, "192.0.2.1 db.test db\n2001:db8::1 cache\n");
  }

  #[test]
  fn sets_a_quota_for_each_disk_size_given() {
    let sized = |rootfs, writable_layer| Configuration {
      rootfs_size_in_bytes: rootfs,
      writable_layer_size_in_bytes: writable_layer,
      ..Configuration::default()
    };

    assert_eq!(
      quotas(&sized(Some(8 << 30), Some(1 << 30))),
      ["refquota=8589934592", "quota=1073741824"]
    );
    assert_eq!(quotas(&sized(None, Some(1 << 30))), ["quota=1073741824"]);
    assert!(quotas(&sized(None, None)).is_empty());
  }

  #[test]
  fn takes_ids_that_name_a_jail_and_a_dataset() {
    for id in ["web", "web-1", "build_2", "1st"] {
      assert!(check_id(id).is_ok(), "{id}");
    }
    for id in ["", "42", "a.b", "a/b", "a b", "-x", "_x", "café"] {
      assert!(check_id(id).is_err(), "{id:?}");
    }
  }
}
