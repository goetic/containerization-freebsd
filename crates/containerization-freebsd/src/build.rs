//! Cached builds in the guest. Each step runs in a jail on a clone of the
//! previous step's snapshot, and its result is snapshotted under a key hashed
//! from that snapshot's name and the step, so a built step never runs again.

use crate::agent::{self, Spawn};
use crate::jail::{self, mount, network};
use crate::{digest, error, zfs};
use containerization_freebsd_protocol::message;

/// The snapshot taken of each step's dataset once the step succeeds.
const BUILT: &str = "built";

/// A script run with `/bin/sh -c`, from `/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
  pub script: String,
  pub network: network::Network,
  /// The user the script runs as, looked up in the jail's `/etc/passwd` and
  /// `/etc/group`; `HOME` is that user's unless `env` sets it. `None` runs
  /// the script as root.
  pub user: Option<message::User>,
  /// Added to the script's environment, which is otherwise the agent's.
  pub env: Vec<(String, String)>,
  /// Mounted in order before the script runs, and unmounted before the step
  /// is snapshotted. A destination that has to be created stays in the
  /// snapshot as an empty directory. The key covers each mount's kind,
  /// destination, and options, but not its source, a guest path that can
  /// differ between sessions: put a digest of what the script reads from it
  /// in `key_inputs`.
  pub mounts: Vec<mount::Mount>,
  /// Hashed into the step's key: what the script depends on that the step
  /// doesn't show, such as a digest of the files it reads from a mount.
  pub key_inputs: Vec<String>,
}

impl Step {
  /// A step run as root on `Network::Inherit`, with no mounts.
  pub fn new(script: impl Into<String>) -> Self {
    Self {
      script: script.into(),
      network: network::Network::default(),
      user: None,
      env: Vec::new(),
      mounts: Vec::new(),
      key_inputs: Vec::new(),
    }
  }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Built {
  /// The last step's snapshot.
  pub snapshot: String,
  /// Steps that ran, and steps already built.
  pub ran: usize,
  pub cached: usize,
}

pub struct Builder<'a> {
  agent: &'a agent::Agent,
  zfs: zfs::Zfs<'a>,
  store: String,
}

impl<'a> Builder<'a> {
  /// Builds into datasets under `store`, such as `images/builds`. `build`
  /// creates and mounts `store` if needed.
  pub fn new(agent: &'a agent::Agent, store: &str) -> Self {
    Self {
      agent,
      zfs: zfs::Zfs::new(agent),
      store: store.to_string(),
    }
  }

  /// Builds `steps` on the snapshot `from`, running only those not built
  /// before, with their stdout and stderr to `output`. Builds into one store
  /// must not run concurrently.
  pub fn build(&self, from: &str, steps: &[Step], output: &mut dyn FnMut(&[u8])) -> error::Result<Built> {
    self.run(from, steps, zfs::Existing::Reuse, output)
  }

  /// Like `build`, but runs every step, even one built before, for steps
  /// whose result changes over time, such as one that installs the latest
  /// release of a program. Each step's new snapshot replaces the old one
  /// under its key, so later builds reuse it; a step that fails leaves the
  /// old one. The datasets of replaced snapshots are renamed to
  /// `<key>-replaced-<n>` in the store rather than destroyed, since later
  /// steps and containers can be clones of them. Destroying them once
  /// nothing depends on them is the caller's job.
  pub fn rebuild(&self, from: &str, steps: &[Step], output: &mut dyn FnMut(&[u8])) -> error::Result<Built> {
    self.run(from, steps, zfs::Existing::Replace, output)
  }

  fn run(
    &self,
    from: &str,
    steps: &[Step],
    existing: zfs::Existing,
    output: &mut dyn FnMut(&[u8]),
  ) -> error::Result<Built> {
    let chain = zfs::SnapshotChain::open(&self.zfs, &self.store, BUILT)?;
    let mut built = Built {
      snapshot: from.to_string(),
      ran: 0,
      cached: 0,
    };

    for (index, step) in steps.iter().enumerate() {
      let key = key(&built.snapshot, step);
      let (snapshot, cache) = chain
        .link(Some(&built.snapshot), &key, existing, |_, root| {
          self.in_jail(root, &key, step, output)
        })
        .map_err(|error| error.context(format!("step {} of {}", index + 1, steps.len())))?;
      match cache {
        zfs::Cache::Hit => built.cached += 1,
        zfs::Cache::Miss => built.ran += 1,
      }
      built.snapshot = snapshot;
    }
    Ok(built)
  }

  /// Runs `step` in a jail rooted at `root`, a step's dataset.
  fn in_jail(&self, root: &str, key: &str, step: &Step, output: &mut dyn FnMut(&[u8])) -> error::Result<()> {
    let name = format!("cfbsd-build-{}", &key[..16]);
    let jail = jail::Jail::start(self.agent, &name, root, &step.network, &["mount.devfs"])?;

    let exit = step
      .mounts
      .iter()
      .try_for_each(|mount| jail.mount(mount))
      .and_then(|()| run_script(&jail, step, output));
    // Remove resolv.conf from inside the jail, so that a symlink the script
    // left on the path can't lead outside.
    let removed = match step.network {
      network::Network::None => Ok(()),
      _ => jail.remove_resolv_conf(),
    };
    jail.stop()?;
    removed?;

    match exit? {
      exit if exit.success() => Ok(()),
      exit => Err(error::Error::Guest(format!("the script exited with {exit}"))),
    }
  }
}

/// The step's cache key: the sha256 of its base snapshot's name, its network
/// kind, script, user, and environment, each mount's kind, destination, and
/// options, and its key inputs. Interface addresses and mount sources are left
/// out, so a step keeps its key on re-leased interfaces and across sessions.
fn key(from: &str, step: &Step) -> String {
  // Renaming these changes every key, so every step built before runs again.
  let network = match step.network {
    network::Network::None => "None",
    network::Network::Inherit => "Inherit",
    network::Network::Nat => "Nat",
    network::Network::Interfaces(_) => "Interfaces",
  };
  let mut fields = digest::Fields::default();

  fields.field(from).field(network).field(&step.script);
  match &step.user {
    None => fields.count(0),
    Some(user) => fields
      .count(1)
      .field(&user.name)
      .list(&user.group)
      .list(&user.groups),
  };
  fields.count(step.env.len());
  for (name, value) in &step.env {
    fields.field(name).field(value);
  }
  fields.count(step.mounts.len());
  for mount in &step.mounts {
    fields
      .field(&mount.kind)
      .field(&mount.destination)
      .list(&mount.options);
  }
  fields.list(&step.key_inputs).finish()
}

fn run_script(jail: &jail::Jail, step: &Step, output: &mut dyn FnMut(&[u8])) -> error::Result<message::Exit> {
  let process = jail.spawn(message::Exec {
    cwd: Some("/".into()),
    user: step.user.clone(),
    env: step.env.clone(),
    ..message::Exec::new(["/bin/sh", "-c", &step.script])
  })?;
  process.close_input()?;

  loop {
    match process.recv()? {
      agent::channel::Output::Stdout(bytes) | agent::channel::Output::Stderr(bytes) => output(&bytes),
      agent::channel::Output::Exited(exit) => return Ok(exit),
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::machine;

  const FROM: &str = "images/userland@base";

  fn on(network: network::Network) -> Step {
    Step {
      network,
      ..Step::new("echo one")
    }
  }

  fn leased(address: &str) -> network::Network {
    network::Network::Interfaces(vec![network::Interface {
      mac: machine::Mac([0x02, 0x00, 0x5e, 0x10, 0x00, 0x01]),
      address: address.into(),
      gateway: Some("192.168.64.1".into()),
    }])
  }

  #[test]
  fn keeps_the_keys_of_steps_built_before() {
    assert_eq!(
      key(FROM, &on(network::Network::Inherit)),
      "e8a70b100aed729b3f56d4a5f8b5a7eaf4efcb536a1115e92bbe08abbfa62ed5"
    );
    assert_eq!(
      key(FROM, &on(network::Network::None)),
      "7ef31d45693aa7999e2c2818063f7518b33804b8bfa89483a52b54b4b0a119b1"
    );
  }

  #[test]
  fn keys_a_step_on_interfaces_by_its_network_not_its_addresses() {
    let first = key(FROM, &on(leased("192.168.64.3/24")));

    assert_eq!(key(FROM, &on(leased("192.168.64.140/24"))), first);
    assert_ne!(key(FROM, &on(network::Network::Nat)), first);
  }

  fn as_user(name: &str) -> Option<message::User> {
    Some(message::User {
      name: name.into(),
      ..message::User::default()
    })
  }

  #[test]
  fn keys_a_step_by_its_user_environment_mounts_and_inputs() {
    let plain = Step::new("echo one");
    let changed = [
      Step {
        user: as_user("nobody"),
        ..plain.clone()
      },
      Step {
        user: Some(message::User {
          group: Some("wheel".into()),
          ..as_user("nobody").unwrap()
        }),
        ..plain.clone()
      },
      Step {
        env: vec![("GREETING".into(), "hello".into())],
        ..plain.clone()
      },
      Step {
        mounts: vec![mount::Mount::directory("/var/context", "/context")],
        ..plain.clone()
      },
      Step {
        mounts: vec![mount::Mount::directory("/var/context", "/context").read_only()],
        ..plain.clone()
      },
      Step {
        mounts: vec![mount::Mount::tmpfs("/context")],
        ..plain.clone()
      },
      Step {
        key_inputs: vec!["sha256:aa".into()],
        ..plain.clone()
      },
    ];
    let keys: Vec<String> = std::iter::once(&plain)
      .chain(&changed)
      .map(|step| key(FROM, step))
      .collect();

    for (index, first) in keys.iter().enumerate() {
      assert!(
        !keys[index + 1..].contains(first),
        "step {index}'s key is another's: {keys:?}"
      );
    }
  }

  #[test]
  fn keys_a_mount_by_where_it_lands_not_its_source() {
    let mounting = |source: &str| Step {
      mounts: vec![mount::Mount::directory(source, "/context").read_only()],
      ..Step::new("cat /context/greeting")
    };

    assert_eq!(
      key(FROM, &mounting("/mnt/share/first")),
      key(FROM, &mounting("/mnt/share/second"))
    );
  }

  #[test]
  fn does_not_confuse_an_environment_with_its_bytes_run_together() {
    let with_env = |env: &[(&str, &str)]| Step {
      env: env
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect(),
      ..Step::new("env")
    };

    assert_ne!(
      key(FROM, &with_env(&[("AB", "C")])),
      key(FROM, &with_env(&[("A", "BC")]))
    );
    assert_ne!(
      key(FROM, &with_env(&[("A", "B"), ("C", "D")])),
      key(FROM, &with_env(&[("A", "BCD")]))
    );
  }
}
