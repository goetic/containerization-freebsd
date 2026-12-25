//! A guest's Virtualization.framework configuration and VM lifecycle: start,
//! pause, save, restore and shutdown.

use crate::agent::{self, Spawn};
#[cfg(feature = "kernel-messages")]
use crate::kernel_messages;
use crate::{clock, error};
use containerization_freebsd_protocol::message;
use dispatch2::{DispatchQueue, DispatchRetained};
use std::fmt;
use std::fs::{File, TryLockError};
use std::io::{PipeReader, PipeWriter};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use url::Url;
use virtualization::boot_loader::{
  EFIBootLoader, EFIVariableStore, EFIVariableStoreInitializationOptions, GenericMachineIdentifier,
  GenericPlatformConfiguration,
};
use virtualization::directory_sharing::{
  DirectorySharingDeviceConfiguration, SharedDirectory, SingleDirectoryShare, VirtioFileSystemDeviceConfiguration,
};
use virtualization::network::{
  MACAddress, NATNetworkDeviceAttachment, NetworkDeviceConfiguration, VirtioNetworkDeviceConfiguration,
};
use virtualization::serial_port::{
  FileHandleSerialPortAttachment, SerialPortConfiguration, VirtioConsoleDeviceSerialPortConfiguration,
};
use virtualization::storage::{
  DiskImageStorageDeviceAttachment, StorageDeviceConfiguration, VirtioBlockDeviceConfiguration,
};
use virtualization::virtual_machine::{VirtualMachine, VirtualMachineState};
use virtualization::virtual_machine_configuration::VirtualMachineConfiguration;

/// A host directory exported over virtio-fs and mounted in the guest with
/// `Machine::mount_share`.
///
/// On a case-insensitive volume (macOS's default), names differing only in
/// case are one file. FreeBSD's base has such pairs, like `/usr/bin/cc` and
/// `CC`, so a base tree extracted onto such a share loses one of each pair.
#[derive(Clone, Debug)]
pub struct Share {
  pub tag: String,
  pub path: PathBuf,
  pub read_only: bool,
}

/// A network device's MAC address. It displays and parses as ifconfig(8)
/// prints it, such as `02:00:5e:10:00:01`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Mac(pub [u8; 6]);

impl From<[u8; 6]> for Mac {
  fn from(octets: [u8; 6]) -> Self {
    Self(octets)
  }
}

impl fmt::Display for Mac {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    let [a, b, c, d, e, f] = self.0;
    write!(formatter, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
  }
}

impl FromStr for Mac {
  type Err = error::Error;

  /// Parses six pairs of hex digits separated by colons.
  fn from_str(text: &str) -> error::Result<Self> {
    let invalid = || error::Error::Invalid(format!("{text:?} is not a MAC address"));
    let mut octets = [0; 6];
    let mut parts = text.split(':');

    for octet in &mut octets {
      *octet = parts
        .next()
        .filter(|part| part.len() == 2)
        .and_then(|part| u8::from_str_radix(part, 16).ok())
        .ok_or_else(invalid)?;
    }
    if parts.next().is_some() {
      return Err(invalid());
    }
    Ok(Self(octets))
  }
}

/// A raw disk image attached after the root disk, such as one holding a ZFS
/// pool of images. `Machine::disk_device` finds its guest device.
#[derive(Clone, Debug)]
pub struct Disk {
  pub path: PathBuf,
  /// The virtio-blk serial, which the guest reports as the disk's ident: at
  /// most 20 ASCII bytes.
  pub identifier: String,
  pub read_only: bool,
}

impl Disk {
  /// Creates a sparse raw disk of `size` bytes at `path`, failing if `path`
  /// exists, and returns it to attach read-write as `identifier`.
  pub fn create(path: impl Into<PathBuf>, identifier: impl Into<String>, size: u64) -> error::Result<Self> {
    let path = path.into();
    File::options()
      .write(true)
      .create_new(true)
      .open(&path)
      .and_then(|file| file.set_len(size))
      .map_err(error::Error::io(format!("creating {}", path.display())))?;

    Ok(Self {
      path,
      identifier: identifier.into(),
      read_only: false,
    })
  }
}

/// The configuration that every boot of one guest must reuse.
#[derive(Clone, Debug)]
pub struct Layout {
  pub cpus: usize,
  pub disk: PathBuf,
  pub memory: u64,
  /// Attach a NAT network device with `mac`, as `vtnet0`.
  pub nat: bool,
  /// A volume attached after the disk, such as a NoCloud seed. It is
  /// writable because nuageinit mounts a FAT seed read-write, which fails on
  /// a read-only device.
  pub seed: Option<PathBuf>,
  /// Disks attached after the seed, in this order.
  pub disks: Vec<Disk>,
  pub shares: Vec<Share>,
  pub variables: PathBuf,
  pub identifier: Vec<u8>,
  pub mac: Mac,
  /// MACs of extra NAT network devices for jails' interfaces
  /// (`Network::Interfaces`); each moves into the VNET jail that names it.
  /// They're declared up front because Virtualization can't hot-add devices.
  /// The guest runs DHCP only on `vtnet0`: the `nat` device, or the first of
  /// these when `nat` is off.
  pub interfaces: Vec<Mac>,
}

pub struct Machine {
  pub agent: agent::Agent,
  clock: clock::ClockSync,
  nat: bool,
  disk_images: Vec<DiskImage>,
  #[cfg_attr(not(feature = "kernel-messages"), allow(dead_code))]
  debug: DebugDevices,
  machine: VirtualMachine,
  queue: DispatchRetained<DispatchQueue>,
}

/// Devices added by debug features, which must live as long as the machine.
#[derive(Default)]
struct DebugDevices {
  #[cfg(feature = "kernel-messages")]
  memory: kernel_messages::Memory,
}

/// A disk image that a machine attaches: its disk, its seed, or one of its
/// disks.
struct DiskImage {
  path: PathBuf,
  read_only: bool,
}

impl DiskImage {
  /// Whether another file handle holds a flock(2) on the image that keeps a
  /// machine from attaching it. Takes and drops the lock a machine would
  /// need: shared on a read-only image, else exclusive. A machine starting
  /// on the image at that moment could fail, so this is only for explaining
  /// a failed start.
  fn locked_elsewhere(&self) -> bool {
    let Ok(file) = File::open(&self.path) else {
      return false;
    };
    let locked = if self.read_only {
      file.try_lock_shared()
    } else {
      file.try_lock()
    };

    matches!(locked, Err(TryLockError::WouldBlock))
  }
}

fn url(path: &Path) -> error::Result<Url> {
  Url::from_file_path(path).map_err(|()| error::Error::Invalid(format!("{} is not absolute", path.display())))
}

impl Layout {
  /// A first-boot layout for `disk`: a new machine identifier, a random
  /// locally administered MAC, and a fresh EFI variable store in `directory`;
  /// 4 CPUs, 4 GiB, and no NAT, seed, extra disks, shares or interfaces.
  pub fn first(directory: &Path, disk: PathBuf) -> error::Result<Self> {
    let variables = directory.join("efi-variables");
    let _ = std::fs::remove_file(&variables);

    EFIVariableStore::with_creating_variable_store_at_and_options(
      &url(&variables)?,
      EFIVariableStoreInitializationOptions::new(0),
    )
    .map_err(error::Error::virtualization("create the EFI variable store"))?;

    Ok(Self {
      cpus: 4,
      disk,
      memory: 4 << 30,
      nat: false,
      seed: None,
      disks: Vec::new(),
      shares: Vec::new(),
      variables,
      identifier: GenericMachineIdentifier::new()
        .map_err(error::Error::virtualization("make a machine identifier"))?
        .data_representation(),
      mac: Mac(
        MACAddress::random_locally_administered()
          .map_err(error::Error::virtualization("make a MAC address"))?
          .ethernet_address(),
      ),
      interfaces: Vec::new(),
    })
  }

  #[cfg_attr(not(feature = "kernel-messages"), allow(unused_variables))]
  fn configuration(
    &self,
    debug: &DebugDevices,
  ) -> error::Result<(VirtualMachineConfiguration, PipeReader, PipeWriter)> {
    let failed = error::Error::virtualization;
    let configuration = VirtualMachineConfiguration::new().map_err(failed("make a configuration"))?;

    configuration.set_platform(&self.platform()?);
    configuration.set_boot_loader(Some(&self.boot_loader()?));
    configuration.set_cpu_count(isize::try_from(self.cpus).unwrap_or(isize::MAX));
    configuration.set_memory_size(self.memory);

    let storage = self.storage_devices()?;
    let storage: Vec<&dyn StorageDeviceConfiguration> = storage
      .iter()
      .map(|device| device as &dyn StorageDeviceConfiguration)
      .collect();
    configuration.set_storage_devices(&storage);

    let networks = self.network_devices()?;
    let networks: Vec<&dyn NetworkDeviceConfiguration> = networks
      .iter()
      .map(|device| device as &dyn NetworkDeviceConfiguration)
      .collect();
    configuration.set_network_devices(&networks);

    let (serial, output, input) = console()?;
    configuration.set_serial_ports(&[&serial]);

    let shares = self.share_devices()?;
    let shares: Vec<&dyn DirectorySharingDeviceConfiguration> = shares
      .iter()
      .map(|device| device as &dyn DirectorySharingDeviceConfiguration)
      .collect();
    configuration.set_directory_sharing_devices(&shares);

    #[cfg(feature = "kernel-messages")]
    configuration.set_custom_virtio_devices(&[&debug
      .memory
      .configuration()
      .map_err(failed("make the memory device"))?]);

    // No graphics device: FreeBSD hangs attaching vtgpu(4). No entropy
    // device: suspected of stalling rc. No USB: Apple's xHCI reportedly aborts
    // the VM under xhci(4).

    configuration
      .validate()
      .map_err(failed("validate the configuration"))?;

    Ok((configuration, output, input))
  }

  fn platform(&self) -> error::Result<GenericPlatformConfiguration> {
    let failed = error::Error::virtualization;
    let platform = GenericPlatformConfiguration::new().map_err(failed("make a platform"))?;
    let identifier = GenericMachineIdentifier::with_data_representation(&self.identifier)
      .map_err(failed("read the machine identifier"))?
      .ok_or_else(|| error::Error::Guest("the machine identifier did not parse".to_string()))?;

    platform.set_machine_identifier(&identifier);
    Ok(platform)
  }

  fn boot_loader(&self) -> error::Result<EFIBootLoader> {
    let failed = error::Error::virtualization;
    let boot_loader = EFIBootLoader::new().map_err(failed("make the EFI boot loader"))?;
    let variables = EFIVariableStore::new(&url(&self.variables)?).map_err(failed("open the EFI variable store"))?;

    boot_loader.set_variable_store(Some(&variables));
    Ok(boot_loader)
  }

  /// The disk, then the seed, then the other disks.
  fn storage_devices(&self) -> error::Result<Vec<VirtioBlockDeviceConfiguration>> {
    let mut devices = vec![block_device(&self.disk, false, "the disk")?];

    if let Some(seed) = &self.seed {
      devices.push(block_device(seed, false, "the seed")?);
    }
    for disk in &self.disks {
      VirtioBlockDeviceConfiguration::validate_block_device_identifier(&disk.identifier)
        .map_err(error::Error::virtualization("check the disk's identifier"))?;
      let device = block_device(&disk.path, disk.read_only, "a disk")?;
      device.set_block_device_identifier(&disk.identifier);
      devices.push(device);
    }
    Ok(devices)
  }

  /// The disk images that `storage_devices` attaches, in its order.
  fn disk_images(&self) -> Vec<DiskImage> {
    let writable = |path: &PathBuf| DiskImage {
      path: path.clone(),
      read_only: false,
    };

    std::iter::once(writable(&self.disk))
      .chain(self.seed.iter().map(writable))
      .chain(self.disks.iter().map(|disk| DiskImage {
        path: disk.path.clone(),
        read_only: disk.read_only,
      }))
      .collect()
  }

  /// A NAT network device with `mac` if `nat` is set, then one for each of
  /// `interfaces`.
  fn network_devices(&self) -> error::Result<Vec<VirtioNetworkDeviceConfiguration>> {
    let failed = error::Error::virtualization;

    self
      .nat
      .then_some(self.mac)
      .into_iter()
      .chain(self.interfaces.iter().copied())
      .map(|mac| {
        let network = VirtioNetworkDeviceConfiguration::new().map_err(failed("make a network device"))?;
        network.set_attachment(Some(&NATNetworkDeviceAttachment::new().map_err(failed("make NAT"))?));
        network.set_mac_address(&MACAddress::new(mac.0).map_err(failed("set a MAC address"))?);
        Ok(network)
      })
      .collect()
  }

  fn share_devices(&self) -> error::Result<Vec<VirtioFileSystemDeviceConfiguration>> {
    let failed = error::Error::virtualization;

    self
      .shares
      .iter()
      .map(|share| {
        let directory =
          SharedDirectory::new(&url(&share.path)?, share.read_only).map_err(failed("share the directory"))?;
        let device =
          VirtioFileSystemDeviceConfiguration::new(&share.tag).map_err(failed("make the virtio-fs device"))?;
        device.set_share(Some(
          &SingleDirectoryShare::new(&directory).map_err(failed("make the share"))?,
        ));
        Ok(device)
      })
      .collect()
  }

  /// Checks that Virtualization can save and restore this configuration.
  pub fn validate_save_restore(&self) -> error::Result<()> {
    let queue = DispatchQueue::new("containerization-freebsd-validate", None);
    let debug = DebugDevices::default();

    on_queue(&queue, || {
      let (configuration, _, _) = self.configuration(&debug)?;
      configuration
        .validate_save_restore_support()
        .map_err(error::Error::virtualization("validate save/restore support"))
    })
  }

  /// Creates a machine for this guest without starting it.
  pub fn machine(&self, name: &str) -> error::Result<Machine> {
    let queue = DispatchQueue::new(name, None);
    let debug = DebugDevices::default();
    let (machine, output, input) = on_queue(&queue, || {
      let (configuration, output, input) = self.configuration(&debug)?;
      let machine =
        VirtualMachine::with_queue(&configuration, &queue).map_err(error::Error::virtualization("make the machine"))?;

      Ok::<_, error::Error>((machine, output, input))
    })?;

    let agent = agent::Agent::new(output, input);
    Ok(Machine {
      clock: clock::ClockSync::start(agent.share()),
      agent,
      nat: self.nat,
      disk_images: self.disk_images(),
      debug,
      machine,
      queue,
    })
  }
}

/// A virtio-blk device for the disk image at `path`; `what` names it in
/// errors.
fn block_device(path: &Path, read_only: bool, what: &str) -> error::Result<VirtioBlockDeviceConfiguration> {
  let attachment = DiskImageStorageDeviceAttachment::new(&url(path)?, read_only)
    .map_err(error::Error::virtualization(format!("attach {what}")))?;

  VirtioBlockDeviceConfiguration::new(&attachment).map_err(error::Error::virtualization(format!("make {what} device")))
}

/// The agent's channel, a single-port virtio console (`/dev/ttyV0.0` in the
/// guest), and the host's pipe ends for its output and input. Not multiport:
/// when vtcon(4) attaches a multiport console under Virtualization, rc stalls
/// before networking.
fn console() -> error::Result<(VirtioConsoleDeviceSerialPortConfiguration, PipeReader, PipeWriter)> {
  let failed = error::Error::virtualization;
  let (output, guest_output) = std::io::pipe().map_err(error::Error::io("make the console's pipes"))?;
  let (guest_input, input) = std::io::pipe().map_err(error::Error::io("make the console's pipes"))?;
  let serial = VirtioConsoleDeviceSerialPortConfiguration::new().map_err(failed("make the console"))?;

  serial.set_attachment(Some(
    &FileHandleSerialPortAttachment::new(Some(OwnedFd::from(guest_input)), Some(OwnedFd::from(guest_output)))
      .map_err(failed("attach the console"))?,
  ));
  Ok((serial, output, input))
}

pub(crate) fn on_queue<T: Send>(queue: &DispatchQueue, work: impl FnOnce() -> T + Send) -> T {
  let mut result = None;

  queue.exec_sync(|| result = Some(work()));

  result.expect("the queue ran the work")
}

type Done = Box<dyn FnOnce(error::Result<(), virtualization::error::Error>) + Send>;

impl Machine {
  /// Runs `operation` on the machine's queue and waits for its completion
  /// handler.
  fn completed(
    &self,
    action: &str,
    operation: impl FnOnce(&VirtualMachine, Done) -> error::Result<(), virtualization::error::Error> + Send,
  ) -> error::Result<()> {
    let (sender, receiver) = mpsc::channel();
    let machine = &self.machine;

    on_queue(&self.queue, || {
      operation(
        machine,
        Box::new(move |result| {
          let _ = sender.send(result);
        }),
      )
    })
    .map_err(error::Error::virtualization(action))?;

    receiver
      .recv()
      .map_err(|_| error::Error::Guest(format!("{action}: Virtualization dropped the completion handler")))?
      .map_err(error::Error::virtualization(action))
  }

  /// Starts the machine. Virtualization locks each of its disk images while
  /// it runs and won't start another machine on one, so two guests never
  /// import one ZFS pool. Starting on an image that another machine or
  /// process holds fails with `Error::Invalid` naming it.
  pub fn start(&self) -> error::Result<()> {
    self
      .completed("start", |machine, done| {
        machine.start(done);
        Ok(())
      })
      .map_err(|error| self.locked_out("start", error))
  }

  pub fn pause(&self) -> error::Result<()> {
    self.completed("pause", |machine, done| {
      machine.pause(done);
      Ok(())
    })?;
    self.clock.set_paused(true);
    Ok(())
  }

  /// Resumes the machine and syncs the guest's clock, which fell behind while
  /// the machine was paused.
  pub fn resume(&self) -> error::Result<()> {
    self.completed("resume", |machine, done| {
      machine.resume(done);
      Ok(())
    })?;
    self.clock.set_paused(false);
    let _ = self.agent.sync_clock();
    Ok(())
  }

  /// Stops the VM without a guest shutdown, like pulling its power.
  pub fn force_stop(&self) -> error::Result<()> {
    self.completed("stop", |machine, done| {
      machine.stop(done);
      Ok(())
    })
  }

  /// Unmounts the guest's virtio-fs shares, pauses, and saves the machine's
  /// state to `path`, leaving it paused. Fails if a share is busy. Remount the
  /// shares after restoring.
  ///
  /// A share mounted across a save goes stale: the host's virtio-fs server
  /// restarts with the restored machine and forgets the files the guest
  /// cached, so each cached file fails once.
  pub fn save(&self, path: &Path) -> error::Result<()> {
    let url = url(path)?;

    self
      .agent
      .check(&["umount", "-A", "-t", "virtiofs"], agent::QUICK)?;
    self.pause()?;
    self.completed("save the machine's state", |machine, done| {
      machine.save_machine_state_to(&url, done)
    })
  }

  /// Returns the guest device of the disk with `identifier`, such as
  /// `/dev/vtbd1`. It scans `kern.disks` because the image disables the
  /// `/dev/diskid` labels that would otherwise name it.
  pub fn disk_device(&self, identifier: &str) -> error::Result<String> {
    let mut devices: Vec<String> = self
      .agent
      .disks()?
      .into_iter()
      .filter(|disk| disk.ident.as_deref() == Some(identifier))
      .map(|disk| disk.device)
      .collect();

    match devices.len() {
      1 => Ok(devices.remove(0)),
      0 => Err(error::Error::Guest(format!(
        "no disk has the identifier {identifier:?}"
      ))),
      _ => Err(error::Error::Guest(format!(
        "disks {devices:?} all have the identifier {identifier:?}"
      ))),
    }
  }

  /// Mounts the share tagged `tag` at `path` in the guest, creating the
  /// directory if needed.
  pub fn mount_share(&self, tag: &str, path: &str) -> error::Result<()> {
    self.agent.mount(message::Mount {
      kind: "virtiofs".to_string(),
      source: tag.to_string(),
      destination: message::GuestPath {
        path: path.to_string(),
        jail: None,
      },
      options: Vec::new(),
    })
  }

  /// Restores a state written by `save` into this machine, which must have the
  /// same layout and not have started. The machine stays paused; on resume,
  /// the guest's agent answers the Hello this sends. Like `start`, fails with
  /// `Error::Invalid` if another machine or process holds one of its disk
  /// images.
  pub fn restore(&self, path: &Path) -> error::Result<()> {
    let url = url(path)?;
    let action = "restore the machine's state";

    self
      .completed(action, |machine, done| machine.restore_machine_state_from(&url, done))
      .map_err(|error| self.locked_out(action, error))?;
    self.clock.set_paused(true);
    self.agent.rejoin()
  }

  pub fn state(&self) -> VirtualMachineState {
    let machine = &self.machine;

    on_queue(&self.queue, || machine.state())
  }

  /// Waits for a session with the guest's agent. With NAT, also waits for the
  /// default route and its interface's link: rc adds the route after starting
  /// the agent, and a restored machine's link comes up after the agent
  /// answers.
  pub fn wait_ready(&self, timeout: Duration) -> error::Result<()> {
    let started = Instant::now();

    self.agent.wait_ready(timeout)?;
    if self.nat {
      self
        .agent
        .await_route(timeout.saturating_sub(started.elapsed()))?;
    }
    Ok(())
  }

  /// Asks the guest to power off and waits for it to stop.
  pub fn shut_down(&self, timeout: Duration) -> error::Result<()> {
    self.agent.launch(&["shutdown", "-p", "now"])?;
    self.wait_stopped(timeout)
  }

  /// Waits for the guest to power itself off.
  pub fn wait_stopped(&self, timeout: Duration) -> error::Result<()> {
    let started = Instant::now();

    while started.elapsed() < timeout {
      if self.stopped()? {
        return Ok(());
      }
      std::thread::sleep(Duration::from_millis(100));
    }

    Err(error::Error::Timeout(format!(
      "the guest did not stop within {}s",
      timeout.as_secs()
    )))
  }

  /// `error`, from `action`, unless another machine or process holds a lock
  /// on one of this machine's disk images. Virtualization then says only
  /// "The storage device attachment is invalid", so this names the images.
  fn locked_out(&self, action: &str, error: error::Error) -> error::Error {
    let locked: Vec<String> = self
      .disk_images
      .iter()
      .filter(|image| image.locked_elsewhere())
      .map(|image| image.path.display().to_string())
      .collect();

    if locked.is_empty() {
      return error;
    }
    error::Error::Invalid(format!(
      "{action}: another machine or process holds a lock on {}",
      locked.join(", ")
    ))
  }

  /// Whether the machine has stopped. Fails if it stopped with an error.
  pub(crate) fn stopped(&self) -> error::Result<bool> {
    match self.state() {
      VirtualMachineState::Stopped => Ok(true),
      VirtualMachineState::Error => Err(error::Error::Guest("the machine stopped with an error".to_string())),
      _ => Ok(false),
    }
  }

  /// Returns the kernel message buffer, read from guest RAM, or why it
  /// couldn't be read.
  #[cfg(feature = "kernel-messages")]
  pub fn kernel_messages(&self) -> error::Result<String> {
    self.debug.memory.kernel_messages()
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn writes_and_reads_a_mac_as_ifconfig_does() {
    let mac = Mac([0x02, 0x00, 0x5e, 0x10, 0x0a, 0xff]);

    assert_eq!(mac.to_string(), "02:00:5e:10:0a:ff");
    assert_eq!("02:00:5e:10:0a:ff".parse::<Mac>().unwrap(), mac);
    assert_eq!("02:00:5E:10:0A:FF".parse::<Mac>().unwrap(), mac);
    for text in [
      "",
      "02:00:5e:10:0a",
      "02:00:5e:10:0a:ff:00",
      "2:0:5e:10:a:ff",
      "02-00-5e-10-0a-ff",
      "zz:00:5e:10:0a:ff",
    ] {
      assert!(matches!(text.parse::<Mac>(), Err(error::Error::Invalid(_))), "{text:?}");
    }
  }

  #[test]
  fn finds_a_lock_that_keeps_a_machine_from_an_image() {
    let directory = tempfile::tempdir().expect("a temporary directory");
    let path = directory.path().join("images.raw");
    std::fs::write(&path, b"").expect("make the image");
    let image = |read_only| DiskImage {
      path: path.clone(),
      read_only,
    };

    assert!(!image(false).locked_elsewhere());
    assert!(!image(true).locked_elsewhere());

    let reader = File::open(&path).expect("open the image");
    reader.try_lock_shared().expect("lock it shared");
    assert!(image(false).locked_elsewhere());
    assert!(!image(true).locked_elsewhere());
    drop(reader);

    let writer = File::open(&path).expect("open the image");
    writer.try_lock().expect("lock it");
    assert!(image(false).locked_elsewhere());
    assert!(image(true).locked_elsewhere());
    drop(writer);

    let missing = DiskImage {
      path: directory.path().join("missing.raw"),
      read_only: false,
    };
    assert!(!missing.locked_elsewhere());
  }

  #[test]
  fn refuses_a_relative_path() {
    let result = url(Path::new("disk.raw"));

    assert!(matches!(result, Err(error::Error::Invalid(_))), "{result:?}");
  }
}
