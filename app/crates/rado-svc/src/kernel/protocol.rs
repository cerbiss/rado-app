//! The Rust twin of `rado-drivers/include/rado_protocol.h`. A test reads the sizes out of
//! that header, so the two cannot drift apart unnoticed.

pub const VERSION: u32 = 1;
pub const PORT_NAME: &str = r"\RadoPort";
pub const WFP_DEVICE: &str = r"\\.\RadoWfp";

pub const PATH_CHARS: usize = 520;
pub const EXTRA_CHARS: usize = 2048;
pub const APP_CHARS: usize = 260;
pub const HOST_CHARS: usize = 256;
pub const MAX_FOLDERS: usize = 64;
pub const MAX_DOMAINS: usize = 4096;
pub const MAX_DOMAIN_BYTES: usize = 256 * 1024;

pub const FLAG_REPLY_EXPECTED: u32 = 0x1;
pub const FLAG_FROM_KERNEL: u32 = 0x2;
pub const FLAG_REGISTRY_DELETE: u32 = 0x8;
pub const FLAG_REGISTRY_CREATE: u32 = 0x10;

pub const VERDICT_ALLOW: u32 = 0;
pub const VERDICT_BLOCK: u32 = 1;

pub const COMMAND_SET_POLICY: u32 = 1;
pub const COMMAND_CLEAR_FOLDERS: u32 = 2;
pub const COMMAND_ADD_FOLDER: u32 = 3;
pub const COMMAND_FLUSH_CACHE: u32 = 5;
pub const COMMAND_GET_STATS: u32 = 6;

const fn ioctl(code: u32) -> u32 {
    (0x8A1D << 16) | (0x3 << 14) | ((0x800 + code) << 2)
}
pub const IOCTL_SET_STATE: u32 = ioctl(0);
pub const IOCTL_SET_DOMAINS: u32 = ioctl(2);
pub const IOCTL_GET_EVENT: u32 = ioctl(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    FileExecute,
    FileModified,
    FilePreModify,
    ProcessCreate,
    RemoteThread,
    DriverLoad,
    RegistryWrite,
    HandleStripped,
}

impl Kind {
    pub fn from_raw(value: u32) -> Option<Self> {
        Some(match value {
            1 => Self::FileExecute,
            2 => Self::FileModified,
            3 => Self::FilePreModify,
            4 => Self::ProcessCreate,
            5 => Self::RemoteThread,
            6 => Self::DriverLoad,
            7 => Self::RegistryWrite,
            8 => Self::HandleStripped,
            _ => return None,
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawEvent {
    pub version: u32,
    pub kind: u32,
    pub flags: u32,
    pub process_id: u32,
    pub parent_process_id: u32,
    pub target_process_id: u32,
    pub session_id: u32,
    pub integrity_rid: u32,
    pub path_chars: u32,
    pub extra_chars: u32,
    pub path: [u16; PATH_CHARS],
    pub extra: [u16; EXTRA_CHARS],
}

/// One event from rado_fs, as text.
#[derive(Debug, Clone)]
pub struct Event {
    pub kind: Kind,
    pub flags: u32,
    pub process_id: u32,
    pub parent_process_id: u32,
    pub target_process_id: u32,
    pub path: String,
    pub extra: String,
}

fn text(units: &[u16], count: u32) -> String {
    // The count comes from the driver, but is bounded here all the same.
    String::from_utf16_lossy(&units[..(count as usize).min(units.len())])
}

impl RawEvent {
    pub fn read(&self) -> Option<Event> {
        if self.version != VERSION {
            return None;
        }
        Some(Event {
            kind: Kind::from_raw(self.kind)?,
            flags: self.flags,
            process_id: self.process_id,
            parent_process_id: self.parent_process_id,
            target_process_id: self.target_process_id,
            path: text(&self.path, self.path_chars),
            extra: text(&self.extra, self.extra_chars),
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Reply {
    pub version: u32,
    pub verdict: u32,
    pub cache_clean: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Policy {
    pub version: u32,
    pub timeout_ms: u32,
    pub block_executables_on_timeout: u32,
    pub scan_on_execute: u32,
    pub notify_on_modify: u32,
    pub shadow_protected: u32,
    pub process_guard: u32,
    pub driver_blocklist: u32,
    pub registry_guard: u32,
    pub self_protect: u32,
    pub clean_cache: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Command {
    pub version: u32,
    pub kind: u32,
    pub process_id: u32,
    pub protect_level: u32,
    pub policy: Policy,
    pub path: [u16; PATH_CHARS],
}

impl Command {
    pub fn new(kind: u32) -> Self {
        Self { version: VERSION, kind, process_id: 0, protect_level: 0, policy: Policy::default(), path: [0; PATH_CHARS] }
    }

    /// `None` if the path does not fit: a cut path would protect the wrong folder.
    pub fn with_path(mut self, path: &str) -> Option<Self> {
        let units: Vec<u16> = path.encode_utf16().collect();
        if units.len() >= PATH_CHARS {
            return None;
        }
        self.path[..units.len()].copy_from_slice(&units);
        Some(self)
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Stats {
    pub files_checked: u64,
    pub blocked: u64,
    pub cache_hits: u64,
    pub timeouts: u64,
    pub processes_checked: u64,
    pub registry_checks: u64,
    pub handles_stripped: u64,
    pub snapshots: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NetState {
    pub version: u32,
    pub isolated: u32,
    pub flags: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawNetEvent {
    pub version: u32,
    pub direction: u32,
    pub action: u32,
    pub protocol: u32,
    pub process_id: u32,
    pub address_family: u32,
    pub remote_port: u32,
    pub local_port: u32,
    pub remote_address: [u8; 16],
    pub app_chars: u32,
    pub host_chars: u32,
    pub app_path: [u16; APP_CHARS],
    pub host: [u8; HOST_CHARS],
    pub dropped: u32,
    pub reserved: u32,
}

/// One connection rado_wfp reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetEvent {
    pub blocked: bool,
    pub inbound: bool,
    pub process_id: u32,
    pub address: std::net::IpAddr,
    pub port: u16,
    pub app: String,
    pub host: String,
}

impl RawNetEvent {
    pub fn read(&self) -> Option<NetEvent> {
        if self.version != VERSION {
            return None;
        }
        let address = match self.address_family {
            4 => {
                let [a, b, c, d, ..] = self.remote_address;
                std::net::IpAddr::from([a, b, c, d])
            }
            6 => std::net::IpAddr::from(self.remote_address),
            _ => return None,
        };
        let host = &self.host[..(self.host_chars as usize).min(HOST_CHARS)];
        Some(NetEvent {
            blocked: self.action == 1,
            inbound: self.direction == 2,
            process_id: self.process_id,
            address,
            port: self.remote_port as u16,
            app: text(&self.app_path, self.app_chars),
            host: String::from_utf8_lossy(host).into_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    const HEADER: &str = include_str!("../../../../rado-drivers/include/rado_protocol.h");

    fn define(name: &str) -> usize {
        HEADER
            .lines()
            .find_map(|line| {
                let mut words = line.split_whitespace();
                (words.next() == Some("#define") && words.next() == Some(name))
                    .then(|| words.next()?.trim_end_matches('u').parse().ok())?
            })
            .unwrap_or_else(|| panic!("{name} is not in the header"))
    }

    #[test]
    fn the_layouts_match_the_c_header() {
        assert_eq!(size_of::<RawEvent>(), define("RADO_SIZE_EVENT"));
        assert_eq!(size_of::<Reply>(), define("RADO_SIZE_REPLY"));
        assert_eq!(size_of::<Policy>(), define("RADO_SIZE_POLICY"));
        assert_eq!(size_of::<Command>(), define("RADO_SIZE_COMMAND"));
        assert_eq!(size_of::<Stats>(), define("RADO_SIZE_STATS"));
        assert_eq!(size_of::<RawNetEvent>(), define("RADO_SIZE_NET_EVENT"));
        assert_eq!(VERSION as usize, define("RADO_PROTOCOL_VERSION"));
        assert_eq!(PATH_CHARS, define("RADO_PATH_CHARS"));
        assert_eq!(EXTRA_CHARS, define("RADO_EXTRA_CHARS"));
        assert_eq!(MAX_FOLDERS, define("RADO_MAX_PROTECTED_FOLDERS"));
        assert_eq!(MAX_DOMAINS, define("RADO_MAX_DOMAINS"));
    }

    #[test]
    fn lengths_from_the_other_side_are_never_trusted() {
        let mut raw = RawEvent {
            version: VERSION,
            kind: 1,
            flags: 0,
            process_id: 4,
            parent_process_id: 0,
            target_process_id: 0,
            session_id: 0,
            integrity_rid: 0,
            path_chars: u32::MAX,
            extra_chars: u32::MAX,
            path: [b'a' as u16; PATH_CHARS],
            extra: [b'b' as u16; EXTRA_CHARS],
        };
        let event = raw.read().unwrap();
        assert_eq!((event.path.len(), event.extra.len()), (PATH_CHARS, EXTRA_CHARS));
        raw.kind = 99;
        assert!(raw.read().is_none());
        raw.kind = 1;
        raw.version = 2;
        assert!(raw.read().is_none());
        assert!(Command::new(COMMAND_ADD_FOLDER).with_path(&"x".repeat(PATH_CHARS)).is_none());
    }
}
