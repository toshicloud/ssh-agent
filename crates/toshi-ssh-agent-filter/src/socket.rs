//! The filtering agent's private files and bounded socket connections.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::net::Shutdown;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::AgentPaths;
use crate::filter::{KNOWN_HOSTS, SOCKET, lock};
use crate::private_stage::PrivateStage;

pub(super) const MAX_AGENT_CONNECTIONS: usize = 32;
pub(super) const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(30);
pub(super) const UPSTREAM_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Owns the staged directory from creation through startup failure or agent shutdown.
pub(super) type Made = PrivateStage;

/// Keep both files together in a fresh `0700` directory, falling back to `/tmp` for long paths.
pub(super) fn listen(
    base: &Path,
    known_hosts: &[String],
) -> Result<(Made, AgentPaths, UnixListener), String> {
    let made = PrivateStage::for_socket(base, "toshi-ssh-agent", SOCKET)
        .map_err(|error| format!("the agent's folder (base {}): {error}", base.display()))?;
    let folder = made.path();
    let paths = AgentPaths {
        socket: folder.join(SOCKET),
        known_hosts: folder.join(KNOWN_HOSTS),
    };
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&paths.known_hosts)
        .map_err(|error| format!("the agent's known_hosts file: {error}"))?;
    let mut text = known_hosts.join("\n");
    text.push('\n');
    file.write_all(text.as_bytes())
        .map_err(|error| format!("the agent's known_hosts file: {error}"))?;
    let listener = UnixListener::bind(&paths.socket)
        .map_err(|error| format!("the agent's socket {}: {error}", paths.socket.display()))?;
    fs::set_permissions(&paths.socket, fs::Permissions::from_mode(0o600))
        .map_err(|error| format!("the agent's socket's mode: {error}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| format!("the agent's socket: {error}"))?;
    Ok((made, paths, listener))
}

/// `count` random bytes from the operating system, formatted in lowercase hex.
#[cfg(test)]
pub(super) fn random_hex(count: usize) -> Result<String, String> {
    let mut bytes = vec![0u8; count];
    getrandom::fill(&mut bytes)
        .map_err(|error| format!("no random name for the agent's folder: {error}"))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn timeouts(stream: &UnixStream, timeout: Duration) -> io::Result<()> {
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))
}

pub(super) fn upstream(path: &Path) -> io::Result<UnixStream> {
    let stream = UnixStream::connect(path)?;
    timeouts(&stream, UPSTREAM_IO_TIMEOUT)?;
    Ok(stream)
}

pub(super) fn client(stream: &UnixStream) -> io::Result<()> {
    // A connection can inherit nonblocking mode from the listener.
    stream.set_nonblocking(false)?;
    same_user_peer(stream)?;
    timeouts(stream, CLIENT_IO_TIMEOUT)
}

/// Reject Unix socket peers whose effective UID differs from this process.
fn same_user_peer(stream: &UnixStream) -> io::Result<()> {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        let peer_uid = peer_euid(stream)?;
        let expected_uid = crate::private_stage::current_euid();
        if peer_uid != expected_uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("peer uid {peer_uid} does not match agent uid {expected_uid}"),
            ));
        }
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    let _ = stream;
    Ok(())
}

#[cfg(target_os = "linux")]
fn peer_euid(stream: &UnixStream) -> io::Result<u32> {
    use std::os::unix::io::AsRawFd;
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `stream` is an open Unix socket fd and `cred`/`len` match `SO_PEERCRED`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.uid)
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
fn peer_euid(stream: &UnixStream) -> io::Result<u32> {
    use std::os::unix::io::AsRawFd;
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    // SAFETY: `stream` is an open Unix socket fd and `euid`/`egid` are valid writable pointers.
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(euid)
}

/// Each listener has its own connection budget and shutdown handles for live connections.
#[derive(Clone, Default)]
pub(super) struct Connections {
    active: Arc<AtomicUsize>,
    open: Arc<Mutex<HashMap<u64, UnixStream>>>,
}

impl Connections {
    pub(super) fn try_acquire_slot(&self, id: u64) -> Option<ConnectionSlotGuard> {
        let mut count = self.active.load(Ordering::Acquire);
        while count < MAX_AGENT_CONNECTIONS {
            match self.active.compare_exchange_weak(
                count,
                count + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(ConnectionSlotGuard {
                        connections: self.clone(),
                        id,
                    });
                }
                Err(actual) => count = actual,
            }
        }
        None
    }

    pub(super) fn shutdown(&self) {
        for (_, connection) in lock(&self.open).drain() {
            let _ = connection.shutdown(Shutdown::Both);
        }
    }
}

/// Releases a connection's shutdown handle and budget slot together on drop.
pub(super) struct ConnectionSlotGuard {
    connections: Connections,
    id: u64,
}

impl ConnectionSlotGuard {
    pub(super) fn track(&self, stream: &UnixStream) {
        if let Ok(clone) = stream.try_clone() {
            lock(&self.connections.open).insert(self.id, clone);
        }
    }
}

impl Drop for ConnectionSlotGuard {
    fn drop(&mut self) {
        let mut open = lock(&self.connections.open);
        self.connections.active.fetch_sub(1, Ordering::AcqRel);
        open.remove(&self.id);
    }
}
