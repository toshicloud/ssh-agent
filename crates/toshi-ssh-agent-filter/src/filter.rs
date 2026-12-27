//! Unix domain socket listener and OpenSSH agent protocol filter.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

use crate::{
    AgentPaths, AllowedKey, FilterConfig, FilterError, FilterErrorKind, SignAuthorizer,
    SignDecision, SignRequest, socket, ssh_key,
};

/// OpenSSH agent protocol message numbers read or written by this filter.
const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;
const EXTENSION: u8 = 27;

/// The single extension accepted by this filter.
const SESSION_BIND: &[u8] = b"session-bind@openssh.com";

/// SSH user authentication request constants (RFC 4252, section 7).
const USERAUTH_REQUEST: u8 = 50;
const PUBLICKEY: &[u8] = b"publickey";
const PUBLICKEY_HOSTBOUND: &[u8] = b"publickey-hostbound-v00@openssh.com";

/// Maximum framed agent message size (256 KiB); larger messages close the connection.
const MAX_MESSAGE: usize = 256 * 1024;

/// File names created inside each agent's private staging directory.
pub(super) const SOCKET: &str = "agent";
pub(super) const KNOWN_HOSTS: &str = "known_hosts";

/// Monotonic token distinguishing concurrent reservations for the same `agent_id`.
static NEXT_RESERVATION: AtomicU64 = AtomicU64::new(1);

/// Lifecycle entry stored for each reserved or running agent ID.
enum Slot {
    /// Reserved by an in-flight `Agents::start` call carrying this unique token.
    Starting(u64),
    /// Fully started agent listener.
    Running(Running),
}

/// Drops an uncommitted `Slot::Starting` reservation if startup fails or unwinds.
struct Reservation<'a> {
    registry: &'a Registry,
    agent_id: String,
    token: u64,
    committed: bool,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let mut entries = lock(&self.registry.0);
        if matches!(entries.get(&self.agent_id), Some(Slot::Starting(token)) if *token == self.token)
        {
            entries.remove(&self.agent_id);
        }
    }
}

/// Running agent instances indexed by `agent_id`.
#[derive(Clone, Default)]
pub struct Registry(Arc<Mutex<HashMap<String, Slot>>>);

impl Registry {
    /// Return the socket and `known_hosts` paths for `agent_id` while it is running.
    pub fn paths(&self, agent_id: &str) -> Option<AgentPaths> {
        match lock(&self.0).get(agent_id) {
            Some(Slot::Running(running)) => Some(running.paths.clone()),
            Some(Slot::Starting(_)) | None => None,
        }
    }
}

/// Manager that starts and stops filtering SSH agent instances sharing a [`SignAuthorizer`].
pub struct Agents {
    authorizer: Arc<dyn SignAuthorizer>,
    /// Upstream SSH agent socket used when a binding sets `upstream = true`.
    upstream: Option<PathBuf>,
    /// Parent directory inside which each agent's private folder is created.
    base: PathBuf,
    registry: Registry,
}

impl Agents {
    /// Create a new manager backed by `authorizer`, an optional `upstream` agent socket, and a
    /// `base` directory for per-agent private staging directories.
    pub fn new(
        authorizer: Arc<dyn SignAuthorizer>,
        upstream: Option<PathBuf>,
        base: PathBuf,
    ) -> Self {
        Self {
            authorizer,
            upstream,
            base,
            registry: Registry::default(),
        }
    }

    /// Return a cloneable handle for looking up running agents' socket and `known_hosts` paths.
    pub fn registry(&self) -> Registry {
        self.registry.clone()
    }

    /// Start a filtering agent for `session_id` according to `config`.
    pub fn start(
        &self,
        session_id: &str,
        config: &FilterConfig,
    ) -> Result<AgentPaths, FilterError> {
        if config.agent_id.is_empty() {
            return Err(FilterError::new(
                FilterErrorKind::InvalidArgument,
                "agent_id",
                "an agent has an id",
            ));
        }
        let token = {
            let mut entries = lock(&self.registry.0);
            if entries.contains_key(&config.agent_id) {
                return Err(FilterError::new(
                    FilterErrorKind::Conflict,
                    "agent_id",
                    "an agent with this id already runs",
                ));
            }
            let token = NEXT_RESERVATION.fetch_add(1, Ordering::Relaxed);
            entries.insert(config.agent_id.clone(), Slot::Starting(token));
            token
        };
        let mut reservation = Reservation {
            registry: &self.registry,
            agent_id: config.agent_id.clone(),
            token,
            committed: false,
        };
        let upstream = match (config.upstream, &self.upstream) {
            (false, _) => None,
            (true, Some(own)) => Some(own.clone()),
            (true, None) => {
                return Err(FilterError::new(
                    FilterErrorKind::PreconditionFailed,
                    "upstream",
                    "the binding signs with the user's own agent, and no upstream SSH_AUTH_SOCK is configured",
                ));
            }
        };
        let binding = Binding::read(session_id, config, upstream)?;
        let running = Running::start(
            &self.base,
            binding,
            Arc::clone(&self.authorizer),
            &config.known_hosts,
        )
        .map_err(|error| {
            FilterError::new(FilterErrorKind::ClientError, "ssh_agent_start", error)
        })?;
        let paths = running.paths.clone();
        let mut entries = lock(&self.registry.0);
        if let Some(slot) = entries.get_mut(&config.agent_id)
            && matches!(slot, Slot::Starting(existing) if *existing == token)
        {
            *slot = Slot::Running(running);
            reservation.committed = true;
            Ok(paths)
        } else {
            drop(entries);
            drop(running);
            Err(FilterError::new(
                FilterErrorKind::Conflict,
                "agent_id",
                "the agent startup reservation was cancelled",
            ))
        }
    }

    /// Stop `agent_id` and remove its staged directory, socket, and `known_hosts` file.
    ///
    /// Stopping an unknown or already-stopped agent succeeds as a no-op.
    pub fn stop(&self, agent_id: &str) -> Result<(), FilterError> {
        let removed = lock(&self.registry.0).remove(agent_id);
        drop(removed);
        Ok(())
    }
}

impl Drop for Agents {
    /// Stop every running agent and remove its staged directory.
    fn drop(&mut self) {
        let removed: Vec<Slot> = lock(&self.registry.0)
            .drain()
            .map(|(_, slot)| slot)
            .collect();
        drop(removed);
    }
}

/// Immutable per-agent allowlist and host-key bindings established at startup.
struct Binding {
    session_id: String,
    agent_id: String,
    /// Upstream agent socket for upstream bindings.
    upstream: Option<PathBuf>,
    /// Allowlisted keys exposed and permitted to sign.
    keys: Vec<AllowedKey>,
    /// Bound host keys paired with the single host name each identifies.
    hosts: Vec<(Vec<u8>, String)>,
    /// Host keys marked `@revoked`; binds presenting any of these are refused.
    revoked: Vec<Vec<u8>>,
}

impl Binding {
    /// Parse `config`'s allowlisted keys (public key lines or upstream fingerprints) and
    /// `known_hosts` entries into a validated [`Binding`].
    fn read(
        session_id: &str,
        config: &FilterConfig,
        upstream: Option<PathBuf>,
    ) -> Result<Binding, FilterError> {
        let invalid = |field: &str, message: String| {
            FilterError::new(FilterErrorKind::InvalidArgument, field, message)
        };
        let precondition = |field: &str, message: String| {
            FilterError::new(FilterErrorKind::PreconditionFailed, field, message)
        };
        let mut keys = Vec::new();
        let mut fingerprints = Vec::new();
        for line in &config.public_keys {
            if let Some(blob) = ssh_key::line_blob(line) {
                let comment = line.split_whitespace().nth(2).unwrap_or_default();
                keys.push(AllowedKey::new(blob, comment));
            } else if line.trim().starts_with("SHA256:") {
                fingerprints.push(line.trim().to_string());
            } else {
                return Err(invalid(
                    "public_keys",
                    format!("{line:?} isn't a public key"),
                ));
            }
        }
        if !fingerprints.is_empty() {
            let upstream = upstream.as_deref().ok_or_else(|| {
                invalid(
                    "public_keys",
                    "a key named by its fingerprint is listed by the user's own agent, and the binding isn't upstream"
                        .into(),
                )
            })?;
            let identities = upstream_identities(upstream)
                .map_err(|error| precondition("public_keys", error))?;
            let matched: Vec<AllowedKey> = identities
                .into_iter()
                .filter(|key| fingerprints.contains(&key.fingerprint))
                .collect();
            if matched.is_empty() {
                return Err(precondition(
                    "public_keys",
                    "the user's own agent holds none of the binding's keys".into(),
                ));
            }
            keys.extend(matched);
        }
        if keys.is_empty() {
            return Err(invalid(
                "public_keys",
                "an agent lists at least one key".into(),
            ));
        }
        let mut hosts = Vec::new();
        let mut revoked = Vec::new();
        for line in &config.known_hosts {
            match known_host(line).ok_or_else(|| {
                invalid("known_hosts", format!("{line:?} isn't a known_hosts line"))
            })? {
                Known::Hosts(blob, names) => {
                    hosts.extend(names.into_iter().map(|name| (blob.clone(), name)));
                }
                Known::Revoked(blob) => revoked.push(blob),
                Known::Skipped => {}
            }
        }
        if hosts.is_empty() {
            return Err(invalid(
                "known_hosts",
                "an agent binds to at least one named host's key".into(),
            ));
        }
        Ok(Binding {
            session_id: session_id.to_string(),
            agent_id: config.agent_id.clone(),
            upstream,
            keys,
            hosts,
            revoked,
        })
    }

    /// Return the single host name associated with `host_key`, or `None` if unknown, revoked, or
    /// shared by multiple distinct host names.
    fn host(&self, host_key: &[u8]) -> Option<&str> {
        if self.revoked.iter().any(|revoked| revoked == host_key) {
            return None;
        }
        let mut named = self
            .hosts
            .iter()
            .filter(|(key, _)| key == host_key)
            .map(|(_, name)| name.as_str());
        let first = named.next()?;
        named.all(|name| name == first).then_some(first)
    }
}

/// One parsed `known_hosts` entry.
enum Known {
    /// Host key blob and its literal host names (hashed, negated, and wildcard names excluded).
    Hosts(Vec<u8>, Vec<String>),
    /// `@revoked` host key blob.
    Revoked(Vec<u8>),
    /// Comment, blank line, or `@cert-authority` line.
    Skipped,
}

fn single_line(line: &str) -> bool {
    !line.contains(['\n', '\r', '\0'])
}

/// Parse a `known_hosts` line; returns `None` if malformed or containing line breaks / NUL.
fn known_host(line: &str) -> Option<Known> {
    if !single_line(line) {
        return None;
    }
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return Some(Known::Skipped);
    }
    let mut fields = line.split_whitespace().peekable();
    let marker = fields.next_if(|field| field.starts_with('@'));
    let (names, kind, base64) = (fields.next()?, fields.next()?, fields.next()?);
    let blob = ssh_key::key_blob(kind, base64)?;
    match marker {
        Some("@revoked") => return Some(Known::Revoked(blob)),
        Some("@cert-authority") => return Some(Known::Skipped),
        Some(_) => return None,
        None => {}
    }
    let names = names
        .split(',')
        .filter(|name| {
            !name.starts_with('|') && !name.starts_with('!') && !name.contains(['*', '?'])
        })
        .map(|name| {
            match name
                .strip_prefix('[')
                .and_then(|rest| rest.split_once("]:"))
            {
                Some((host, _port)) => host.to_string(),
                None => name.to_string(),
            }
        })
        .filter(|name| !name.is_empty())
        .collect();
    Some(Known::Hosts(blob, names))
}

/// Active agent listener, staged directory, wake pipe, and connection budget.
struct Running {
    paths: AgentPaths,
    _folder: socket::Made,
    stopping: Arc<AtomicBool>,
    /// Closing this end wakes the accept thread regardless of what happened to the socket path.
    wake: UnixStream,
    connections: socket::Connections,
    accept: Option<JoinHandle<()>>,
}

impl Running {
    /// Stage a `0700` folder, write `0600` `known_hosts`, bind a `0600` socket, and spawn the
    /// accept thread. Cleans up everything if any step fails.
    fn start(
        base: &Path,
        binding: Binding,
        authorizer: Arc<dyn SignAuthorizer>,
        known_hosts: &[String],
    ) -> Result<Running, String> {
        if !known_hosts.iter().all(|line| single_line(line)) {
            return Err("a known_hosts entry contains a line break or NUL".into());
        }
        let (folder, paths, listener) = socket::listen(base, known_hosts)?;
        let (wake, woken) =
            UnixStream::pair().map_err(|error| format!("the agent's wake pair: {error}"))?;
        let stopping = Arc::new(AtomicBool::new(false));
        let connections = socket::Connections::default();
        let binding = Arc::new(binding);
        let accept = {
            let (stopping, connections) = (Arc::clone(&stopping), connections.clone());
            thread::Builder::new()
                .name("ssh-agent".into())
                .spawn(move || {
                    accept(
                        &listener,
                        &woken,
                        &binding,
                        &authorizer,
                        &stopping,
                        &connections,
                    );
                })
                .map_err(|error| format!("the agent's thread: {error}"))?
        };
        Ok(Running {
            paths,
            _folder: folder,
            stopping,
            wake,
            connections,
            accept: Some(accept),
        })
    }
}

impl Drop for Running {
    /// Stop listening, shut down all live connections, and remove the staged directory.
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        // Wake through the private socketpair, never via the filesystem path, because the client
        // runs as the same user and may have unlinked or replaced the socket file.
        let _ = self.wake.shutdown(Shutdown::Both);
        if let Some(accept) = self.accept.take() {
            let _ = accept.join();
        }
        self.connections.shutdown();
    }
}

/// Accept connections on dedicated threads until `woken` becomes readable/closed or the listener fails.
fn accept(
    listener: &UnixListener,
    woken: &UnixStream,
    binding: &Arc<Binding>,
    authorizer: &Arc<dyn SignAuthorizer>,
    stopping: &AtomicBool,
    connections: &socket::Connections,
) {
    let next = AtomicU64::new(0);
    loop {
        match ready(listener, woken) {
            Ok(true) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            // Woken or listener failure: stop accepting and fail closed.
            Ok(false) | Err(_) => return,
        }
        loop {
            if stopping.load(Ordering::SeqCst) {
                return;
            }
            let stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    continue;
                }
                Err(_) => return,
            };
            let Some(slot) = connections.try_acquire_slot(next.fetch_add(1, Ordering::Relaxed))
            else {
                continue;
            };
            if socket::client(&stream).is_err() {
                continue;
            }
            slot.track(&stream);
            let (binding, authorizer) = (Arc::clone(binding), Arc::clone(authorizer));
            let _ = thread::Builder::new()
                .name("ssh-agent-connection".into())
                .spawn(move || {
                    let _slot = slot;
                    let _ = serve(stream, &binding, authorizer.as_ref());
                });
        }
    }
}

/// Wait until `listener` is readable (`Ok(true)`) or `woken` fired / listener failed (`Ok(false)`).
fn ready(listener: &UnixListener, woken: &UnixStream) -> io::Result<bool> {
    let mut fds = [
        libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: woken.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    // SAFETY: `fds` holds two live `pollfd` entries for the duration of the call, and both
    // descriptors remain open while `accept` holds `&UnixListener` and `&UnixStream`.
    if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let [listening, waking] = fds;
    if waking.revents != 0
        || listening.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
    {
        return Ok(false);
    }
    Ok(listening.revents & libc::POLLIN != 0)
}

/// Per-connection session-binding state.
enum State {
    /// No bind yet: only `session-bind@openssh.com` is permitted.
    Unbound,
    /// Verified bind to one host, host key, and session id.
    Bound {
        host: String,
        host_key: Vec<u8>,
        session_id: Vec<u8>,
    },
    /// A bind failed or was attempted a second time; all subsequent requests fail.
    Refused,
}

fn serve(
    mut stream: UnixStream,
    binding: &Binding,
    authorizer: &dyn SignAuthorizer,
) -> io::Result<()> {
    let mut state = State::Unbound;
    while let Some(message) = read_message(&mut stream)? {
        let reply = answer(&message, &mut state, binding, authorizer);
        write_message(&mut stream, &reply)?;
    }
    Ok(())
}

fn answer(
    message: &[u8],
    state: &mut State,
    binding: &Binding,
    authorizer: &dyn SignAuthorizer,
) -> Vec<u8> {
    let Some((&kind, body)) = message.split_first() else {
        return vec![FAILURE];
    };
    let reply = match kind {
        EXTENSION => extension(body, state, binding).then(|| vec![SUCCESS]),
        REQUEST_IDENTITIES => identities(state, binding),
        SIGN_REQUEST => sign(body, state, binding, authorizer),
        // Add, remove, lock, unlock, and every other opcode fail closed without changing state.
        _ => None,
    };
    reply.unwrap_or_else(|| vec![FAILURE])
}

/// Handle `session-bind@openssh.com`. Any other extension, a failed bind, or a second bind
/// returns `false`, and a failed or repeated bind transitions the connection to `Refused`.
fn extension(body: &[u8], state: &mut State, binding: &Binding) -> bool {
    let mut reader = Reader(body);
    if reader.string() != Some(SESSION_BIND) {
        return false;
    }
    if !matches!(state, State::Unbound) {
        *state = State::Refused;
        return false;
    }
    *state = bind(&mut reader, binding).unwrap_or(State::Refused);
    matches!(state, State::Bound { .. })
}

/// Verify a `session-bind@openssh.com` payload against `binding`.
fn bind(reader: &mut Reader<'_>, binding: &Binding) -> Option<State> {
    let host_key = reader.string()?;
    let session_id = reader.string()?;
    let signature = reader.string()?;
    let forwarding = reader.byte()?;
    if !reader.0.is_empty() || forwarding != 0 || session_id.is_empty() {
        return None;
    }
    let host = binding.host(host_key)?;
    ssh_key::verify_signature(host_key, session_id, signature).then(|| State::Bound {
        host: host.to_string(),
        host_key: host_key.to_vec(),
        session_id: session_id.to_vec(),
    })
}

/// Answer `REQUEST_IDENTITIES` on a bound connection with the allowlisted keys only.
fn identities(state: &State, binding: &Binding) -> Option<Vec<u8>> {
    if !matches!(state, State::Bound { .. }) {
        return None;
    }
    let mut reply = vec![IDENTITIES_ANSWER];
    put_u32(&mut reply, u32::try_from(binding.keys.len()).ok()?);
    for key in &binding.keys {
        put_string(&mut reply, &key.blob);
        put_string(&mut reply, key.comment.as_bytes());
    }
    Some(reply)
}

/// Handle `SIGN_REQUEST` on a bound connection after allowlist, userauth, and authorizer checks.
fn sign(
    body: &[u8],
    state: &State,
    binding: &Binding,
    authorizer: &dyn SignAuthorizer,
) -> Option<Vec<u8>> {
    let State::Bound {
        host,
        host_key,
        session_id,
    } = state
    else {
        return None;
    };
    let mut reader = Reader(body);
    let key = reader.string()?;
    let data = reader.string()?;
    let flags = reader.u32()?;
    if !reader.0.is_empty() || !binding.keys.iter().any(|allowed| allowed.blob == key) {
        return None;
    }
    if !userauth_for(data, session_id, key, host_key) {
        return None;
    }
    let request = SignRequest {
        session_id: binding.session_id.clone(),
        agent_id: binding.agent_id.clone(),
        host: host.clone(),
        key_fingerprint: ssh_key::fingerprint(key),
        // Payload bytes stay local for upstream bindings; only authorizer-signed keys receive them.
        data: if binding.upstream.is_some() {
            Vec::new()
        } else {
            data.to_vec()
        },
        flags,
    };
    let decision = authorizer.authorize_sign(&request).ok()?;
    match (&binding.upstream, decision) {
        (Some(upstream), SignDecision::AllowUpstream) => upstream_sign(upstream, body),
        (None, SignDecision::AllowSignature(signature)) if !signature.is_empty() => {
            let mut reply = vec![SIGN_RESPONSE];
            put_string(&mut reply, &signature);
            Some(reply)
        }
        _ => None,
    }
}

/// Validate that `data` is an exact RFC 4252 userauth request for `session_id`, `key`, and `host_key`.
fn userauth_for(data: &[u8], session_id: &[u8], key: &[u8], host_key: &[u8]) -> bool {
    let mut reader = Reader(data);
    userauth(&mut reader, session_id, key, host_key).is_some() && reader.0.is_empty()
}

fn userauth(reader: &mut Reader<'_>, session_id: &[u8], key: &[u8], host_key: &[u8]) -> Option<()> {
    if reader.string()? != session_id || reader.byte()? != USERAUTH_REQUEST {
        return None;
    }
    let (_user, _service, method) = (reader.string()?, reader.string()?, reader.string()?);
    if reader.byte()? == 0 {
        return None;
    }
    let (_algorithm, signer) = (reader.string()?, reader.string()?);
    if signer != key {
        return None;
    }
    match method {
        PUBLICKEY => Some(()),
        PUBLICKEY_HOSTBOUND => (reader.string()? == host_key).then_some(()),
        _ => None,
    }
}

/// Fetch identities from the upstream SSH agent socket.
fn upstream_identities(upstream: &Path) -> Result<Vec<AllowedKey>, String> {
    let mut stream = socket::upstream(upstream)
        .map_err(|error| format!("this shell's own agent {}: {error}", upstream.display()))?;
    write_message(&mut stream, &[REQUEST_IDENTITIES])
        .map_err(|error| format!("the request to this shell's own agent: {error}"))?;
    let reply = read_message(&mut stream)
        .map_err(|error| format!("this shell's own agent's answer: {error}"))?
        .ok_or_else(|| "this shell's own agent closed without an answer".to_string())?;
    let Some((&IDENTITIES_ANSWER, body)) = reply.split_first() else {
        return Err("this shell's own agent's answer isn't an identities answer".into());
    };
    let mut reader = Reader(body);
    let count = reader
        .u32()
        .ok_or_else(|| "this shell's own agent's answer has no key count".to_string())?;
    let mut identities = Vec::new();
    for _ in 0..count {
        let blob = reader
            .string()
            .ok_or_else(|| "this shell's own agent's answer cuts a key short".to_string())?
            .to_vec();
        let comment = reader
            .string()
            .ok_or_else(|| "this shell's own agent's answer cuts a comment short".to_string())?;
        identities.push(AllowedKey::new(
            blob,
            String::from_utf8_lossy(comment).into_owned(),
        ));
    }
    if !reader.0.is_empty() {
        return Err("this shell's own agent's answer has bytes past its keys".into());
    }
    Ok(identities)
}

/// Forward a validated sign request body to the upstream SSH agent socket.
fn upstream_sign(upstream: &Path, body: &[u8]) -> Option<Vec<u8>> {
    let mut stream = socket::upstream(upstream).ok()?;
    let mut request = vec![SIGN_REQUEST];
    request.extend_from_slice(body);
    write_message(&mut stream, &request).ok()?;
    let reply = read_message(&mut stream).ok()??;
    (reply.first() == Some(&SIGN_RESPONSE)).then_some(reply)
}

/// Read one length-prefixed agent message, returning `Ok(None)` on clean EOF.
/// Rejects zero-length messages and frames exceeding [`MAX_MESSAGE`].
fn read_message(stream: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut length = [0u8; 4];
    match stream.read_exact(&mut length) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let length = usize::try_from(u32::from_be_bytes(length)).unwrap_or(usize::MAX);
    if length == 0 || length > MAX_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "an agent message of no bytes or past the cap",
        ));
    }
    let mut message = vec![0u8; length];
    stream.read_exact(&mut message)?;
    Ok(Some(message))
}

fn write_message(stream: &mut impl Write, message: &[u8]) -> io::Result<()> {
    let length = u32::try_from(message.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "too long"))?;
    let mut framed = length.to_be_bytes().to_vec();
    framed.extend_from_slice(message);
    stream.write_all(&framed)?;
    stream.flush()
}

/// Big-endian SSH wire field reader.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&byte, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(byte)
    }

    fn u32(&mut self) -> Option<u32> {
        let (bytes, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*bytes))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let length = usize::try_from(self.u32()?).ok()?;
        if self.0.len() < length {
            return None;
        }
        let (string, rest) = self.0.split_at(length);
        self.0 = rest;
        Some(string)
    }
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    put_u32(
        out,
        u32::try_from(bytes.len()).expect("an agent message fits a u32"),
    );
    out.extend_from_slice(bytes);
}

pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
