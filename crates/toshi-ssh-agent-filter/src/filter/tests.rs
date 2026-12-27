//! Integration tests over real Unix domain sockets: every refusal the filter enforces, paired with
//! the valid counterpart that succeeds.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::AtomicUsize;
use std::sync::mpsc;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};

use super::*;

const SESSION: &str = "s1";
const AGENT: &str = "agent-1";
const HOST: &str = "git.example";
const COMMENT: &str = "me@laptop";
/// SSH session id produced by a simulated client key exchange.
const SSH_SESSION: &[u8] = b"an ssh session id of the client's";

const ADD_IDENTITY: u8 = 17;
const REMOVE_IDENTITY: u8 = 18;
const REMOVE_ALL_IDENTITIES: u8 = 19;
const LOCK: u8 = 22;
const UNLOCK: u8 = 23;
const ADD_ID_CONSTRAINED: u8 = 25;

struct TestKey(SigningKey);

impl TestKey {
    fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    fn public(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    fn sign(&self, data: &[u8]) -> [u8; 64] {
        self.0.sign(data).to_bytes()
    }
}

fn key(seed: u8) -> TestKey {
    TestKey::from_seed(&[seed; 32])
}

fn blob(key: &TestKey) -> Vec<u8> {
    ssh_key::ed25519_blob(&key.public())
}

fn signature(key: &TestKey, data: &[u8]) -> Vec<u8> {
    ssh_key::ed25519_signature(&key.sign(data))
}

/// `key`'s `SHA256:` fingerprint.
fn fingerprint(key: &TestKey) -> String {
    ssh_key::fingerprint(&blob(key))
}

/// Bound host key, allowlisted user key, and an unrelated third-party key.
fn host() -> TestKey {
    key(1)
}

fn user() -> TestKey {
    key(2)
}

fn stranger() -> TestKey {
    key(3)
}

/// Temporary test directory removed on drop. Short name keeps Unix socket paths within `sun_path`.
struct Temp(PathBuf);

impl Temp {
    fn new() -> Temp {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "tsa-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(name);
        fs::create_dir_all(&path).expect("the test folder");
        Temp(path)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Fake authorizer response.
enum Answer {
    Decision(SignDecision),
    Error,
}

/// Authorizer that records every `SignRequest` and answers with a fixed decision.
struct Recorder {
    answer: Answer,
    calls: Mutex<Vec<SignRequest>>,
}

impl Recorder {
    fn new(answer: Answer) -> Arc<Recorder> {
        Arc::new(Recorder {
            answer,
            calls: Mutex::new(Vec::new()),
        })
    }

    fn calls(&self) -> Vec<SignRequest> {
        lock(&self.calls).clone()
    }
}

impl SignAuthorizer for Recorder {
    fn authorize_sign(&self, request: &SignRequest) -> Result<SignDecision, String> {
        lock(&self.calls).push(request.clone());
        match &self.answer {
            Answer::Decision(decision) => Ok(decision.clone()),
            Answer::Error => Err("the authorizer refused the signature".into()),
        }
    }
}

/// Fake upstream SSH agent that lists configured identities, signs with the user key, and counts requests.
struct Upstream {
    socket: PathBuf,
    messages: Arc<AtomicUsize>,
    stopping: Arc<AtomicBool>,
}

impl Upstream {
    fn start(temp: &Temp) -> Upstream {
        Upstream::start_listing(temp, Vec::new())
    }

    fn start_listing(temp: &Temp, identities: Vec<(Vec<u8>, String)>) -> Upstream {
        let socket = temp.0.join("own");
        let listener = UnixListener::bind(&socket).expect("the upstream agent listens");
        let (messages, stopping) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicBool::new(false)),
        );
        let (counted, stop) = (Arc::clone(&messages), Arc::clone(&stopping));
        thread::spawn(move || {
            for stream in listener.incoming() {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(mut stream) = stream else { return };
                while let Ok(Some(message)) = read_message(&mut stream) {
                    counted.fetch_add(1, Ordering::SeqCst);
                    let _ = write_message(&mut stream, &upstream_reply(&message, &identities));
                }
            }
        });
        Upstream {
            socket,
            messages,
            stopping,
        }
    }

    fn messages(&self) -> usize {
        self.messages.load(Ordering::SeqCst)
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.socket);
    }
}

fn upstream_reply(message: &[u8], identities: &[(Vec<u8>, String)]) -> Vec<u8> {
    let Some((&kind, body)) = message.split_first() else {
        return vec![FAILURE];
    };
    if kind == REQUEST_IDENTITIES {
        let mut reply = vec![IDENTITIES_ANSWER];
        put_u32(
            &mut reply,
            u32::try_from(identities.len()).expect("the identities fit a u32"),
        );
        for (blob, comment) in identities {
            put_string(&mut reply, blob);
            put_string(&mut reply, comment.as_bytes());
        }
        return reply;
    }
    if kind != SIGN_REQUEST {
        return vec![FAILURE];
    }
    let mut reader = Reader(body);
    let (Some(_key), Some(data)) = (reader.string(), reader.string()) else {
        return vec![FAILURE];
    };
    let mut reply = vec![SIGN_RESPONSE];
    put_string(&mut reply, &signature(&user(), data));
    reply
}

fn known_hosts() -> Vec<String> {
    vec![format!(
        "{HOST} {}",
        ssh_key::line(&blob(&host())).expect("a key line")
    )]
}

fn start_config(upstream: bool, known_hosts: Vec<String>) -> FilterConfig {
    let public_keys = vec![format!(
        "{} {COMMENT}",
        ssh_key::line(&blob(&user())).expect("a key line")
    )];
    start_config_naming(upstream, public_keys, known_hosts)
}

fn start_config_naming(
    upstream: bool,
    public_keys: Vec<String>,
    known_hosts: Vec<String>,
) -> FilterConfig {
    FilterConfig {
        agent_id: AGENT.to_string(),
        upstream,
        public_keys,
        known_hosts,
    }
}

struct Fixture {
    agents: Agents,
    authorizer: Arc<Recorder>,
    upstream: Upstream,
    started: AgentPaths,
    // Dropped last so staged folders live inside it.
    _temp: Temp,
}

fn fixture(answer: Answer) -> Fixture {
    fixture_with(answer, true, known_hosts())
}

fn fixture_with(answer: Answer, upstream_binding: bool, known_hosts: Vec<String>) -> Fixture {
    let temp = Temp::new();
    let upstream = Upstream::start(&temp);
    let authorizer = Recorder::new(answer);
    let agents = Agents::new(
        authorizer.clone(),
        Some(upstream.socket.clone()),
        temp.0.clone(),
    );
    let started = agents
        .start(SESSION, &start_config(upstream_binding, known_hosts))
        .expect("the agent starts");
    Fixture {
        agents,
        authorizer,
        upstream,
        started,
        _temp: temp,
    }
}

fn fixture_naming(public_keys: Vec<String>, identities: Vec<(Vec<u8>, String)>) -> Fixture {
    let temp = Temp::new();
    let upstream = Upstream::start_listing(&temp, identities);
    let authorizer = Recorder::new(Answer::Decision(SignDecision::AllowUpstream));
    let agents = Agents::new(
        authorizer.clone(),
        Some(upstream.socket.clone()),
        temp.0.clone(),
    );
    let config = start_config_naming(true, public_keys, known_hosts());
    let started = agents.start(SESSION, &config).expect("the agent starts");
    Fixture {
        agents,
        authorizer,
        upstream,
        started,
        _temp: temp,
    }
}

impl Fixture {
    fn connect(&self) -> UnixStream {
        UnixStream::connect(&self.started.socket).expect("the agent's socket answers")
    }
}

fn ask(stream: &mut UnixStream, message: &[u8]) -> Vec<u8> {
    write_message(stream, message).expect("the request is written");
    read_message(stream)
        .expect("the reply is read")
        .expect("a reply")
}

fn bind_message(host_key: &[u8], session: &[u8], signature: &[u8], forwarding: u8) -> Vec<u8> {
    let mut message = vec![EXTENSION];
    put_string(&mut message, SESSION_BIND);
    put_string(&mut message, host_key);
    put_string(&mut message, session);
    put_string(&mut message, signature);
    message.push(forwarding);
    message
}

fn good_bind() -> Vec<u8> {
    bind_message(
        &blob(&host()),
        SSH_SESSION,
        &signature(&host(), SSH_SESSION),
        0,
    )
}

fn userauth_data(session: &[u8], key: &[u8], method: &[u8]) -> Vec<u8> {
    userauth_data_with(session, key, method, 1)
}

fn userauth_data_with(session: &[u8], key: &[u8], method: &[u8], follows: u8) -> Vec<u8> {
    let mut data = Vec::new();
    put_string(&mut data, session);
    data.push(USERAUTH_REQUEST);
    put_string(&mut data, b"git");
    put_string(&mut data, b"ssh-connection");
    put_string(&mut data, method);
    data.push(follows);
    put_string(&mut data, b"ssh-ed25519");
    put_string(&mut data, key);
    if method == PUBLICKEY_HOSTBOUND {
        put_string(&mut data, &blob(&host()));
    }
    data
}

fn sign_message(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut message = vec![SIGN_REQUEST];
    put_string(&mut message, key);
    put_string(&mut message, data);
    put_u32(&mut message, 0);
    message
}

fn good_sign() -> (Vec<u8>, Vec<u8>) {
    let data = userauth_data(SSH_SESSION, &blob(&user()), PUBLICKEY);
    (sign_message(&blob(&user()), &data), data)
}

fn identities_message() -> Vec<u8> {
    vec![REQUEST_IDENTITIES]
}

fn listed(reply: &[u8]) -> Vec<(Vec<u8>, String)> {
    assert_eq!(reply.first(), Some(&IDENTITIES_ANSWER), "{reply:?}");
    let mut reader = Reader(&reply[1..]);
    let count = reader.u32().expect("a count");
    let keys = (0..count)
        .map(|_| {
            let blob = reader.string().expect("a key").to_vec();
            let comment =
                String::from_utf8(reader.string().expect("a comment").to_vec()).expect("UTF-8");
            (blob, comment)
        })
        .collect();
    assert!(reader.0.is_empty());
    keys
}

fn signed(reply: &[u8]) -> Vec<u8> {
    assert_eq!(reply.first(), Some(&SIGN_RESPONSE), "{reply:?}");
    let mut reader = Reader(&reply[1..]);
    let signature = reader.string().expect("a signature").to_vec();
    assert!(reader.0.is_empty());
    signature
}

fn untouched(fixture: &Fixture) {
    assert!(
        fixture.authorizer.calls().is_empty(),
        "the authorizer was asked: {:?}",
        fixture.authorizer.calls()
    );
    assert_eq!(
        fixture.upstream.messages(),
        0,
        "the upstream agent was asked"
    );
}

// Attacks: each is refused with SSH_AGENT_FAILURE, and nothing upstream is asked.

#[test]
fn without_a_bind_nothing_is_listed_or_signed() {
    let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
    let mut stream = fixture.connect();
    assert_eq!(ask(&mut stream, &identities_message()), [FAILURE]);
    assert_eq!(ask(&mut stream, &good_sign().0), [FAILURE]);
    untouched(&fixture);
}

#[test]
fn a_bind_to_a_host_outside_the_binding_is_refused() {
    let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
    let mut stream = fixture.connect();
    let bind = bind_message(
        &blob(&stranger()),
        SSH_SESSION,
        &signature(&stranger(), SSH_SESSION),
        0,
    );
    assert_eq!(ask(&mut stream, &bind), [FAILURE]);
    assert_eq!(ask(&mut stream, &identities_message()), [FAILURE]);
    assert_eq!(ask(&mut stream, &good_sign().0), [FAILURE]);
    untouched(&fixture);
}

#[test]
fn a_forged_bind_signature_is_refused() {
    let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
    for forged in [
        signature(&stranger(), SSH_SESSION),
        signature(&host(), b"another session"),
        vec![0; 83],
    ] {
        let mut stream = fixture.connect();
        assert_eq!(
            ask(
                &mut stream,
                &bind_message(&blob(&host()), SSH_SESSION, &forged, 0)
            ),
            [FAILURE]
        );
        assert_eq!(ask(&mut stream, &good_bind()), [FAILURE]);
        assert_eq!(ask(&mut stream, &good_sign().0), [FAILURE]);
    }
    untouched(&fixture);
}

#[test]
fn a_forwarded_bind_is_refused() {
    let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
    let mut stream = fixture.connect();
    let bind = bind_message(
        &blob(&host()),
        SSH_SESSION,
        &signature(&host(), SSH_SESSION),
        1,
    );
    assert_eq!(ask(&mut stream, &bind), [FAILURE]);
    assert_eq!(ask(&mut stream, &good_sign().0), [FAILURE]);
    untouched(&fixture);
}

#[test]
fn a_second_bind_refuses_the_connection() {
    let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
    let mut stream = fixture.connect();
    assert_eq!(ask(&mut stream, &good_bind()), [SUCCESS]);
    assert_eq!(ask(&mut stream, &good_bind()), [FAILURE]);
    assert_eq!(ask(&mut stream, &identities_message()), [FAILURE]);
    assert_eq!(ask(&mut stream, &good_sign().0), [FAILURE]);
    untouched(&fixture);
}

#[test]
fn a_bind_to_a_shared_or_revoked_host_key_is_refused() {
    let line = ssh_key::line(&blob(&host())).expect("a key line");
    for lines in [
        vec![format!("{HOST} {line}"), format!("other.example {line}")],
        vec![format!("{HOST} {line}"), format!("@revoked * {line}")],
    ] {
        let fixture = fixture_with(Answer::Decision(SignDecision::AllowUpstream), true, lines);
        let mut stream = fixture.connect();
        assert_eq!(ask(&mut stream, &good_bind()), [FAILURE]);
        assert_eq!(ask(&mut stream, &good_sign().0), [FAILURE]);
        untouched(&fixture);
    }
}

#[test]
fn mutating_requests_are_refused_and_change_nothing() {
    let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
    let mut stream = fixture.connect();
    let mut add = vec![ADD_IDENTITY];
    put_string(&mut add, b"ssh-ed25519");
    put_string(&mut add, &stranger().public());
    let mut remove = vec![REMOVE_IDENTITY];
    put_string(&mut remove, &blob(&user()));
    let mut lock_with = vec![LOCK];
    put_string(&mut lock_with, b"passphrase");
    let mut unlock_with = vec![UNLOCK];
    put_string(&mut unlock_with, b"passphrase");
    let mut constrained = add.clone();
    constrained[0] = ADD_ID_CONSTRAINED;
    let mutating = [
        add,
        remove,
        vec![REMOVE_ALL_IDENTITIES],
        lock_with,
        unlock_with,
        constrained,
    ];
    for message in &mutating {
        assert_eq!(
            ask(&mut stream, message),
            [FAILURE],
            "unbound {}",
            message[0]
        );
    }
    assert_eq!(ask(&mut stream, &good_bind()), [SUCCESS]);
    for message in &mutating {
        assert_eq!(ask(&mut stream, message), [FAILURE], "bound {}", message[0]);
    }
    assert_eq!(
        listed(&ask(&mut stream, &identities_message())),
        vec![(blob(&user()), COMMENT.to_string())]
    );
    untouched(&fixture);
}

#[test]
fn a_sign_for_a_key_outside_the_binding_is_refused() {
    let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
    let mut stream = fixture.connect();
    assert_eq!(ask(&mut stream, &good_bind()), [SUCCESS]);
    let data = userauth_data(SSH_SESSION, &blob(&stranger()), PUBLICKEY);
    assert_eq!(
        ask(&mut stream, &sign_message(&blob(&stranger()), &data)),
        [FAILURE]
    );
    untouched(&fixture);
}

#[test]
fn a_sign_over_data_other_than_the_bound_sessions_userauth_is_refused() {
    let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
    let mut stream = fixture.connect();
    assert_eq!(ask(&mut stream, &good_bind()), [SUCCESS]);
    let user_blob = blob(&user());
    let mut hostbound_elsewhere = Vec::new();
    put_string(&mut hostbound_elsewhere, SSH_SESSION);
    hostbound_elsewhere.push(USERAUTH_REQUEST);
    for field in [&b"git"[..], b"ssh-connection", PUBLICKEY_HOSTBOUND] {
        put_string(&mut hostbound_elsewhere, field);
    }
    hostbound_elsewhere.push(1);
    put_string(&mut hostbound_elsewhere, b"ssh-ed25519");
    put_string(&mut hostbound_elsewhere, &user_blob);
    put_string(&mut hostbound_elsewhere, &blob(&stranger()));
    let mut trailing = userauth_data(SSH_SESSION, &user_blob, PUBLICKEY);
    trailing.push(0);
    for data in [
        userauth_data(b"another session", &user_blob, PUBLICKEY),
        b"any bytes a command wants signed".to_vec(),
        userauth_data(SSH_SESSION, &blob(&stranger()), PUBLICKEY),
        userauth_data(SSH_SESSION, &user_blob, b"password"),
        hostbound_elsewhere,
        trailing,
    ] {
        assert_eq!(
            ask(&mut stream, &sign_message(&user_blob, &data)),
            [FAILURE]
        );
    }
    untouched(&fixture);
}

#[test]
fn the_authorizers_refusal_refuses_the_signature() {
    for answer in [Answer::Error, Answer::Decision(SignDecision::Deny)] {
        let fixture = fixture(answer);
        let mut stream = fixture.connect();
        assert_eq!(ask(&mut stream, &good_bind()), [SUCCESS]);
        assert_eq!(ask(&mut stream, &good_sign().0), [FAILURE]);
        assert_eq!(fixture.authorizer.calls().len(), 1);
        assert_eq!(fixture.upstream.messages(), 0);
    }
}

#[test]
fn mismatched_authorizer_decision_refuses_the_signature() {
    // Upstream binding refuses AllowSignature.
    let fixture = fixture_with(
        Answer::Decision(SignDecision::AllowSignature(vec![1, 2, 3])),
        true,
        known_hosts(),
    );
    let mut stream = fixture.connect();
    assert_eq!(ask(&mut stream, &good_bind()), [SUCCESS]);
    assert_eq!(ask(&mut stream, &good_sign().0), [FAILURE]);
    assert_eq!(fixture.upstream.messages(), 0);

    // Non-upstream binding refuses AllowUpstream and empty AllowSignature.
    for decision in [
        SignDecision::AllowUpstream,
        SignDecision::AllowSignature(Vec::new()),
    ] {
        let fixture = fixture_with(Answer::Decision(decision), false, known_hosts());
        let mut stream = fixture.connect();
        assert_eq!(ask(&mut stream, &good_bind()), [SUCCESS]);
        assert_eq!(ask(&mut stream, &good_sign().0), [FAILURE]);
        assert_eq!(fixture.upstream.messages(), 0);
    }
}

#[test]
fn an_upstream_binding_without_an_own_agent_is_refused() {
    let temp = Temp::new();
    let agents = Agents::new(
        Recorder::new(Answer::Decision(SignDecision::AllowUpstream)),
        None,
        temp.0.clone(),
    );
    let failure = agents
        .start(SESSION, &start_config(true, known_hosts()))
        .expect_err("no own agent");
    assert_eq!(failure.kind, FilterErrorKind::PreconditionFailed);
    assert_eq!(fs::read_dir(&temp.0).expect("the folder").count(), 0);
}

// Valid counterparts.

#[test]
fn a_bound_connection_lists_the_binding_keys_and_signs_through_upstream() {
    let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
    for method in [PUBLICKEY, PUBLICKEY_HOSTBOUND] {
        let mut stream = fixture.connect();
        assert_eq!(ask(&mut stream, &good_bind()), [SUCCESS]);
        assert_eq!(
            listed(&ask(&mut stream, &identities_message())),
            vec![(blob(&user()), COMMENT.to_string())]
        );
        let data = userauth_data(SSH_SESSION, &blob(&user()), method);
        let signature = signed(&ask(&mut stream, &sign_message(&blob(&user()), &data)));
        assert!(ssh_key::verify_signature(&blob(&user()), &data, &signature));
    }
    let calls = fixture.authorizer.calls();
    assert_eq!(calls.len(), 2);
    for call in calls {
        assert_eq!(call.session_id, SESSION);
        assert_eq!(call.agent_id, AGENT);
        assert_eq!(call.host, HOST);
        assert_eq!(call.key_fingerprint, ssh_key::fingerprint(&blob(&user())));
        assert!(call.data.is_empty(), "an upstream key's data stays local");
    }
    assert_eq!(fixture.upstream.messages(), 2);
}

#[test]
fn an_authorizer_held_key_is_signed_by_the_authorizer() {
    let (_, data) = good_sign();
    let made = signature(&user(), &data);
    let fixture = fixture_with(
        Answer::Decision(SignDecision::AllowSignature(made.clone())),
        false,
        known_hosts(),
    );
    let mut stream = fixture.connect();
    assert_eq!(ask(&mut stream, &good_bind()), [SUCCESS]);
    assert_eq!(signed(&ask(&mut stream, &good_sign().0)), made);
    let calls = fixture.authorizer.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].data, data);
    assert_eq!(fixture.upstream.messages(), 0);
}

#[test]
fn the_agents_folder_is_private_and_goes_when_it_stops() {
    let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
    let socket = fixture.started.socket.clone();
    let file = fixture.started.known_hosts.clone();
    let folder = socket.parent().expect("a folder").to_path_buf();
    assert_eq!(file.parent(), Some(folder.as_path()));
    let mode = |path: &Path| fs::symlink_metadata(path).expect("it exists").mode() & 0o777;
    assert_eq!(mode(&folder), 0o700);
    assert_eq!(mode(&socket), 0o600);
    assert_eq!(mode(&file), 0o600);
    assert_eq!(
        fs::symlink_metadata(&socket).expect("the socket").uid(),
        fs::metadata(".").expect("here").uid()
    );
    assert_eq!(
        fs::read_to_string(&file).expect("the file"),
        format!("{}\n", known_hosts().join("\n"))
    );
    assert_eq!(
        fixture
            .agents
            .registry()
            .paths(AGENT)
            .map(|paths| paths.socket),
        Some(socket.clone())
    );
    fixture.agents.stop(AGENT).expect("it stops");
    assert!(!folder.exists(), "the folder is gone");
    assert_eq!(fixture.agents.registry().paths(AGENT), None);
    assert!(UnixStream::connect(&socket).is_err());
}

#[test]
fn a_known_hosts_entry_cannot_hide_a_second_line_or_nul() {
    let temp = Temp::new();
    let config = start_config(false, known_hosts());
    for separator in ['\n', '\r', '\0'] {
        let line = format!("# comment{separator}{}", config.known_hosts[0]);
        assert!(known_host(&line).is_none());
        assert!(known_host(&format!("{}{separator}", config.known_hosts[0])).is_none());
        let binding = Binding::read(SESSION, &config, None).unwrap();
        let entries = [config.known_hosts[0].clone(), line];
        assert!(Running::start(&temp.0, binding, Recorder::new(Answer::Error), &entries).is_err());
    }
    assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 0);
}

#[test]
fn folder_suffixes_are_fresh_hex_strings() {
    let first = socket::random_hex(12).unwrap();
    assert_eq!(first.len(), 24);
    assert!(first.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(first, socket::random_hex(12).unwrap());
}

#[test]
fn a_long_base_uses_a_short_private_folder_and_removes_it_on_drop() {
    let temp = Temp::new();
    let base = temp.0.join("x".repeat(101));
    fs::create_dir(&base).unwrap();
    let agents = Agents::new(Recorder::new(Answer::Error), None, base);
    let started = agents
        .start(SESSION, &start_config(false, known_hosts()))
        .unwrap();
    let folder = started.socket.parent().unwrap().to_path_buf();
    assert_eq!(folder.parent(), Some(Path::new("/tmp")));
    assert_eq!(fs::metadata(&folder).unwrap().mode() & 0o777, 0o700);
    assert_eq!(started.known_hosts.parent(), Some(folder.as_path()));
    let mut stream = UnixStream::connect(&started.socket).unwrap();
    assert_eq!(ask(&mut stream, &good_bind()), [SUCCESS]);
    drop(agents);
    assert!(!folder.exists());
}

#[test]
fn a_full_agent_refuses_connections_until_a_client_disconnects() {
    let fixture = fixture(Answer::Error);
    let connections = match &lock(&fixture.agents.registry.0)[AGENT] {
        Slot::Running(running) => running.connections.clone(),
        Slot::Starting(_) => panic!("expected running agent slot"),
    };
    // Reserve all but one slot without spawning a thread for each.
    let _reserved: Vec<_> = (1..socket::MAX_AGENT_CONNECTIONS)
        .map(|n| connections.try_acquire_slot(u64::MAX - n as u64).unwrap())
        .collect();
    let mut open = fixture.connect();
    open.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert_eq!(ask(&mut open, &good_bind()), [SUCCESS]);
    let mut refused = fixture.connect();
    refused
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    assert_eq!(read_message(&mut refused).unwrap(), None);
    open.shutdown(Shutdown::Write).unwrap();
    assert_eq!(read_message(&mut open).unwrap(), None);
    assert_eq!(ask(&mut fixture.connect(), &good_bind()), [SUCCESS]);
}

#[test]
fn both_sides_of_the_agent_have_read_and_write_timeouts() {
    let temp = Temp::new();
    let path = temp.0.join("own");
    let listener = UnixListener::bind(&path).unwrap();
    let upstream = socket::upstream(&path).unwrap();
    let (client, _) = listener.accept().unwrap();
    socket::client(&client).unwrap();
    for (stream, timeout) in [
        (client, socket::CLIENT_IO_TIMEOUT),
        (upstream, socket::UPSTREAM_IO_TIMEOUT),
    ] {
        assert_eq!(stream.read_timeout().unwrap(), Some(timeout));
        assert_eq!(stream.write_timeout().unwrap(), Some(timeout));
    }
}

#[test]
fn dropping_the_handler_removes_every_agent() {
    let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
    let folder = fixture
        .started
        .socket
        .parent()
        .expect("a folder")
        .to_path_buf();
    let mut open = fixture.connect();
    assert_eq!(ask(&mut open, &good_bind()), [SUCCESS]);
    let Fixture {
        agents,
        authorizer: _authorizer,
        upstream: _upstream,
        started: _,
        _temp,
    } = fixture;
    drop(agents);
    assert!(!folder.exists(), "the folder is gone");
    assert!(
        matches!(read_message(&mut open), Ok(None) | Err(_)),
        "the open connection is closed"
    );
}

#[test]
fn concurrent_starts_with_same_id_only_allow_one_winner() {
    use std::sync::Barrier;
    const THREADS: usize = 8;

    let temp = Temp::new();
    let agents = Arc::new(Agents::new(
        Recorder::new(Answer::Decision(SignDecision::AllowUpstream)),
        None,
        temp.0.clone(),
    ));
    let config = Arc::new(start_config(false, known_hosts()));

    for _round in 0..10 {
        let barrier = Arc::new(Barrier::new(THREADS));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let agents = Arc::clone(&agents);
                let config = Arc::clone(&config);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    agents.start(SESSION, &config)
                })
            })
            .collect();

        let mut winners = Vec::new();
        let mut conflicts = 0;
        for handle in handles {
            match handle.join().expect("starter thread finishes") {
                Ok(paths) => winners.push(paths),
                Err(error) => {
                    assert_eq!(
                        error.kind,
                        FilterErrorKind::Conflict,
                        "unexpected error: {error}"
                    );
                    conflicts += 1;
                }
            }
        }
        assert_eq!(
            winners.len(),
            1,
            "exactly one concurrent start must succeed"
        );
        assert_eq!(conflicts, THREADS - 1);

        let winner = winners.pop().unwrap();
        assert_eq!(agents.registry().paths(AGENT), Some(winner.clone()));
        let mut stream = UnixStream::connect(&winner.socket).expect("winner socket stays live");
        assert_eq!(ask(&mut stream, &good_bind()), [SUCCESS]);
        assert_eq!(
            listed(&ask(&mut stream, &identities_message())),
            vec![(blob(&user()), COMMENT.to_string())]
        );
        drop(stream);
        agents.stop(AGENT).expect("winner stops cleanly");
        assert_eq!(agents.registry().paths(AGENT), None);
    }
}

#[test]
fn failed_start_releases_id_reservation() {
    let temp = Temp::new();
    let agents = Agents::new(
        Recorder::new(Answer::Decision(SignDecision::AllowUpstream)),
        None,
        temp.0.clone(),
    );
    let err = agents
        .start(SESSION, &start_config(true, known_hosts()))
        .expect_err("missing upstream agent fails");
    assert_eq!(err.kind, FilterErrorKind::PreconditionFailed);
    let paths = agents
        .start(SESSION, &start_config(false, known_hosts()))
        .expect("reservation was released so retry succeeds");
    assert_eq!(agents.registry().paths(AGENT), Some(paths));
}

#[test]
fn a_second_start_under_one_id_is_refused() {
    let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
    let failure = fixture
        .agents
        .start(SESSION, &start_config(true, known_hosts()))
        .expect_err("a conflict");
    assert_eq!(failure.kind, FilterErrorKind::Conflict);
    let mut stream = fixture.connect();
    assert_eq!(ask(&mut stream, &good_bind()), [SUCCESS]);
}

// Framing and trailing bytes.

#[test]
fn a_frame_past_the_cap_closes_the_connection() {
    let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
    let mut stream = fixture.connect();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    let past = u32::try_from(MAX_MESSAGE + 1).expect("the cap fits a u32");
    stream
        .write_all(&past.to_be_bytes())
        .expect("the length is written");
    assert!(
        matches!(read_message(&mut stream), Ok(None)),
        "the connection closes without waiting for the frame"
    );
    untouched(&fixture);
    let mut stream = fixture.connect();
    let mut at_cap = vec![0u8; MAX_MESSAGE];
    at_cap[0] = REQUEST_IDENTITIES;
    assert_eq!(ask(&mut stream, &at_cap), [FAILURE]);
    assert_eq!(ask(&mut stream, &good_bind()), [SUCCESS]);
}

#[test]
fn a_sign_request_with_bytes_past_its_flags_is_refused() {
    let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
    let mut stream = fixture.connect();
    assert_eq!(ask(&mut stream, &good_bind()), [SUCCESS]);
    let (request, data) = good_sign();
    let mut trailing = request.clone();
    trailing.push(0);
    assert_eq!(ask(&mut stream, &trailing), [FAILURE]);
    untouched(&fixture);
    let signature = signed(&ask(&mut stream, &request));
    assert!(ssh_key::verify_signature(&blob(&user()), &data, &signature));
}

#[test]
fn a_bind_with_bytes_past_its_forwarding_flag_is_refused() {
    let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
    let mut stream = fixture.connect();
    let mut trailing = good_bind();
    trailing.push(0);
    assert_eq!(ask(&mut stream, &trailing), [FAILURE]);
    assert_eq!(ask(&mut stream, &identities_message()), [FAILURE]);
    assert_eq!(ask(&mut stream, &good_sign().0), [FAILURE]);
    untouched(&fixture);
    let mut fresh = fixture.connect();
    assert_eq!(ask(&mut fresh, &good_bind()), [SUCCESS]);
    assert_eq!(
        listed(&ask(&mut fresh, &identities_message())),
        vec![(blob(&user()), COMMENT.to_string())]
    );
}

#[test]
fn a_userauth_request_without_a_signature_following_is_not_signed() {
    let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
    let mut stream = fixture.connect();
    assert_eq!(ask(&mut stream, &good_bind()), [SUCCESS]);
    let user_blob = blob(&user());
    let query = userauth_data_with(SSH_SESSION, &user_blob, PUBLICKEY, 0);
    assert_eq!(
        ask(&mut stream, &sign_message(&user_blob, &query)),
        [FAILURE]
    );
    untouched(&fixture);
    let (request, data) = good_sign();
    let signature = signed(&ask(&mut stream, &request));
    assert!(ssh_key::verify_signature(&user_blob, &data, &signature));
}

#[test]
fn a_bind_over_an_empty_session_id_is_refused() {
    let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
    let mut stream = fixture.connect();
    let empty = bind_message(&blob(&host()), b"", &signature(&host(), b""), 0);
    assert_eq!(ask(&mut stream, &empty), [FAILURE]);
    assert_eq!(ask(&mut stream, &identities_message()), [FAILURE]);
    untouched(&fixture);
    let mut fresh = fixture.connect();
    assert_eq!(ask(&mut fresh, &good_bind()), [SUCCESS]);
}

// Stopping, regardless of what happened to the socket path.

fn stops_within(agents: Agents, bound: Duration) -> bool {
    let (sent, returned) = mpsc::channel();
    thread::spawn(move || {
        let _ = sent.send(agents.stop(AGENT).is_ok());
    });
    returned.recv_timeout(bound) == Ok(true)
}

#[test]
fn stop_returns_when_the_command_removed_or_replaced_the_socket() {
    for change in ["kept", "removed", "replaced"] {
        let fixture = fixture(Answer::Decision(SignDecision::AllowUpstream));
        let socket = fixture.started.socket.clone();
        let folder = socket.parent().expect("a folder").to_path_buf();
        if change != "kept" {
            fs::remove_file(&socket).expect("the command removes the socket");
        }
        let _theirs = (change == "replaced")
            .then(|| UnixListener::bind(&socket).expect("the command's own socket"));
        let Fixture {
            agents,
            authorizer: _authorizer,
            upstream: _upstream,
            started: _,
            _temp,
        } = fixture;
        assert!(
            stops_within(agents, Duration::from_secs(2)),
            "stop hung with the socket {change}"
        );
        assert!(
            !folder.exists(),
            "the folder outlived the stop with the socket {change}"
        );
    }
}

// Upstream keys resolved by SHA256 fingerprint.

#[test]
fn a_fingerprint_is_taken_from_the_users_own_agent() {
    let identities = vec![
        (blob(&user()), COMMENT.to_string()),
        (blob(&host()), "host@laptop".to_string()),
    ];
    let fixture = fixture_naming(
        vec![fingerprint(&user()), fingerprint(&stranger())],
        identities,
    );
    let mut stream = fixture.connect();
    assert_eq!(ask(&mut stream, &good_bind()), [SUCCESS]);
    assert_eq!(
        listed(&ask(&mut stream, &identities_message())),
        vec![(blob(&user()), COMMENT.to_string())]
    );
    let (request, data) = good_sign();
    let signature = signed(&ask(&mut stream, &request));
    assert!(ssh_key::verify_signature(&blob(&user()), &data, &signature));
    let calls = fixture.authorizer.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].key_fingerprint, fingerprint(&user()));
    assert!(
        calls[0].data.is_empty(),
        "an upstream key's data stays local"
    );
    assert_eq!(
        fixture.upstream.messages(),
        2,
        "the identities query and the signature"
    );
}

#[test]
fn a_fingerprint_no_upstream_identity_has_is_refused() {
    let temp = Temp::new();
    let upstream = Upstream::start_listing(&temp, vec![(blob(&user()), COMMENT.to_string())]);
    let authorizer = Recorder::new(Answer::Decision(SignDecision::AllowUpstream));
    let agents = Agents::new(authorizer, Some(upstream.socket.clone()), temp.0.clone());
    let config = start_config_naming(true, vec![fingerprint(&stranger())], known_hosts());
    let failure = agents
        .start(SESSION, &config)
        .expect_err("none of the binding's keys");
    assert_eq!(failure.kind, FilterErrorKind::PreconditionFailed);
    assert_eq!(failure.field, "public_keys");
    assert_eq!(
        fs::read_dir(&temp.0).expect("the folder").count(),
        1,
        "only the upstream agent's socket"
    );
}

#[test]
fn a_fingerprint_without_an_upstream_binding_is_refused() {
    let temp = Temp::new();
    let agents = Agents::new(
        Recorder::new(Answer::Decision(SignDecision::AllowUpstream)),
        None,
        temp.0.clone(),
    );
    let config = start_config_naming(false, vec![fingerprint(&user())], known_hosts());
    let failure = agents
        .start(SESSION, &config)
        .expect_err("no upstream agent");
    assert_eq!(failure.kind, FilterErrorKind::InvalidArgument);
    assert_eq!(failure.field, "public_keys");
    assert_eq!(
        fs::read_dir(&temp.0).expect("the folder").count(),
        0,
        "no agent folder is made"
    );
}

#[test]
fn an_unreachable_upstream_agent_for_a_fingerprint_is_refused() {
    let temp = Temp::new();
    let missing = temp.0.join("no-agent");
    let agents = Agents::new(
        Recorder::new(Answer::Decision(SignDecision::AllowUpstream)),
        Some(missing),
        temp.0.clone(),
    );
    let config = start_config_naming(true, vec![fingerprint(&user())], known_hosts());
    let failure = agents
        .start(SESSION, &config)
        .expect_err("the upstream agent is missing");
    assert_eq!(failure.kind, FilterErrorKind::PreconditionFailed);
    assert_eq!(failure.field, "public_keys");
    assert_eq!(
        fs::read_dir(&temp.0).expect("the folder").count(),
        0,
        "no agent folder is made"
    );
}
