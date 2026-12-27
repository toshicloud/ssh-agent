# toshi-ssh-agent-filter

Filtering SSH agent proxy and per-request signing authorizer in Rust.

`toshi-ssh-agent-filter` listens on a private Unix domain socket (`0600` inside a fresh `0700`
directory with a matching `0600` `known_hosts` file) and speaks the OpenSSH agent protocol. It
exposes only an allowlisted set of keys, binds every connection to a verified host key, and
consults a caller-provided [`SignAuthorizer`] before any signature is produced.

## Security Guarantees

- **Private socket staging**: Each agent instance gets a fresh, unguessable `0700` directory
  verified to be owned by the current effective UID and free of symlinks, with `0600` permissions
  on both the socket and `known_hosts` file. The directory is removed when the agent stops or
  drops. Long base paths automatically fall back to `/tmp` so socket paths stay within Unix
  `sun_path` limits.
- **Peer UID verification**: On Linux (`SO_PEERCRED`) and macOS/BSD (`getpeereid`), accepted
  connections whose effective UID does not match the proxy process are closed immediately.
- **Fail-closed session binding**: Unbound connections receive `SSH_AGENT_FAILURE` for every
  request except `session-bind@openssh.com`. A bind must carry a non-empty session id, a
  non-forwarded flag, a single unambiguous non-revoked `known_hosts` `ssh-ed25519` host key, and a
  valid strict Ed25519 signature over the session id. A failed or repeated bind permanently refuses
  the connection.
- **Key allowlisting**: `REQUEST_IDENTITIES` returns only keys explicitly configured for the
  agent (by OpenSSH public key line, or by `SHA256:` fingerprint resolved from an upstream agent
  when `upstream = true`).
- **Scoped signing requests**: `SIGN_REQUEST` is allowed only on a bound connection, for an
  allowlisted key, over an exact RFC 4252 user-authentication request (`publickey` or
  `publickey-hostbound-v00@openssh.com`) matching the bound session id and host key, with
  `sig_follows != 0` and no trailing bytes.
- **Per-request authorization**: Every valid sign request is passed to
  [`SignAuthorizer::authorize_sign`] with the bound host name, session id, agent id, key
  fingerprint, flags, and (only for non-upstream bindings) the payload bytes. Upstream bindings
  never send the payload bytes to the authorizer.
- **Bounded resources**: Framed messages are capped at 256 KiB (empty and oversized frames close
  the connection immediately), concurrent connections are bounded (32 per listener), and both
  client and upstream sockets enforce read/write timeouts.
- **No mutable state**: Adding, removing, locking, unlocking, and all other opcodes return
  `SSH_AGENT_FAILURE` without modifying state.

## Supported SSH Agent Opcodes

| Opcode | Value | Behavior |
| --- | --- | --- |
| `SSH_AGENTC_EXTENSION` (`session-bind@openssh.com`) | `27` | Verifies host key, signature, and non-forwarded flag; binds the connection once |
| `SSH_AGENTC_REQUEST_IDENTITIES` | `11` | Bound connections only; returns allowlisted keys only |
| `SSH_AGENTC_SIGN_REQUEST` | `13` | Bound connections only; validates userauth payload and consults `SignAuthorizer` |
| All other opcodes (add, remove, lock, unlock, other extensions) | `*` | Rejected with `SSH_AGENT_FAILURE` |

## `SignAuthorizer` Trait

```rust
use toshi_ssh_agent_filter::{SignAuthorizer, SignDecision, SignRequest};

struct AllowUpstream;

impl SignAuthorizer for AllowUpstream {
    fn authorize_sign(&self, request: &SignRequest) -> Result<SignDecision, String> {
        if request.host == "git.example" {
            Ok(SignDecision::AllowUpstream)
        } else {
            Ok(SignDecision::Deny)
        }
    }
}
```

Use `SignDecision::AllowUpstream` to forward an upstream binding's request to the configured
upstream SSH agent, `SignDecision::AllowSignature(sig)` to return an SSH wire signature blob for a
non-upstream binding (such as a hardware- or vault-backed key), or `SignDecision::Deny` (or `Err`)
to refuse the request.

## Public Modules

- Root re-exports: `SignAuthorizer`, `SignDecision`, `SignRequest`, `FilterConfig`, `AllowedKey`,
  `FilterError`, `FilterErrorKind`, and (on Unix) `Agents`, `Registry`, `AgentPaths`.
- `ssh_key`: OpenSSH public key line/blob parsing, `SHA256:` fingerprinting, `SshKeyMetadata`,
  and strict `ssh-ed25519` signature verification.
- `private_stage`: `PrivateStage`, `SOCKET_PATH_LIMIT`, and `harden_private_dir` for owner-only
  temporary directories.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT License](LICENSE-MIT) at your option.