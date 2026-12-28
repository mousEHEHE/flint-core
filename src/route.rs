//! Turns a vault host into the route an `SshConnection` dials: its bastions, proxy and
//! credentials.

use zeroize::Zeroizing;

use crate::connection::ResolvedProxy;
use crate::ssh::{self, AuthCredential, KeyIssue, SshHop, SshRoute};
use crate::text_encoding::find_encoding;
use crate::totp::TotpSecret;
use crate::vault::{AuthMethod, ProxyKind, ServerEntry, VaultManager};
use crate::x11_forward::LocalDisplay;

/// Why the host's own credential needs the user before connecting.
pub enum CredentialIssue {
    /// The host names a key the vault no longer has.
    KeyMissing,
    /// The key is encrypted and its saved passphrase is missing or wrong. Ask for it, check the
    /// answer with `ssh::check_key_passphrase`, then connect with the fields here and the answer.
    Passphrase {
        key_name: String,
        pem: Zeroizing<String>,
        certificate: Option<String>,
        issue: KeyIssue,
    },
}

/// The credential for `entry` itself, from the vault.
pub fn target_credential(
    vault: &VaultManager,
    entry: &ServerEntry,
) -> Result<AuthCredential, CredentialIssue> {
    let key_id = match &entry.auth {
        AuthMethod::Password(p) => return Ok(AuthCredential::Password(Zeroizing::new(p.clone()))),
        AuthMethod::Agent => return Ok(AuthCredential::Agent),
        AuthMethod::PrivateKey { key_id } => *key_id,
    };
    let key = vault
        .get_key(key_id)
        .map_err(|_| CredentialIssue::KeyMissing)?;
    let pem = Zeroizing::new(key.pem.clone());
    // The connection would fail at key decode, so the caller asks first.
    if let Some(issue) = ssh::check_key_passphrase(&pem, key.passphrase.as_deref()) {
        return Err(CredentialIssue::Passphrase {
            key_name: key.name.clone(),
            pem,
            certificate: key.certificate.clone(),
            issue,
        });
    }
    Ok(AuthCredential::PrivateKey {
        pem,
        passphrase: key.passphrase.clone().map(Zeroizing::new),
        certificate: key.certificate.clone(),
    })
}

/// Every bastion in front of `entry`, then `entry` with `credential`.
pub fn route_for(
    vault: &VaultManager,
    entry: &ServerEntry,
    credential: AuthCredential,
) -> Result<SshRoute, String> {
    let chain = vault
        .resolve_jump_chain_for(entry.id)
        .map_err(|e| e.to_string())?;

    // Only the first hop is dialled over TCP, so its proxy is the one that counts; a jumped
    // target is never reached from this network at all.
    let dialled = chain.first().unwrap_or(entry);
    let proxy = match proxy_command(vault, dialled)? {
        Some(command) => Some(command),
        None => network_proxy(vault, dialled.id),
    };

    // The chain ends with the target, whose credential the caller already has.
    let mut jumps = Vec::new();
    for bastion in chain.iter().take(chain.len().saturating_sub(1)) {
        jumps.push(hop(vault, bastion, bastion_credential(vault, bastion)?));
    }

    let mut target = hop(vault, entry, credential);
    // Whoever controls a team host could turn this on and use every member's
    // agent, so a team host never gets it.
    target.forward_agent = entry.forward_agent && !vault.is_team_record(entry.id);
    // The same for the windows here and what is typed in them.
    let has_x11 = entry.forward_x11 && !vault.is_team_record(entry.id);
    target.forward_x11 = has_x11.then(LocalDisplay::from_env);
    Ok(SshRoute {
        jumps,
        target,
        proxy,
    })
}

/// The dialled host's `ProxyCommand` with its tokens filled in.
fn proxy_command(
    vault: &VaultManager,
    dialled: &ServerEntry,
) -> Result<Option<ResolvedProxy>, String> {
    let command = dialled.proxy_command.as_deref().unwrap_or("").trim();
    if command.is_empty() {
        return Ok(None);
    }
    let name = if dialled.label.is_empty() {
        &dialled.host
    } else {
        &dialled.label
    };
    // It runs on this computer: whoever edits a team host could run anything here.
    if vault.is_team_record(dialled.id) {
        return Err(format!(
            "'{name}' is a team host with a ProxyCommand, and flint never runs one from a team."
        ));
    }
    let expanded =
        crate::proxy_command::expand(command, &dialled.host, dialled.port, &dialled.username)
            .ok_or_else(|| {
                format!(
                    "The address or user of '{name}' has characters its ProxyCommand cannot take."
                )
            })?;
    Ok(Some(ResolvedProxy::Command(expanded)))
}

fn network_proxy(vault: &VaultManager, dialled: uuid::Uuid) -> Option<ResolvedProxy> {
    vault.resolve_proxy_for(dialled).map(|p| {
        let addr = format!("{}:{}", p.host, p.port);
        let auth = p
            .auth
            .as_ref()
            .map(|a| (a.username.clone(), a.password.clone()));
        match p.kind {
            ProxyKind::Socks5 => ResolvedProxy::Socks5 { addr, auth },
            ProxyKind::Http => ResolvedProxy::Http { addr, auth },
        }
    })
}

/// A bastion cannot ask for a passphrase mid-chain, so an unusable key is an error naming it.
fn bastion_credential(vault: &VaultManager, entry: &ServerEntry) -> Result<AuthCredential, String> {
    let name = if entry.label.is_empty() {
        &entry.host
    } else {
        &entry.label
    };
    match target_credential(vault, entry) {
        Ok(credential) => Ok(credential),
        Err(CredentialIssue::KeyMissing) => Err(format!(
            "SSH key for '{name}' not found. Reassign it in Settings."
        )),
        Err(CredentialIssue::Passphrase {
            issue: KeyIssue::MissingPassphrase,
            ..
        }) => Err(format!(
            "'{name}' uses an encrypted key. Save its passphrase with the key in Settings."
        )),
        Err(CredentialIssue::Passphrase {
            issue: KeyIssue::WrongPassphrase,
            ..
        }) => Err(format!(
            "The saved passphrase no longer decrypts '{name}'s key."
        )),
    }
}

fn hop(vault: &VaultManager, entry: &ServerEntry, credential: AuthCredential) -> SshHop {
    SshHop {
        entry_id: entry.id.to_string(),
        label: entry.label.clone(),
        host: entry.host.clone(),
        port: entry.port,
        username: entry.username.clone(),
        credential,
        expected_host_key: entry.host_key_fingerprint.clone(),
        totp: code_secret(vault, entry),
        forward_agent: entry.forward_agent,
        forward_x11: None,
        is_legacy: entry.is_legacy,
        text_encoding: find_encoding(entry.text_encoding.as_deref()),
    }
}

/// Never one that came with a team host: whoever edits that host could pick the secret.
fn code_secret(vault: &VaultManager, entry: &ServerEntry) -> Option<TotpSecret> {
    let text = entry.totp.as_deref()?;
    if vault.is_team_record(entry.id) {
        return None;
    }
    TotpSecret::parse(text)
        .inspect_err(|reason| tracing::warn!(id = %entry.id, reason, "unusable code secret"))
        .ok()
}
