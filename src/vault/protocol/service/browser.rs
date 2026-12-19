//! Browser requests are delegated only by the authenticated Desktop manager.
mod fields;
use crate::WireSecret;
use crate::browser::{
    Action, Candidate, OneTimePassword, PAIR_NAMESPACE, Signed, WorkerAction, WorkerReply,
    random_id,
};
use crate::personal::fill::Field;
use crate::personal::{PERSONAL_SECRET_NAMESPACE, PersonalSecret};
use crate::vault::{DocumentKind, Provenance, SecretAddress, VaultError, VaultResult, VaultStore};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
mod passkey;

#[derive(Default)]
pub(super) struct BrowserState {
    tickets: HashMap<String, Ticket>,
    passkeys: HashMap<String, passkey::Pending>,
    seen: HashSet<String>,
}
struct Ticket {
    key: String,
    session: String,
    sequence: u32,
    origin: String,
    candidates: Vec<Candidate>,
    fields: Vec<Field>,
    registration: Option<String>,
    expires: Instant,
    save_digest: Option<String>,
}
#[derive(Clone, Copy)]
enum Lookup<'a> {
    Fill(&'a [Field]),
    Save(&'a str, &'a WireSecret),
    Register(&'a str),
    OneTime,
}

fn denied() -> VaultError {
    VaultError::AuthorizationRequired
}
fn paired(store: &VaultStore, key: &str, now: u64) -> VaultResult<()> {
    if store
        .get_at(
            DocumentKind::Authorization,
            PAIR_NAMESPACE,
            &SecretAddress::new(key, None)?,
            now,
        )?
        .is_none()
    {
        return Err(denied());
    }
    Ok(())
}
fn key_valid(key: &str) -> VaultResult<()> {
    if key.len() != 64 || hex::decode(key).is_err() {
        return Err(denied());
    }
    Ok(())
}
fn with_password(action: Action, item: Option<PersonalSecret>) -> VaultResult<PersonalSecret> {
    let Action::Save {
        origin: site,
        username,
        password,
        ..
    } = action
    else {
        return Err(denied());
    };
    let mut item = match item {
        Some(item)
            if item
                .login_credentials()
                .is_some_and(|(name, _)| name == username) =>
        {
            item
        }
        Some(_) => return Err(denied()),
        None => PersonalSecret::login(site.clone(), &site, &username),
    };
    item.set_password(std::str::from_utf8(password.expose()).map_err(|_| denied())?);
    Ok(item)
}
fn with_one_time(
    action: Action,
    item: Option<PersonalSecret>,
    one_time: &OneTimePassword,
) -> VaultResult<PersonalSecret> {
    let Action::OneTime { origin: site } = action else {
        return Err(denied());
    };
    let short = |text: &&String| text.len() <= 512;
    let mut item = item.unwrap_or_else(|| {
        PersonalSecret::login(
            one_time
                .issuer
                .as_ref()
                .filter(short)
                .unwrap_or(&site)
                .clone(),
            &site,
            one_time
                .account
                .as_ref()
                .filter(short)
                .map_or("", String::as_str),
        )
    });
    item.set_one_time_password(&one_time.link);
    Ok(item)
}
fn put(
    store: &VaultStore,
    item: &PersonalSecret,
    provenance: &Provenance,
    now: u64,
) -> VaultResult<WorkerReply> {
    store.put_at(
        DocumentKind::LocalKeyring,
        PERSONAL_SECRET_NAMESPACE,
        &SecretAddress::new(&item.id, None)?,
        &item.encode().map_err(|_| denied())?,
        None,
        provenance,
        now,
    )?;
    Ok(WorkerReply::Done)
}
impl BrowserState {
    /// The website a pending fill is for, while its ticket is still open.
    pub(super) fn origin(&self, ticket: &str) -> Option<&str> {
        self.tickets
            .get(ticket)
            .map(|pending| pending.origin.as_str())
    }

    pub(super) fn execute(
        &mut self,
        store: &VaultStore,
        action: WorkerAction,
        now: u64,
        provenance: &Provenance,
    ) -> VaultResult<WorkerReply> {
        self.tickets.retain(|_, t| t.expires > Instant::now());
        self.passkeys.retain(|_, t| t.expires > Instant::now());
        match action {
            WorkerAction::Pair { key } => {
                key_valid(&key)?;
                store.put_at(
                    DocumentKind::Authorization,
                    PAIR_NAMESPACE,
                    &SecretAddress::new(key, None)?,
                    b"paired-v1",
                    None,
                    provenance,
                    now,
                )?;
                Ok(WorkerReply::Done)
            }
            WorkerAction::Revoke { key } => {
                key_valid(&key)?;
                store.delete(
                    DocumentKind::Authorization,
                    PAIR_NAMESPACE,
                    &SecretAddress::new(&key, None)?,
                    provenance,
                    now,
                )?;
                self.tickets.retain(|_, t| t.key != key);
                self.passkeys.retain(|_, t| t.key != key);
                Ok(WorkerReply::Done)
            }
            WorkerAction::Lookup { request } => self.lookup(store, &request, now),
            WorkerAction::Save {
                ticket,
                candidate,
                request,
            } => {
                let (action, item) =
                    self.reviewed(store, &ticket, candidate.as_ref(), &request, now)?;
                put(store, &with_password(action, item)?, provenance, now)
            }
            WorkerAction::SaveOneTime {
                ticket,
                candidate,
                request,
                one_time,
            } => {
                let (action, item) =
                    self.reviewed(store, &ticket, candidate.as_ref(), &request, now)?;
                put(
                    store,
                    &with_one_time(action, item, &one_time)?,
                    provenance,
                    now,
                )
            }
            WorkerAction::ConfirmGeneration {
                ticket,
                confirmation,
                save,
            } => {
                let pending = self.confirm(store, &ticket, &confirmation, now)?;
                if pending.fields != [Field::NewPassword] {
                    return Err(denied());
                }
                let Some(password) = save else {
                    return Ok(WorkerReply::Done);
                };
                let username = pending.registration.as_deref().ok_or_else(denied)?;
                if password.expose().is_empty() || password.expose().len() > 4096 {
                    return Err(denied());
                }
                // The generator can only create. Check again under the vault lock
                // in case sync added this account while the dialog was open.
                if !Self::candidates(store, &pending.origin, Lookup::Register(username), now)?
                    .is_some_and(|items| items.is_empty())
                {
                    return Err(VaultError::Conflict);
                }
                let mut item =
                    PersonalSecret::login(pending.origin.clone(), &pending.origin, username);
                item.set_password(std::str::from_utf8(password.expose()).map_err(|_| denied())?);
                put(store, &item, provenance, now)
            }
            WorkerAction::Release {
                ticket,
                candidate,
                confirmation,
            } => self.release(store, &ticket, &candidate, &confirmation, now),
            WorkerAction::FinishPasskey {
                approval,
                proof,
                confirmation,
            } => self.finish_passkey(store, &approval, &proof, &confirmation, provenance, now),
        }
    }
    fn confirm(
        &mut self,
        store: &VaultStore,
        ticket: &str,
        confirmation: &Signed,
        now: u64,
    ) -> VaultResult<Ticket> {
        // Consume before any validation. A failed release cannot be retried.
        let pending = self.tickets.remove(ticket).ok_or_else(denied)?;
        if pending.save_digest.is_some() {
            return Err(denied());
        }
        paired(store, &pending.key, now)?;
        let confirmed = confirmation.verify()?;
        if confirmation.key != pending.key
            || confirmed.session != pending.session
            || confirmed.sequence <= pending.sequence
            || !matches!(confirmed.action, Action::Confirm { nonce } if nonce == ticket)
        {
            return Err(denied());
        }
        Ok(pending)
    }
    fn release(
        &mut self,
        store: &VaultStore,
        ticket: &str,
        candidate: &Candidate,
        confirmation: &Signed,
        now: u64,
    ) -> VaultResult<WorkerReply> {
        let pending = self.confirm(store, ticket, confirmation, now)?;
        if !pending
            .candidates
            .iter()
            .any(|c| c.id == candidate.id && c.digest == candidate.digest)
        {
            return Err(denied());
        }
        let secret = store
            .get_at(
                DocumentKind::LocalKeyring,
                PERSONAL_SECRET_NAMESPACE,
                &SecretAddress::new(&candidate.id, None)?,
                now,
            )?
            .ok_or(VaultError::Conflict)?;
        if hex::encode(Sha256::digest(&secret)) != candidate.digest {
            return Err(VaultError::Conflict);
        }
        let item = PersonalSecret::decode_current(&secret).map_err(|_| denied())?;
        if !fields::matches(&item, &pending.origin, &pending.fields) {
            return Err(denied());
        }
        if !pending.fields.is_empty() {
            return Ok(WorkerReply::Fields {
                values: fields::release(&item, &pending.fields, now)?,
            });
        }
        let (username, password) = item.login_credentials().ok_or_else(denied)?;
        if password.is_empty() && item.passkey_sites().next().is_some() {
            return Err(denied());
        }
        if username.len() > 4096 || password.len() > 4096 {
            return Err(VaultError::Protocol(
                "login field exceeds browser limit".into(),
            ));
        }
        Ok(WorkerReply::Fill {
            username: WireSecret::new(username.as_bytes().to_vec())?,
            password: WireSecret::new(password.as_bytes().to_vec())?,
        })
    }
    fn lookup(
        &mut self,
        store: &VaultStore,
        request: &Signed,
        now: u64,
    ) -> VaultResult<WorkerReply> {
        let command = request.verify()?;
        paired(store, &request.key, now)?;
        let fingerprint = hex::encode(Sha256::digest(request.payload.as_bytes()));
        // Exhaustion fails closed for this lease, rather than evicting replay evidence.
        if self.seen.len() >= 4096
            || self.tickets.len() + self.passkeys.len() >= 32
            || !self.seen.insert(fingerprint.clone())
        {
            return Err(denied());
        }
        if matches!(command.action, Action::Passkey { .. }) {
            return self.review_passkey(store, request, command);
        }
        let (site, lookup) = match &command.action {
            Action::Detect { origin, .. } => (origin, Lookup::Fill(&[])),
            Action::Fields {
                origin,
                registration: Some(name),
                ..
            } => (origin, Lookup::Register(name)),
            Action::Fields { origin, fields, .. } => (origin, Lookup::Fill(fields)),
            Action::OneTime { origin } => (origin, Lookup::OneTime),
            Action::Save {
                origin,
                username,
                password,
                ..
            } => (origin, Lookup::Save(username, password)),
            _ => return Err(denied()),
        };
        let fields = match &command.action {
            Action::Fields { fields, .. } => fields.clone(),
            _ => Vec::new(),
        };
        let candidates = if matches!(lookup, Lookup::Fill([Field::NewPassword])) {
            Vec::new()
        } else {
            let Some(candidates) = Self::candidates(store, site, lookup, now)? else {
                return Ok(WorkerReply::AlreadySaved);
            };
            candidates
        };
        // An existing account is display-only here, never a release or
        // replacement candidate. The signed name is the only possible save target.
        let registration = match lookup {
            Lookup::Register(name) if candidates.is_empty() => Some(name.to_owned()),
            _ => None,
        };
        let ticket = random_id()?;
        self.tickets.insert(
            ticket.clone(),
            Ticket {
                key: request.key.clone(),
                session: command.session,
                sequence: command.sequence,
                origin: site.clone(),
                fields,
                candidates: if matches!(lookup, Lookup::Register(_)) {
                    vec![]
                } else {
                    candidates.clone()
                },
                registration,
                expires: Instant::now() + Duration::from_mins(5),
                save_digest: matches!(lookup, Lookup::Save(..) | Lookup::OneTime)
                    .then_some(fingerprint),
            },
        );
        Ok(WorkerReply::Candidates { ticket, candidates })
    }

    fn candidates(
        store: &VaultStore,
        site: &str,
        lookup: Lookup<'_>,
        now: u64,
    ) -> VaultResult<Option<Vec<Candidate>>> {
        let fields = match lookup {
            Lookup::Fill(fields) => fields,
            _ => &[],
        };
        let mut candidates = vec![];
        let mut cursor = None;
        for _ in 0..4096 {
            let page = store.list_vault_entries(cursor.as_deref(), 8, now)?;
            for entry in page.items {
                if entry.document_kind != DocumentKind::LocalKeyring
                    || entry.partition != PERSONAL_SECRET_NAMESPACE
                {
                    continue;
                }
                let Some(secret) =
                    store.get_at(entry.document_kind, &entry.partition, &entry.address, now)?
                else {
                    continue;
                };
                let Ok(item) = PersonalSecret::decode_current(&secret) else {
                    continue;
                };
                if !fields::matches(&item, site, fields) {
                    continue;
                }
                // A login that only holds passkeys has no password to fill.
                if matches!(lookup, Lookup::Fill([]))
                    && item
                        .login_credentials()
                        .is_none_or(|(_, password)| password.is_empty())
                    && item.passkey_sites().next().is_some()
                {
                    continue;
                }
                let username = fields::hint(&item);
                if let Lookup::Save(submitted_username, password) = lookup {
                    let (name, stored) = item.login_credentials().ok_or_else(denied)?;
                    if name != submitted_username {
                        continue;
                    }
                    if stored.as_bytes() == password.expose() {
                        return Ok(None);
                    }
                }
                if let Lookup::Register(account) = lookup
                    && item
                        .login_credentials()
                        .is_none_or(|(name, _)| name != account)
                {
                    continue;
                }
                if candidates.len() >= 32 || item.title.len() > 512 || username.len() > 512 {
                    return Err(VaultError::Protocol(
                        "too many or oversized browser candidates".into(),
                    ));
                }
                candidates.push(Candidate {
                    id: item.id.clone(),
                    title: item.title.clone(),
                    username,
                    digest: hex::encode(Sha256::digest(&secret)),
                    one_time: matches!(lookup, Lookup::OneTime)
                        && item
                            .one_time_password()
                            .is_some_and(|value| !value.trim().is_empty()),
                });
                if matches!(lookup, Lookup::Register(_)) {
                    return Ok(Some(candidates));
                }
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                return Ok(Some(candidates));
            }
        }
        Err(VaultError::Protocol(
            "browser lookup inventory limit exceeded".into(),
        ))
    }
    fn reviewed(
        &mut self,
        store: &VaultStore,
        ticket: &str,
        candidate: Option<&Candidate>,
        request: &Signed,
        now: u64,
    ) -> VaultResult<(Action, Option<PersonalSecret>)> {
        let pending = self.tickets.remove(ticket).ok_or_else(denied)?;
        paired(store, &pending.key, now)?;
        let command = request.verify()?;
        if pending.key != request.key
            || pending.session != command.session
            || pending.sequence != command.sequence
            || pending.save_digest.as_deref()
                != Some(hex::encode(Sha256::digest(request.payload.as_bytes())).as_str())
        {
            return Err(denied());
        }
        let Some(candidate) = candidate else {
            return Ok((command.action, None));
        };
        if !pending
            .candidates
            .iter()
            .any(|c| c.id == candidate.id && c.digest == candidate.digest)
        {
            return Err(denied());
        }
        let bytes = store
            .get_at(
                DocumentKind::LocalKeyring,
                PERSONAL_SECRET_NAMESPACE,
                &SecretAddress::new(&candidate.id, None)?,
                now,
            )?
            .ok_or(VaultError::Conflict)?;
        if hex::encode(Sha256::digest(&bytes)) != candidate.digest {
            return Err(VaultError::Conflict);
        }
        let item = PersonalSecret::decode_current(&bytes).map_err(|_| denied())?;
        if !item.is_login_for(&pending.origin) {
            return Err(denied());
        }
        Ok((command.action, Some(item)))
    }
}
