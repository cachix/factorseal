//! Bounded interaction coordinator. Contains no vault keys or persistent passwords.
use super::passkey::{Ceremony, PasskeyAccount, PasskeyApproval};
use super::{
    Action, Candidate, OneTimePassword, Request, Response, Signed, VERSION, VaultResult,
    WorkerAction, WorkerReply, invalid, random_id,
};
use crate::{WireSecret, personal::fill::Field};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

/// Why the vault worker refused a browser action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerFailure {
    /// The item changed or was removed after the lookup that offered it.
    Changed,
    /// The matching items do not fit the limits of a browser request.
    TooLarge,
    Rejected,
}

#[derive(Clone, Debug)]
pub struct Prompt {
    pub session: String,
    pub generation: u64,
    pub site: String,
    pub key: String,
    pub state: String,
    pub candidates: Vec<Candidate>,
    pub fields: Vec<Field>,
    pub browser: Option<&'static str>,
    pub save_username: Option<String>,
    pub limits: Option<[u16; 2]>,
    pub one_time: bool,
    pub code: Option<String>,
    pub passkey: Option<PasskeyPrompt>,
}

#[derive(Clone, Debug)]
pub struct PasskeyPrompt {
    pub rp_id: String,
    pub registration_account: Option<String>,
    pub p384_required: bool,
    pub accounts: Vec<PasskeyAccount>,
}
#[derive(Clone)]
pub struct Work {
    pub session: String,
    pub generation: u64,
    pub action: WorkerAction,
}
struct Flow {
    signed: Signed,
    site: String,
    phase: String,
    candidates: Vec<Candidate>,
    ticket: String,
    fields: Vec<Field>,
    generated: Option<(WireSecret, bool)>,
    selected: Option<Candidate>,
    started: Instant,
    context_deadline: Option<Instant>,
    generation: u64,
    save_username: Option<String>,
    limits: Option<[u16; 2]>,
    one_time: bool,
    image: Zeroizing<Vec<u8>>,
    image_size: usize,
    scanned: Option<OneTimePassword>,
    passkey: Option<PasskeyPrompt>,
    passkey_proof: Option<(PasskeyApproval, Vec<u8>)>,
}
impl Flow {
    fn new(signed: Signed, action: Action, generation: u64) -> VaultResult<Self> {
        let site = match &action {
            Action::Detect { origin, .. }
            | Action::Fields { origin, .. }
            | Action::Save { origin, .. }
            | Action::OneTime { origin }
            | Action::Passkey { origin, .. } => origin.clone(),
            Action::Pair => "Pair browser profile".into(),
            Action::Revoke => "Disconnect browser profile".into(),
            _ => return Err(invalid()),
        };
        let one_time = matches!(action, Action::OneTime { .. });
        let passkey = match &action {
            Action::Passkey { request, .. } => Some(PasskeyPrompt {
                rp_id: request.rp_id.clone(),
                registration_account: match &request.ceremony {
                    Ceremony::Create { account, .. } => Some(account.clone()),
                    Ceremony::Get { .. } => None,
                },
                p384_required: request.registration_algorithm(false).is_none()
                    && request.registration_algorithm(true).is_some(),
                accounts: vec![],
            }),
            _ => None,
        };
        Ok(Self {
            signed,
            site,
            phase: if one_time {
                "reading"
            } else {
                "awaiting_unseal"
            }
            .into(),
            candidates: vec![],
            ticket: String::new(),
            fields: match &action {
                Action::Fields { fields, .. } => fields.clone(),
                _ => Vec::new(),
            },
            generated: None,
            selected: None,
            started: Instant::now(),
            context_deadline: None,
            generation,
            limits: match &action {
                Action::Fields { limits, .. } => *limits,
                _ => None,
            },
            save_username: match action {
                Action::Save { username, .. } => Some(username),
                Action::Fields { registration, .. } => registration,
                _ => None,
            },
            one_time,
            image: Zeroizing::new(Vec::new()),
            image_size: 0,
            scanned: None,
            passkey,
            passkey_proof: None,
        })
    }
    fn add_image(&mut self, size: usize, data: &[u8]) -> VaultResult<()> {
        if (self.image_size != 0 && self.image_size != size) || self.image.len() + data.len() > size
        {
            return Err(invalid());
        }
        if self.image_size == 0 {
            self.image_size = size;
            self.image = Zeroizing::new(Vec::with_capacity(size));
        }
        self.image.extend_from_slice(data);
        if self.image.len() == size {
            self.phase = "decoding".into();
        }
        Ok(())
    }

    fn confirm(&mut self, nonce: String, confirmation: Signed) -> VaultResult<WorkerAction> {
        if self.phase != "awaiting_context" || self.ticket != nonce {
            return Err(invalid());
        }
        let action = if let Some((approval, proof)) = self.passkey_proof.take() {
            WorkerAction::FinishPasskey {
                approval,
                proof,
                confirmation,
            }
        } else if let Some((password, save)) = &self.generated {
            WorkerAction::ConfirmGeneration {
                save: save
                    .then(|| WireSecret::new(password.expose().to_vec()).map(Arc::new))
                    .transpose()?,
                ticket: nonce,
                confirmation,
            }
        } else {
            let candidate = self.selected.take().ok_or_else(invalid)?;
            WorkerAction::Release {
                ticket: nonce,
                candidate,
                confirmation,
            }
        };
        self.phase = "releasing".into();
        Ok(action)
    }

    fn release_generated(&mut self) -> Response {
        let Some((password, save)) = self.generated.take() else {
            return Response::finished("expired");
        };
        Response::Fields {
            saved: (self.save_username.is_some() && self.candidates.is_empty()).then_some(save),
            values: vec![(Field::NewPassword, password)],
        }
    }
}
/// A changed item or too many matches is not a pairing problem: the profile
/// stays paired and can try again.
fn failure_reason(action: &WorkerAction, failure: WorkerFailure, passkey: bool) -> &'static str {
    match (action, failure) {
        (WorkerAction::ConfirmGeneration { save: Some(_), .. }, _) => "generation_save_failed",
        (WorkerAction::Save { .. } | WorkerAction::SaveOneTime { .. }, _) => "save_failed",
        _ if passkey => "passkey_failed",
        (_, WorkerFailure::Changed) => "changed",
        (_, WorkerFailure::TooLarge) => "too_large",
        (_, WorkerFailure::Rejected) => "vault_rejected",
    }
}
struct Session {
    key: Option<String>,
    sequence: u32,
    touched: Instant,
    flow: Option<Flow>,
    result: Option<Response>,
}
impl Session {
    fn poll(&mut self) -> Response {
        if let Some(result) = self.result.take() {
            return result;
        }
        match &self.flow {
            Some(f) if f.phase == "awaiting_context" => Response::Context {
                nonce: f.ticket.clone(),
            },
            Some(f) => Response::state(&f.phase),
            None => Response::finished("idle"),
        }
    }
}
#[derive(Default)]
pub struct Hub {
    sessions: HashMap<String, Session>,
    pub paired: HashSet<String>,
    /// Signed, self-reported display metadata; never an authorization decision.
    pub browsers: HashMap<String, super::discovery::Browser>,
    work: Vec<Work>,
    open_desktop: bool,
    unsealed: bool,
    generation: u64,
}
impl Hub {
    /// Forget prompt eligibility and cancel every pending operation for a profile.
    /// Call only after the worker has persisted revocation.
    pub fn revoked(&mut self, key: &str) {
        self.paired.remove(key);
        for session in self.sessions.values_mut() {
            if session.key.as_deref() == Some(key) {
                session.flow = None;
                session.result = Some(Response::finished("revoked"));
            }
        }
    }
    #[must_use]
    pub fn shared() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self::default()))
    }
    pub fn take_open_desktop(&mut self) -> bool {
        std::mem::take(&mut self.open_desktop)
    }

    pub fn handle(&mut self, request: Request) -> Response {
        self.expire();
        match request {
            Request::Hello { version } => {
                if version != VERSION {
                    return Response::finished("incompatible_version");
                }
                if self.sessions.len() >= 16 {
                    return Response::finished("busy");
                }
                let Ok(session) = random_id() else {
                    return Response::finished("unavailable");
                };
                self.sessions.insert(
                    session.clone(),
                    Session {
                        key: None,
                        sequence: 0,
                        touched: Instant::now(),
                        flow: None,
                        result: None,
                    },
                );
                Response::Hello {
                    version: VERSION,
                    session,
                }
            }
            Request::Signed { message } => self
                .signed(message)
                .unwrap_or_else(|_| Response::finished("unauthorized")),
        }
    }
    fn signed(&mut self, message: Signed) -> VaultResult<Response> {
        let command = message.verify()?;
        let session = self
            .sessions
            .get_mut(&command.session)
            .ok_or_else(invalid)?;
        if command.sequence <= session.sequence
            || session.key.as_ref().is_some_and(|k| k != &message.key)
        {
            return Err(invalid());
        }
        session.key = Some(message.key.clone());
        session.sequence = command.sequence;
        session.touched = Instant::now();
        if let Some(browser) = command.browser
            && (self.paired.contains(&message.key) || matches!(command.action, Action::Pair))
            && (self.browsers.len() < 128 || self.browsers.contains_key(&message.key))
        {
            self.browsers.insert(message.key.clone(), browser);
        }
        match command.action {
            Action::Cancel => {
                session.flow = None;
                session.result = None;
                Ok(Response::finished("cancelled"))
            }
            Action::Poll => Ok(session.poll()),
            Action::Image { size, data } => {
                let f = session
                    .flow
                    .as_mut()
                    .filter(|f| f.phase == "reading")
                    .ok_or_else(invalid)?;
                match f.add_image(size as usize, data.expose()) {
                    Ok(()) => Ok(Response::state(&f.phase)),
                    Err(error) => {
                        session.flow = None;
                        Err(error)
                    }
                }
            }
            Action::Confirm { nonce } => {
                if !self.unsealed {
                    return Err(invalid());
                }
                let f = session.flow.as_mut().ok_or_else(invalid)?;
                let action = f.confirm(nonce, message)?;
                self.work.push(Work {
                    session: command.session,
                    generation: f.generation,
                    action,
                });
                Ok(Response::state("releasing"))
            }
            action => {
                if session.flow.is_some() {
                    return Ok(Response::finished("busy"));
                }
                if !matches!(action, Action::Pair) && !self.paired.contains(&message.key) {
                    return Ok(Response::finished("pair_required"));
                }
                if self.sessions.values().any(|s| s.flow.is_some()) {
                    return Ok(Response::finished("busy"));
                }
                if matches!(action, Action::OpenDesktop) {
                    self.open_desktop = true;
                    return Ok(Response::finished("done"));
                }
                self.generation += 1;
                let flow = Flow::new(message, action, self.generation)?;
                let session = self
                    .sessions
                    .get_mut(&command.session)
                    .ok_or_else(invalid)?;
                session.result = None;
                session.flow = Some(flow);
                self.advance();
                let session = self.sessions.get(&command.session).ok_or_else(invalid)?;
                Ok(Response::state(
                    &session.flow.as_ref().ok_or_else(invalid)?.phase,
                ))
            }
        }
    }
    fn expire(&mut self) {
        for session in self.sessions.values_mut() {
            let flow_expired = session.flow.as_ref().is_some_and(|f| {
                f.started.elapsed() > Duration::from_mins(5)
                    || session.touched.elapsed() > Duration::from_secs(30)
                    || f.context_deadline
                        .is_some_and(|deadline| Instant::now() >= deadline)
            });
            let fill_expired = matches!(
                session.result,
                Some(Response::Fill { .. } | Response::Fields { .. } | Response::Passkey { .. })
            ) && session.touched.elapsed() > Duration::from_secs(8);
            if flow_expired || fill_expired {
                session.flow = None;
                session.result = Some(Response::finished("expired"));
            }
        }
        self.sessions
            .retain(|_, s| s.touched.elapsed() < Duration::from_mins(10));
    }
    pub fn snapshot(&mut self, unsealed: bool) {
        self.expire();
        if self.unsealed && !unsealed {
            for s in self.sessions.values_mut() {
                s.flow = None;
                s.result = Some(Response::finished("sealed"));
            }
            self.work.clear();
        }
        self.unsealed = unsealed;
        self.advance();
    }
    fn advance(&mut self) {
        if !self.unsealed {
            return;
        }
        for (id, s) in &mut self.sessions {
            if let Some(f) = &mut s.flow
                && f.phase == "awaiting_unseal"
            {
                match f.signed.verify().map(|c| c.action) {
                    Ok(
                        Action::Detect { .. }
                        | Action::Fields { .. }
                        | Action::Save { .. }
                        | Action::OneTime { .. }
                        | Action::Passkey { .. },
                    ) => {
                        f.phase = "matching".into();
                        self.work.push(Work {
                            session: id.clone(),
                            generation: f.generation,
                            action: WorkerAction::Lookup {
                                request: f.signed.clone(),
                            },
                        });
                    }
                    _ => f.phase = "awaiting_approval".into(),
                }
            }
        }
    }
    pub fn prompt(&mut self) -> Option<Prompt> {
        self.expire();
        self.sessions.iter().find_map(|(id, s)| {
            s.flow.as_ref().map(|f| Prompt {
                session: id.clone(),
                generation: f.generation,
                site: f.site.clone(),
                key: f.signed.key.clone(),
                state: f.phase.clone(),
                candidates: f.candidates.clone(),
                fields: f.fields.clone(),
                browser: self.browsers.get(&f.signed.key).map(|b| b.name()),
                save_username: f.save_username.clone(),
                limits: f.limits,
                one_time: f.one_time,
                code: f.scanned.as_ref().and_then(OneTimePassword::label),
                passkey: f.passkey.clone(),
            })
        })
    }
    pub fn take_image(&mut self) -> Option<(String, u64, Zeroizing<Vec<u8>>)> {
        self.expire();
        self.sessions.iter_mut().find_map(|(id, s)| {
            let f = s
                .flow
                .as_mut()
                .filter(|f| f.phase == "decoding" && !f.image.is_empty())?;
            Some((id.clone(), f.generation, std::mem::take(&mut f.image)))
        })
    }
    pub fn scanned(&mut self, id: &str, generation: u64, one_time: Option<OneTimePassword>) {
        let Some(s) = self.sessions.get_mut(id) else {
            return;
        };
        let Some(f) = s
            .flow
            .as_mut()
            .filter(|f| f.generation == generation && f.phase == "decoding")
        else {
            return;
        };
        if let Some(one_time) = one_time {
            f.scanned = Some(one_time);
            f.phase = "awaiting_unseal".into();
            self.advance();
        } else {
            s.flow = None;
            s.result = Some(Response::finished("no_code"));
        }
    }
    pub fn deny(&mut self, id: &str) {
        if let Some(s) = self.sessions.get_mut(id) {
            s.flow = None;
            s.result = Some(Response::finished("denied"));
        }
    }
    /// Wait for the original document before committing. Only send the preview
    /// to the worker if Desktop explicitly approved creating a login.
    pub fn use_generated(&mut self, id: &str, generation: u64, password: &str, save: bool) {
        self.expire();
        let Some(f) = self.sessions.get_mut(id).and_then(|s| s.flow.as_mut()) else {
            return;
        };
        if !self.unsealed
            || f.phase != "awaiting_approval"
            || f.generation != generation
            || f.fields != [Field::NewPassword]
            || (save && (f.save_username.is_none() || !f.candidates.is_empty()))
            || password.is_empty()
            || password.len() > 4096
            || f.limits.is_some_and(|[min, max]| {
                !(usize::from(min)..=usize::from(max)).contains(&password.encode_utf16().count())
            })
        {
            return;
        }
        let Ok(secret) = WireSecret::new(password.as_bytes().to_vec()) else {
            return;
        };
        f.generated = Some((secret, save));
        f.phase = "awaiting_context".into();
        f.context_deadline = Some(Instant::now() + Duration::from_secs(5));
    }

    pub fn use_native_passkey(&mut self, id: &str, generation: u64) -> bool {
        self.expire();
        if let Some(session) = self.sessions.get_mut(id)
            && session.flow.as_ref().is_some_and(|flow| {
                flow.generation == generation
                    && flow.passkey.is_some()
                    && matches!(
                        flow.phase.as_str(),
                        "awaiting_unseal" | "matching" | "awaiting_approval"
                    )
            })
        {
            session.flow = None;
            session.result = Some(Response::finished("use_native"));
            return true;
        }
        false
    }

    pub fn begin_passkey_verification(
        &mut self,
        id: &str,
        generation: u64,
        index: Option<usize>,
        allow_p384: bool,
    ) -> Option<PasskeyApproval> {
        self.expire();
        let flow = self.sessions.get_mut(id)?.flow.as_mut()?;
        if !self.unsealed || flow.generation != generation || flow.phase != "awaiting_approval" {
            return None;
        }
        let passkey = flow.passkey.as_ref()?;
        let credential_id = if passkey.registration_account.is_some() {
            if index.is_some() || passkey.p384_required != allow_p384 {
                return None;
            }
            None
        } else {
            if allow_p384 {
                return None;
            }
            Some(passkey.accounts.get(index?)?.credential_id)
        };
        flow.phase = "verifying_passkey".into();
        Some(PasskeyApproval {
            ticket: flow.ticket.clone(),
            credential_id,
            allow_p384,
        })
    }

    pub fn complete_passkey_verification(
        &mut self,
        id: &str,
        generation: u64,
        approval: PasskeyApproval,
        proof: Option<Vec<u8>>,
    ) {
        self.expire();
        let Some(flow) = self
            .sessions
            .get_mut(id)
            .and_then(|session| session.flow.as_mut())
            .filter(|flow| {
                flow.generation == generation
                    && flow.phase == "verifying_passkey"
                    && flow.ticket == approval.ticket
            })
        else {
            return;
        };
        if !self.unsealed {
            return;
        }
        if let Some(proof) = proof {
            flow.passkey_proof = Some((approval, proof));
            flow.phase = "awaiting_context".into();
            flow.context_deadline = Some(Instant::now() + Duration::from_secs(5));
        } else {
            flow.phase = "awaiting_approval".into();
        }
    }
    pub fn approve(&mut self, id: &str, generation: u64, index: Option<usize>) {
        let Some(s) = self.sessions.get_mut(id) else {
            return;
        };
        let Some(f) = s.flow.as_mut() else { return };
        if !self.unsealed || f.phase != "awaiting_approval" || f.generation != generation {
            return;
        }
        let Ok(c) = f.signed.verify() else { return };
        match c.action {
            Action::Pair | Action::Revoke => {
                let action = if matches!(c.action, Action::Pair) {
                    WorkerAction::Pair {
                        key: f.signed.key.clone(),
                    }
                } else {
                    WorkerAction::Revoke {
                        key: f.signed.key.clone(),
                    }
                };
                self.work.push(Work {
                    session: id.into(),
                    generation: f.generation,
                    action,
                });
                f.phase = "saving".into();
            }
            Action::Detect { .. } | Action::Fields { .. } => {
                if f.fields == [Field::NewPassword] {
                    return;
                }
                if let Some(candidate) = index.and_then(|i| f.candidates.get(i)).cloned() {
                    f.selected = Some(candidate);
                    f.phase = "awaiting_context".into();
                    f.context_deadline = Some(Instant::now() + Duration::from_secs(5));
                }
            }
            Action::Save { .. } | Action::OneTime { .. } => {
                let candidate = match index {
                    Some(index) => {
                        let Some(candidate) = f.candidates.get(index) else {
                            return;
                        };
                        Some(candidate.clone())
                    }
                    None => None,
                };
                let (ticket, request) = (f.ticket.clone(), f.signed.clone());
                let action = if f.one_time {
                    let Some(one_time) = f.scanned.take() else {
                        return;
                    };
                    WorkerAction::SaveOneTime {
                        ticket,
                        candidate,
                        request,
                        one_time,
                    }
                } else {
                    WorkerAction::Save {
                        ticket,
                        candidate,
                        request,
                    }
                };
                self.work.push(Work {
                    session: id.into(),
                    generation: f.generation,
                    action,
                });
                f.phase = "saving".into();
            }
            _ => {}
        }
    }
    pub fn take_work(&mut self) -> Vec<Work> {
        self.expire();
        std::mem::take(&mut self.work)
            .into_iter()
            .filter(|work| {
                let Some(flow) = self
                    .sessions
                    .get_mut(&work.session)
                    .and_then(|s| s.flow.as_mut())
                    .filter(|f| f.generation == work.generation)
                else {
                    return false;
                };
                // The signed page confirmation must be fresh at dispatch.
                // Expiring it during a vault write can discard a committed
                // login or registration. The extension rechecks the page on
                // delivery.
                flow.context_deadline = None;
                true
            })
            .collect()
    }
    pub fn complete(&mut self, work: &Work, result: Result<WorkerReply, WorkerFailure>) {
        self.expire();
        let Some(s) = self.sessions.get_mut(&work.session) else {
            return;
        };
        let Some(f) = s.flow.as_mut().filter(|f| f.generation == work.generation) else {
            return;
        };
        if !self.unsealed {
            s.flow = None;
            return;
        }
        let releasing =
            f.phase == "releasing" && matches!(work.action, WorkerAction::Release { .. });
        match result {
            Ok(WorkerReply::PasskeyReview { ticket, accounts }) => {
                if let Some(passkey) = f.passkey.as_mut() {
                    passkey.accounts = accounts;
                    f.ticket = ticket;
                    f.phase = "awaiting_approval".into();
                }
            }
            Ok(WorkerReply::Passkey { credential }) => {
                s.flow = None;
                s.result = Some(Response::Passkey { credential });
            }
            Ok(
                reply @ (WorkerReply::AlreadySaved
                | WorkerReply::UseNative
                | WorkerReply::PasskeyExcluded),
            ) => {
                s.flow = None;
                s.result = Some(Response::finished(match reply {
                    WorkerReply::UseNative => "use_native",
                    WorkerReply::PasskeyExcluded => "passkey_excluded",
                    _ => "already_saved",
                }));
            }
            Ok(WorkerReply::Candidates { ticket, candidates })
                if !candidates.is_empty()
                    || f.save_username.is_some()
                    || f.one_time
                    || f.fields == [Field::NewPassword] =>
            {
                f.ticket = ticket;
                f.candidates = candidates;
                f.phase = "awaiting_approval".into();
            }
            Ok(WorkerReply::Candidates { .. }) => {
                s.flow = None;
                s.result = Some(Response::finished("no_match"));
            }
            Ok(WorkerReply::Fields { values }) => {
                let valid = releasing
                    && !f.fields.is_empty()
                    && values.iter().map(|(field, _)| field).eq(&f.fields);
                s.flow = None;
                s.result = Some(if valid {
                    Response::Fields {
                        values,
                        saved: None,
                    }
                } else {
                    Response::finished("changed")
                });
            }
            Ok(WorkerReply::Fill { username, password }) => {
                let valid = releasing && f.fields.is_empty();
                s.flow = None;
                s.result = Some(if valid {
                    Response::Fill { username, password }
                } else {
                    Response::finished("changed")
                });
            }
            Ok(WorkerReply::Done)
                if f.phase == "releasing"
                    && matches!(work.action, WorkerAction::ConfirmGeneration { .. }) =>
            {
                s.result = Some(f.release_generated());
                s.flow = None;
            }
            Ok(WorkerReply::Done) => {
                if let WorkerAction::Pair { key } = &work.action {
                    self.paired.insert(key.clone());
                } else if let WorkerAction::Revoke { key } = &work.action {
                    self.paired.remove(key);
                }
                s.flow = None;
                s.result = Some(Response::finished("done"));
            }
            Err(failure) => {
                let passkey = f.passkey.is_some();
                s.flow = None;
                s.result = Some(Response::finished(failure_reason(
                    &work.action,
                    failure,
                    passkey,
                )));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{WireSecret, browser::Command};
    use ed25519_dalek::{Signer, SigningKey};
    #[test]
    fn lookup_cannot_return_credentials_in_place_of_an_approval() {
        let mut hub = Hub::default();
        let id = session(&mut hub);
        hub.paired
            .insert(hex::encode(key().verifying_key().as_bytes()));
        hub.snapshot(true);
        send(
            &mut hub,
            &id,
            1,
            Action::Fields {
                origin: "https://example.com".into(),
                document: "verification".into(),
                fields: vec![Field::OneTimeCode],
                registration: None,
                limits: None,
            },
        );
        let lookup = hub.take_work().pop().unwrap();
        hub.complete(
            &lookup,
            Ok(WorkerReply::Fill {
                username: WireSecret::new(b"alex".to_vec()).unwrap(),
                password: WireSecret::new(b"demo".to_vec()).unwrap(),
            }),
        );
        assert!(matches!(send(&mut hub, &id, 2, Action::Poll),
            Response::Finished {reason} if reason=="changed"));
    }

    #[test]
    fn generating_requires_review_live_context_and_worker_confirmation() {
        for outcome in [None, Some(false), Some(true)] {
            check_generation(outcome);
        }
    }
    fn check_generation(outcome: Option<bool>) {
        let mut hub = Hub::default();
        let id = session(&mut hub);
        hub.paired
            .insert(hex::encode(key().verifying_key().as_bytes()));
        hub.snapshot(true);
        send(
            &mut hub,
            &id,
            1,
            Action::Fields {
                origin: "https://example.com".into(),
                document: "registration".into(),
                fields: vec![Field::NewPassword],
                registration: outcome.map(|_| "alice".into()),
                limits: Some([8, 10]),
            },
        );
        let lookup = hub.take_work().pop().unwrap();
        let ticket = "b".repeat(64);
        hub.complete(
            &lookup,
            Ok(WorkerReply::Candidates {
                ticket: ticket.clone(),
                candidates: Vec::new(),
            }),
        );
        let prompt = hub.prompt().unwrap();
        hub.approve(&id, prompt.generation, None);
        assert_eq!(prompt.limits, Some([8, 10]));
        hub.use_generated(&id, prompt.generation + 1, "stale-demo", false);
        hub.use_generated(&id, prompt.generation, "short", false);
        hub.use_generated(
            &id,
            prompt.generation,
            "longer-than-ten",
            outcome.unwrap_or(false),
        );
        if outcome.is_none() {
            hub.use_generated(&id, prompt.generation, "no-save!", true);
        }
        assert_eq!(hub.prompt().unwrap().state, "awaiting_approval");
        hub.use_generated(
            &id,
            prompt.generation,
            "demo-only",
            outcome.unwrap_or(false),
        );
        assert!(!format!("{:?}", hub.prompt()).contains("demo-only"));
        assert!(matches!(
            send(&mut hub, &id, 2, Action::Poll),
            Response::Context { .. }
        ));
        send(&mut hub, &id, 3, Action::Confirm { nonce: ticket });
        let work = hub.take_work().pop().unwrap();
        // The vault may take longer than the page had to answer.
        let flow = hub.sessions.get(&id).unwrap().flow.as_ref().unwrap();
        assert!(flow.context_deadline.is_none());
        let WorkerAction::ConfirmGeneration { save, .. } = &work.action else {
            panic!("expected generation confirmation");
        };
        assert_eq!(save.is_some(), outcome == Some(true));
        if let Some(password) = save {
            assert_eq!(password.expose(), b"demo-only");
        }
        assert!(matches!(
            send(&mut hub, &id, 4, Action::Poll),
            Response::State { .. }
        ));
        hub.complete(&work, Ok(WorkerReply::Done));
        let Response::Fields { values, saved } = send(&mut hub, &id, 5, Action::Poll) else {
            panic!("missing value")
        };
        assert_eq!(saved, outcome);
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].0, Field::NewPassword);
        assert_eq!(values[0].1.expose(), b"demo-only");
        assert!(matches!(
            send(&mut hub, &id, 6, Action::Poll),
            Response::Finished { .. }
        ));
    }

    #[test]
    fn opening_desktop_is_limited_to_paired_profiles_and_does_not_unseal() {
        let mut hub = Hub::default();
        let id = session(&mut hub);
        send(&mut hub, &id, 1, Action::OpenDesktop);
        assert!(!hub.take_open_desktop());
        hub.paired
            .insert(hex::encode(key().verifying_key().as_bytes()));
        send(&mut hub, &id, 2, Action::OpenDesktop);
        assert!(hub.take_open_desktop());
        assert!(!hub.take_open_desktop());
        assert!(!hub.unsealed);
        assert!(hub.take_work().is_empty());
    }
    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }
    fn signed(session: &str, sequence: u32, action: Action) -> Signed {
        let key = key();
        let payload = serde_json::to_string(&Command {
            browser: None,
            version: 1,
            session: session.into(),
            sequence,
            action,
        })
        .unwrap();
        Signed {
            key: hex::encode(key.verifying_key().as_bytes()),
            signature: hex::encode(key.sign(payload.as_bytes()).to_bytes()),
            payload,
        }
    }
    fn session(h: &mut Hub) -> String {
        match h.handle(Request::Hello { version: 1 }) {
            Response::Hello { session, .. } => session,
            _ => panic!("hello"),
        }
    }
    #[test]
    fn browser_label_is_signed_metadata_and_does_not_grant_pairing() {
        let mut h = Hub::default();
        let s = session(&mut h);
        let key = key();
        let public = hex::encode(key.verifying_key().as_bytes());
        let mut message = signed(&s, 1, Action::Pair);
        let mut command: super::super::Command = serde_json::from_str(&message.payload).unwrap();
        command.browser = Some(super::super::discovery::Browser::Firefox);
        message.payload = serde_json::to_string(&command).unwrap();
        h.handle(Request::Signed {
            message: message.clone(),
        });
        assert!(h.browsers.is_empty());
        message.signature = hex::encode(key.sign(message.payload.as_bytes()).to_bytes());
        h.handle(Request::Signed { message });
        assert_eq!(
            h.browsers.get(&public),
            Some(&super::super::discovery::Browser::Firefox)
        );
        assert!(h.paired.is_empty());
        h.snapshot(true);
        let generation = h.prompt().unwrap().generation;
        h.approve(&s, generation, None);
        let work = h.take_work().pop().unwrap();
        h.complete(&work, Ok(WorkerReply::Done));
        assert!(h.paired.contains(&public));
        h.revoked(&public);
        assert!(!h.paired.contains(&public));
    }
    #[test]
    fn browser_save_waits_for_review_and_cancel_discards_queued_write() {
        let mut h = Hub::default();
        let s = session(&mut h);
        h.paired
            .insert(hex::encode(key().verifying_key().as_bytes()));
        send(
            &mut h,
            &s,
            1,
            Action::Save {
                origin: "https://example.com".into(),
                document: "doc".into(),
                username: "alice".into(),
                password: WireSecret::new(b"password".to_vec()).unwrap(),
            },
        );
        assert_eq!(h.prompt().unwrap().save_username.as_deref(), Some("alice"));
        assert!(h.take_work().is_empty());
        h.snapshot(true);
        let lookup = h.take_work().pop().unwrap();
        assert!(matches!(lookup.action, WorkerAction::Lookup { .. }));
        h.complete(
            &lookup,
            Ok(WorkerReply::Candidates {
                ticket: "t".repeat(64),
                candidates: vec![],
            }),
        );
        assert_eq!(h.prompt().unwrap().state, "awaiting_approval");
        assert!(h.take_work().is_empty());
        let generation = h.prompt().unwrap().generation;
        h.approve(&s, generation, None);
        send(&mut h, &s, 2, Action::Cancel);
        assert!(h.take_work().is_empty());
    }
    fn send(h: &mut Hub, s: &str, n: u32, a: Action) -> Response {
        h.handle(Request::Signed {
            message: signed(s, n, a),
        })
    }
    fn pending_p384_approval() -> (Hub, String, u64, PasskeyApproval) {
        use super::super::passkey::PasskeyRequest;

        let mut hub = Hub::default();
        let session = session(&mut hub);
        hub.paired
            .insert(hex::encode(key().verifying_key().as_bytes()));
        hub.snapshot(true);
        send(
            &mut hub,
            &session,
            1,
            Action::Passkey {
                origin: "https://login.example.com:8443".into(),
                document: "document".into(),
                request: PasskeyRequest {
                    rp_id: "example.com".into(),
                    challenge: "A".repeat(43),
                    ceremony: Ceremony::Create {
                        user_handle: "AQ".into(),
                        account: "alice".into(),
                        algorithms: vec![-7, -51, -35],
                        exclude: vec![],
                    },
                },
            },
        );
        let lookup = hub.take_work().pop().unwrap();
        let ticket = "a".repeat(64);
        hub.complete(
            &lookup,
            Ok(WorkerReply::PasskeyReview {
                ticket: ticket.clone(),
                accounts: vec![],
            }),
        );
        let prompt = hub.prompt().unwrap();
        assert_eq!(prompt.site, "https://login.example.com:8443");
        assert_eq!(prompt.passkey.unwrap().rp_id, "example.com");
        let generation = prompt.generation;
        hub.approve(&session, generation, None);
        assert!(
            hub.begin_passkey_verification(&session, generation, None, false)
                .is_none()
        );
        let approval = hub
            .begin_passkey_verification(&session, generation, None, true)
            .unwrap();
        assert_eq!(approval.ticket, ticket);
        assert!(hub.take_work().is_empty());
        (hub, session, generation, approval)
    }

    #[test]
    fn p384_approval_cannot_complete_after_browser_cancellation() {
        let (mut hub, session, generation, approval) = pending_p384_approval();
        let ticket = approval.ticket.clone();
        send(&mut hub, &session, 2, Action::Cancel);
        hub.complete_passkey_verification(&session, generation, approval, Some(vec![1]));
        assert!(
            matches!(send(&mut hub, &session, 3, Action::Confirm { nonce: ticket }),Response::Finished { reason } if reason == "unauthorized")
        );
        assert!(hub.take_work().is_empty());
        assert!(hub.prompt().is_none());
    }

    #[test]
    fn passkey_context_must_still_be_fresh_at_dispatch() {
        let (mut hub, session, generation, approval) = pending_p384_approval();
        let nonce = approval.ticket.clone();
        hub.complete_passkey_verification(&session, generation, approval, Some(vec![1]));
        send(&mut hub, &session, 2, Action::Confirm { nonce });
        let flow = hub
            .sessions
            .get_mut(&session)
            .unwrap()
            .flow
            .as_mut()
            .unwrap();
        assert!(flow.context_deadline.is_some());
        flow.context_deadline = Some(Instant::now());
        assert!(hub.take_work().is_empty());
        assert!(matches!(
            send(&mut hub, &session, 3, Action::Poll),
            Response::Finished { reason } if reason == "expired"
        ));
    }

    #[test]
    fn dispatched_passkey_survives_context_timeout_but_not_cancellation() {
        for cancel in [false, true] {
            let (mut hub, session, generation, approval) = pending_p384_approval();
            let nonce = approval.ticket.clone();
            hub.complete_passkey_verification(&session, generation, approval, Some(vec![1]));
            send(&mut hub, &session, 2, Action::Confirm { nonce });
            let work = hub.take_work().pop().unwrap();
            assert!(matches!(work.action, WorkerAction::FinishPasskey { .. }));
            let flow = hub.sessions[&session].flow.as_ref().unwrap();
            assert!(flow.context_deadline.is_none());
            if cancel {
                send(&mut hub, &session, 3, Action::Cancel);
            }
            hub.complete(&work, Ok(WorkerReply::PasskeyExcluded));
            let expected = if cancel { "idle" } else { "passkey_excluded" };
            assert!(matches!(
                send(&mut hub, &session, 4, Action::Poll),
                Response::Finished { reason } if reason == expected
            ));
        }
    }

    #[test]
    fn a_login_changed_before_release_is_not_a_pairing_failure() {
        for (failure, reason) in [
            (WorkerFailure::Changed, "changed"),
            (WorkerFailure::TooLarge, "too_large"),
            (WorkerFailure::Rejected, "vault_rejected"),
        ] {
            let mut h = Hub::default();
            let s = session(&mut h);
            h.paired
                .insert(hex::encode(key().verifying_key().as_bytes()));
            send(
                &mut h,
                &s,
                1,
                Action::Detect {
                    origin: "https://example.com".into(),
                    document: "doc".into(),
                },
            );
            h.snapshot(true);
            let lookup = h.take_work().pop().unwrap();
            let ticket = "t".repeat(64);
            h.complete(
                &lookup,
                Ok(WorkerReply::Candidates {
                    ticket: ticket.clone(),
                    candidates: vec![Candidate {
                        id: "login".into(),
                        title: "Example".into(),
                        username: "alice".into(),
                        digest: "d".repeat(64),
                        one_time: false,
                    }],
                }),
            );
            let generation = h.prompt().unwrap().generation;
            h.approve(&s, generation, Some(0));
            send(&mut h, &s, 2, Action::Confirm { nonce: ticket });
            let release = h.take_work().pop().unwrap();
            assert!(matches!(release.action, WorkerAction::Release { .. }));
            h.complete(&release, Err(failure));
            assert!(
                matches!(send(&mut h,&s,3,Action::Poll),Response::Finished{reason: r} if r==reason)
            );
            assert!(
                h.paired
                    .contains(&hex::encode(key().verifying_key().as_bytes()))
            );
        }
    }
    fn image(size: u32, data: &[u8]) -> Action {
        Action::Image {
            size,
            data: WireSecret::new(data.to_vec()).unwrap(),
        }
    }
    fn state(response: &Response) -> &str {
        match response {
            Response::State { state } => state,
            Response::Finished { reason } => reason,
            _ => "",
        }
    }
    #[test]
    fn one_time_passwords_are_read_from_the_tab_picture_before_anything_is_asked() {
        let mut h = Hub::default();
        let s = session(&mut h);
        h.paired
            .insert(hex::encode(key().verifying_key().as_bytes()));
        let one_time = |origin: &str| Action::OneTime {
            origin: origin.into(),
        };
        assert_eq!(state(&send(&mut h, &s, 1, image(4, b"ab"))), "unauthorized");
        assert_eq!(
            state(&send(&mut h, &s, 2, one_time("http://example.com"))),
            "unauthorized"
        );
        assert_eq!(
            state(&send(&mut h, &s, 3, one_time("https://example.com"))),
            "reading"
        );
        h.snapshot(true);
        assert!(h.take_work().is_empty() && h.take_image().is_none());
        assert_eq!(state(&send(&mut h, &s, 4, image(4, b"ab"))), "reading");
        assert_eq!(state(&send(&mut h, &s, 5, image(5, b"cd"))), "unauthorized");
        assert!(h.prompt().is_none());
        send(&mut h, &s, 6, one_time("https://example.com"));
        assert_eq!(state(&send(&mut h, &s, 7, image(4, b"ab"))), "reading");
        assert_eq!(state(&send(&mut h, &s, 8, image(4, b"cd"))), "decoding");
        let (id, generation, picture) = h.take_image().unwrap();
        assert_eq!(
            (id.as_str(), picture.as_slice()),
            (s.as_str(), &b"abcd"[..])
        );
        assert!(h.take_image().is_none());
        assert!(
            h.prompt()
                .is_some_and(|p| p.one_time && p.state == "decoding")
        );
        h.scanned(&s, generation + 1, None);
        h.scanned(&s, generation, None);
        assert_eq!(state(&send(&mut h, &s, 9, Action::Poll)), "no_code");
        send(&mut h, &s, 10, one_time("https://example.com"));
        send(&mut h, &s, 11, image(1, b"x"));
        let (_, generation, _) = h.take_image().unwrap();
        h.scanned(
            &s,
            generation,
            Some(OneTimePassword {
                link: "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP".into(),
                issuer: Some("Example".into()),
                account: Some("alice".into()),
            }),
        );
        h.snapshot(true);
        let lookup = h.take_work().pop().unwrap();
        assert!(matches!(lookup.action, WorkerAction::Lookup { .. }));
        h.complete(
            &lookup,
            Ok(WorkerReply::Candidates {
                ticket: "t".repeat(64),
                candidates: vec![],
            }),
        );
        let prompt = h.prompt().unwrap();
        assert_eq!(
            (prompt.state.as_str(), prompt.code.as_deref()),
            ("awaiting_approval", Some("Example · alice"))
        );
        h.approve(&s, generation, None);
        let save = h.take_work().pop().unwrap();
        assert!(
            matches!(&save.action, WorkerAction::SaveOneTime { candidate: None, one_time, .. } if one_time.link.ends_with("JBSWY3DPEHPK3PXP"))
        );
        h.complete(&save, Ok(WorkerReply::Done));
        assert_eq!(state(&send(&mut h, &s, 12, Action::Poll)), "done");
        let too_big = u32::try_from(super::super::MAX_IMAGE).unwrap() + 1;
        for (sequence, invalid) in [
            (13, image(0, b"a")),
            (14, image(1, b"ab")),
            (15, image(too_big, b"a")),
        ] {
            assert_eq!(state(&send(&mut h, &s, sequence, invalid)), "unauthorized");
        }
    }
    #[test]
    fn an_unsealed_vault_starts_looking_for_logins_at_once() {
        let mut h = Hub::default();
        let s = session(&mut h);
        h.paired
            .insert(hex::encode(key().verifying_key().as_bytes()));
        h.snapshot(true);
        let detect = Action::Detect {
            origin: "https://example.com".into(),
            document: "doc".into(),
        };
        assert_eq!(state(&send(&mut h, &s, 1, detect)), "matching");
        assert!(matches!(
            h.take_work().pop().unwrap().action,
            WorkerAction::Lookup { .. }
        ));
    }
    #[test]
    fn a_stray_picture_never_ends_another_request() {
        let mut h = Hub::default();
        let s = session(&mut h);
        h.paired
            .insert(hex::encode(key().verifying_key().as_bytes()));
        let detect = Action::Detect {
            origin: "https://example.com".into(),
            document: "doc".into(),
        };
        assert_eq!(state(&send(&mut h, &s, 1, detect)), "awaiting_unseal");
        assert_eq!(state(&send(&mut h, &s, 2, image(4, b"ab"))), "unauthorized");
        assert_eq!(state(&send(&mut h, &s, 3, Action::Poll)), "awaiting_unseal");
    }
    #[test]
    fn sealed_detection_prompts_without_lookup_and_resumes_after_unlock() {
        let mut h = Hub::default();
        let s = session(&mut h);
        h.paired
            .insert(hex::encode(key().verifying_key().as_bytes()));
        assert!(matches!(
            send(
                &mut h,
                &s,
                1,
                Action::Detect {
                    origin: "https://example.com".into(),
                    document: "doc".into()
                }
            ),
            Response::State { .. }
        ));
        assert_eq!(h.prompt().unwrap().state, "awaiting_unseal");
        assert!(h.take_work().is_empty());
        h.snapshot(true);
        assert_eq!(h.take_work().len(), 1);
        assert_eq!(h.prompt().unwrap().state, "matching");
        h.snapshot(false);
        assert!(h.prompt().is_none());
        assert!(
            matches!(send(&mut h,&s,2,Action::Poll),Response::Finished{reason} if reason=="sealed")
        );
    }
    #[test]
    fn replay_and_tampered_signature_fail_before_prompt() {
        let mut h = Hub::default();
        let s = session(&mut h);
        let mut msg = signed(&s, 1, Action::Pair);
        msg.payload.push(' ');
        assert!(
            matches!(h.handle(Request::Signed{message:msg}),Response::Finished{reason} if reason=="unauthorized")
        );
        send(&mut h, &s, 1, Action::Pair);
        assert!(h.prompt().is_some());
        assert!(
            matches!(send(&mut h,&s,1,Action::Cancel),Response::Finished{reason} if reason=="unauthorized")
        );
        assert!(h.prompt().is_some());
        send(&mut h, &s, 2, Action::Cancel);
        assert!(h.prompt().is_none());
    }
    #[test]
    fn stale_approval_cannot_approve_replacement_request() {
        let mut h = Hub::default();
        let s = session(&mut h);
        send(&mut h, &s, 1, Action::Pair);
        h.snapshot(true);
        let original = h.prompt().unwrap().generation;
        send(&mut h, &s, 2, Action::Cancel);
        send(&mut h, &s, 3, Action::Pair);
        h.snapshot(true);
        let replacement = h.prompt().unwrap().generation;
        assert_ne!(original, replacement);
        h.approve(&s, original, None);
        assert!(h.take_work().is_empty());
        assert_eq!(h.prompt().unwrap().state, "awaiting_approval");
        h.approve(&s, replacement, None);
        assert_eq!(h.take_work().len(), 1);
    }
    #[test]
    fn cancelled_work_cannot_publish_secrets_or_restore_pairing() {
        let mut h = Hub::default();
        let s = session(&mut h);
        send(&mut h, &s, 1, Action::Pair);
        h.snapshot(true);
        let generation = h.prompt().unwrap().generation;
        h.approve(&s, generation, None);
        let work = h.take_work().pop().unwrap();
        send(&mut h, &s, 2, Action::Cancel);
        h.complete(&work, Ok(WorkerReply::Done));
        assert!(h.paired.is_empty());
        h.complete(
            &work,
            Ok(WorkerReply::Fill {
                username: WireSecret::new(b"u".to_vec()).unwrap(),
                password: WireSecret::new(b"secret".to_vec()).unwrap(),
            }),
        );
        assert!(
            matches!(send(&mut h,&s,3,Action::Poll),Response::Finished{reason} if reason=="idle")
        );
    }
    #[test]
    fn expired_undelivered_values_are_dropped() {
        let mut h = Hub::default();
        let s = session(&mut h);
        let session = h.sessions.get_mut(&s).unwrap();
        session.touched = Instant::now().checked_sub(Duration::from_secs(9)).unwrap();
        session.result = Some(Response::Fill {
            username: WireSecret::new(b"u".to_vec()).unwrap(),
            password: WireSecret::new(b"secret".to_vec()).unwrap(),
        });
        h.expire();
        assert!(matches!(
            h.sessions[&s].result,
            Some(Response::Finished { .. })
        ));
    }

    #[test]
    fn human_consent_survives_brief_polling_gaps_but_remains_bounded() {
        let mut h = Hub::default();
        let s = session(&mut h);
        send(&mut h, &s, 1, Action::Pair);
        let pending = h.sessions.get_mut(&s).unwrap();
        pending.touched = Instant::now().checked_sub(Duration::from_secs(15)).unwrap();
        pending.flow.as_mut().unwrap().started =
            Instant::now().checked_sub(Duration::from_mins(3)).unwrap();
        assert!(h.prompt().is_some());
        h.sessions
            .get_mut(&s)
            .unwrap()
            .flow
            .as_mut()
            .unwrap()
            .started = Instant::now().checked_sub(Duration::from_mins(6)).unwrap();
        assert!(h.prompt().is_none());
        assert!(
            matches!(send(&mut h, &s, 2, Action::Poll), Response::Finished { reason } if reason == "expired")
        );
    }

    #[test]
    fn disconnected_request_expires_after_heartbeat_grace() {
        let mut h = Hub::default();
        let s = session(&mut h);
        send(&mut h, &s, 1, Action::Pair);
        h.sessions.get_mut(&s).unwrap().touched =
            Instant::now().checked_sub(Duration::from_secs(31)).unwrap();
        assert!(h.prompt().is_none());
    }
}
