//! `MemoryStore`: the repositories over one in-memory state, with the same rules as the Postgres
//! adapter (case-insensitive usernames, registration decided under the lock, the
//! last-administrator guard, cascading deletes, atomic lockout steps for accounts and for
//! usernames without one, and identity links with first-run setup).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::entities::{
    Added, Attempt, Ceremony, CeremonyPurpose, Challenge, ChallengeKey, Factors, IdentityKey,
    Lockout, MfaChallenge, NewRecord, NewUser, OpaqueEnrollment, OpaquePurpose, OpaqueRecord,
    OpaqueState, Passkey, PasskeyChallenge, Purpose, RegisterPolicy, Removal, Reservation, Session,
    SignupRequest, Subject, TotpFactor, User, UserPatch, Vault, VaultStatus, Verdict,
};
use crate::error::{AuthError, AuthResult};
use crate::ports::{
    EmailRepository, IdentityRepository, OpaqueRepository, PasskeyRepository, ReplayRepository,
    SessionRepository, SignupRepository, UserRepository, VaultRepository,
};
use crate::values::{
    Assurance, AuthMethod, ChallengeId, Email, Page, PasskeyId, Role, SessionId, SlotId, TokenHash,
    UserId, Username,
};

#[derive(Debug, Default)]
struct State {
    users: HashMap<UserId, User>,
    sessions: HashMap<SessionId, Session>,
    /// Lockout state of usernames without an account, by lowercase username.
    names: HashMap<String, Lockout>,
    /// Provider identities and the accounts they are linked to.
    identities: HashMap<IdentityKey, UserId>,
    /// Email challenges.
    challenges: HashMap<ChallengeId, Challenge>,
    /// Exchanged OpenID Connect ID tokens, by hash, with the end of their record.
    replays: HashMap<TokenHash, DateTime<Utc>>,
    /// End-to-end encryption vaults, by account.
    vaults: HashMap<UserId, Vault>,
    /// The epoch of each account's last deleted vault.
    retired: HashMap<UserId, i64>,
    /// Authenticators, by account.
    totp: HashMap<UserId, TotpFactor>,
    /// Recovery codes: account, hash, and when it was used.
    codes: Vec<(UserId, TokenHash, Option<DateTime<Utc>>)>,
    /// Second-step challenges, by hash.
    mfa_challenges: HashMap<TokenHash, MfaChallenge>,
    /// Second-step lockout state, by account.
    mfa_failures: HashMap<UserId, Lockout>,
    /// Security keys, in the order they were added.
    passkeys: Vec<Passkey>,
    /// Security key ceremonies, by account and purpose.
    ceremonies: HashMap<(UserId, CeremonyPurpose), Ceremony>,
    /// Passkey sign-in ceremonies, by token hash.
    passkey_challenges: HashMap<TokenHash, PasskeyChallenge>,
    /// OPAQUE records, by account.
    records: HashMap<UserId, OpaqueRecord>,
    /// OPAQUE states between round trips, by token hash.
    opaque_states: HashMap<TokenHash, OpaqueState>,
    /// Pending OPAQUE enrollments, by account.
    enrollments: HashMap<UserId, OpaqueEnrollment>,
    /// Requests of pending accounts for approval, by account.
    signups: HashMap<UserId, SignupRequest>,
}

impl State {
    fn user(&mut self, id: UserId) -> AuthResult<&mut User> {
        self.users.get_mut(&id).ok_or(AuthError::not_found("User"))
    }

    /// The stored lockout of `subject`, `None` when there is none.
    fn lockout(&mut self, subject: &Subject) -> Option<&mut Lockout> {
        match subject {
            Subject::User(id) => self.users.get_mut(id).map(|user| &mut user.lockout),
            Subject::Name(name) => self.names.get_mut(&name.canonical()),
        }
    }

    /// Active administrators other than `id`.
    fn other_admins(&self, id: UserId) -> u64 {
        self.users
            .values()
            .filter(|user| user.id != id && user.is_active_administrator())
            .count() as u64
    }

    /// The account whose verified email is `email`.
    fn verified(&self, email: &Email) -> Option<&User> {
        self.users
            .values()
            .find(|user| user.verified_email() == Some(email))
    }

    /// The newest open challenge of `key`.
    fn open_challenge(&mut self, key: &ChallengeKey) -> Option<&mut Challenge> {
        self.challenges
            .values_mut()
            .filter(|challenge| challenge.consumed_at.is_none() && key_matches(key, challenge))
            .max_by_key(|challenge| challenge.created_at)
    }

    fn administrators(&self) -> u64 {
        self.users
            .values()
            .filter(|user| user.is_active_administrator())
            .count() as u64
    }

    /// Adds an account without a credential, pending since its creation when `pending` is set.
    fn add(&mut self, user: NewUser, role: Role, pending: bool) -> AuthResult<User> {
        let canonical = user.username.canonical();
        if self
            .users
            .values()
            .any(|existing| existing.username.canonical() == canonical)
        {
            return Err(AuthError::UsernameTaken);
        }
        let user = User {
            id: user.id,
            username: user.username,
            display_name: user.display_name,
            role,
            disabled_at: None,
            created_at: user.created_at,
            updated_at: user.created_at,
            lockout: Lockout::default(),
            pending_since: pending.then_some(user.created_at),
            email: None,
            email_verified_at: None,
        };
        self.users.insert(user.id, user.clone());
        Ok(user)
    }
}

/// Implements `UserRepository` and `SessionRepository` over one shared state, the way the
/// Postgres adapter shares one database. One mutex serializes every call, which stands in for
/// the advisory lock and transactions.
#[derive(Debug, Default)]
pub struct MemoryStore {
    state: Mutex<State>,
    failing: AtomicBool,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// While on, every call fails with an internal error, as if the database were down.
    pub fn set_failing(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }

    /// Every stored session, for assertions.
    pub fn all_sessions(&self) -> Vec<Session> {
        self.state().sessions.values().cloned().collect()
    }

    /// Marks the account's email as unverified, for tests of what an unverified address may
    /// not do.
    pub fn unverify(&self, user: UserId) {
        if let Some(user) = self.state().users.get_mut(&user) {
            user.email_verified_at = None;
        }
    }

    /// Every stored email challenge, for assertions.
    pub fn all_challenges(&self) -> Vec<Challenge> {
        self.state().challenges.values().cloned().collect()
    }

    /// Every stored second-step challenge, for assertions.
    pub fn all_mfa_challenges(&self) -> Vec<MfaChallenge> {
        self.state().mfa_challenges.values().cloned().collect()
    }

    /// Every stored security key, for assertions.
    pub fn all_passkeys(&self) -> Vec<Passkey> {
        self.state().passkeys.clone()
    }

    /// The account's second-step failures and lock (the default when none was counted), for
    /// assertions.
    pub fn mfa_failures(&self, user: UserId) -> Lockout {
        self.state()
            .mfa_failures
            .get(&user)
            .copied()
            .unwrap_or_default()
    }

    /// Every open or expired security key ceremony, for assertions.
    pub fn all_ceremonies(&self) -> Vec<Ceremony> {
        self.state().ceremonies.values().cloned().collect()
    }

    /// Every stored OPAQUE state, for tests.
    pub fn all_opaque_states(&self) -> Vec<OpaqueState> {
        self.state().opaque_states.values().cloned().collect()
    }

    /// Every pending OPAQUE enrollment, for tests.
    pub fn all_enrollments(&self) -> Vec<OpaqueEnrollment> {
        self.state().enrollments.values().cloned().collect()
    }

    /// Adds an account without a credential (as by an identity provider's sign-in), for tests.
    pub fn create(&self, user: NewUser) -> AuthResult<User> {
        let role = user.role;
        self.open()?.add(user, role, false)
    }

    /// The account's OPAQUE record, for tests.
    pub fn record(&self, user: UserId) -> Option<OpaqueRecord> {
        self.state().records.get(&user).cloned()
    }

    /// Every stored account, for assertions.
    pub fn all_users(&self) -> Vec<User> {
        self.state().users.values().cloned().collect()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Locks the state, or fails while `set_failing(true)` is on.
    fn open(&self) -> AuthResult<MutexGuard<'_, State>> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(AuthError::internal(
                "rsauth.memory.unavailable",
                "the store is set to fail",
            ));
        }
        Ok(self.state())
    }
}

#[async_trait]
impl UserRepository for MemoryStore {
    async fn get(&self, id: UserId) -> AuthResult<Option<User>> {
        Ok(self.open()?.users.get(&id).cloned())
    }

    async fn get_many(&self, ids: &[UserId]) -> AuthResult<Vec<User>> {
        let state = self.open()?;
        let mut users: Vec<User> = state
            .users
            .values()
            .filter(|user| ids.contains(&user.id))
            .cloned()
            .collect();
        users.sort_by_key(|user| user.id);
        Ok(users)
    }

    async fn list(&self, page: Page) -> AuthResult<(Vec<User>, u64)> {
        let state = self.open()?;
        let mut users: Vec<User> = state.users.values().cloned().collect();
        users.sort_by_key(|user| (user.username.canonical(), user.id));
        let total = users.len() as u64;
        let items = users
            .into_iter()
            .skip(usize::try_from(page.offset()).unwrap_or(usize::MAX))
            .take(page.limit() as usize)
            .collect();
        Ok((items, total))
    }

    async fn update(&self, id: UserId, patch: &UserPatch, at: DateTime<Utc>) -> AuthResult<User> {
        let mut state = self.open()?;
        let others = state.other_admins(id);
        let user = state.user(id)?;
        let updated = user.patched(patch, at);
        user.ensure_admin_remains(Some(&updated), others)?;
        *user = updated.clone();
        Ok(updated)
    }

    async fn delete(&self, id: UserId) -> AuthResult<bool> {
        let mut state = self.open()?;
        let others = state.other_admins(id);
        let Some(user) = state.users.get(&id) else {
            return Ok(false);
        };
        user.ensure_admin_remains(None, others)?;
        state.users.remove(&id);
        state.sessions.retain(|_, session| session.user_id != id);
        state.identities.retain(|_, user| *user != id);
        state.vaults.remove(&id);
        state.retired.remove(&id);
        state.totp.remove(&id);
        state.codes.retain(|(user, _, _)| *user != id);
        state
            .mfa_challenges
            .retain(|_, challenge| challenge.user_id != id);
        state.mfa_failures.remove(&id);
        state.passkeys.retain(|key| key.user_id != id);
        state.ceremonies.retain(|(user, _), _| *user != id);
        state.records.remove(&id);
        state
            .opaque_states
            .retain(|_, opaque| opaque.user_id != Some(id));
        state.enrollments.remove(&id);
        state.signups.remove(&id);
        Ok(true)
    }

    async fn count(&self) -> AuthResult<u64> {
        Ok(self.open()?.users.len() as u64)
    }

    async fn administrators(&self) -> AuthResult<u64> {
        Ok(self.open()?.administrators())
    }

    /// Also deletes the account's OPAQUE record and pending enrollment, as the Postgres adapter
    /// does in the same transaction.
    async fn reserve(
        &self,
        subject: &Subject,
        at: DateTime<Utc>,
        since: DateTime<Utc>,
        threshold: u32,
    ) -> AuthResult<Reservation> {
        let mut state = self.open()?;
        let lockout = match subject {
            Subject::User(id) => &mut state.user(*id)?.lockout,
            Subject::Name(name) => state.names.entry(name.canonical()).or_default(),
        };
        let reservation = lockout.reserve(at, since, threshold);
        if let Reservation::Granted(next) = reservation {
            *lockout = next;
        }
        Ok(reservation)
    }

    async fn lock(
        &self,
        subject: &Subject,
        seen: Lockout,
        until: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        let Some(lockout) = state.lockout(subject).filter(|stored| stored.holds(&seen)) else {
            return Ok(false);
        };
        *lockout = lockout.lock(until);
        Ok(true)
    }

    async fn clear(&self, subject: &Subject, at: DateTime<Utc>) -> AuthResult<Option<Lockout>> {
        let mut state = self.open()?;
        if let Subject::User(id) = subject {
            state.user(*id)?;
        }
        let Some(lockout) = state.lockout(subject) else {
            return Ok(None);
        };
        if lockout.locked(at).is_some() {
            return Ok(Some(*lockout));
        }
        *lockout = Lockout::default();
        if let Subject::Name(name) = subject {
            state.names.remove(&name.canonical());
        }
        Ok(None)
    }

    async fn unlock(&self, user: UserId) -> AuthResult<()> {
        let mut state = self.open()?;
        state.user(user)?.lockout = Lockout::default();
        Ok(())
    }

    async fn prune(&self, since: DateTime<Utc>) -> AuthResult<u64> {
        let mut state = self.open()?;
        let before = state.names.len();
        state.names.retain(|_, lockout| !lockout.is_stale(since));
        Ok((before - state.names.len()) as u64)
    }
}

fn to_record(user: UserId, record: NewRecord, created_at: DateTime<Utc>) -> OpaqueRecord {
    OpaqueRecord {
        user_id: user,
        suite: record.suite,
        server_key: record.server_key,
        identifier: record.identifier,
        record: record.record,
        created_at,
        changed_at: record.at,
    }
}

#[async_trait]
impl SignupRepository for MemoryStore {
    async fn save(&self, request: &SignupRequest) -> AuthResult<bool> {
        let mut state = self.open()?;
        if !state
            .users
            .get(&request.user_id)
            .is_some_and(User::is_pending)
        {
            return Ok(false);
        }
        state.signups.insert(request.user_id, request.clone());
        Ok(true)
    }

    async fn get(&self, user: UserId) -> AuthResult<Option<SignupRequest>> {
        Ok(self.open()?.signups.get(&user).cloned())
    }

    async fn find(
        &self,
        hash: &TokenHash,
        at: DateTime<Utc>,
    ) -> AuthResult<Option<(SignupRequest, Verdict)>> {
        let state = self.open()?;
        Ok(state
            .signups
            .values()
            .filter(|request| request.expires_at > at)
            .find_map(|request| {
                if request.approve_hash == *hash {
                    Some((request.clone(), Verdict::Approve))
                } else if request.reject_hash == *hash {
                    Some((request.clone(), Verdict::Reject))
                } else {
                    None
                }
            }))
    }

    async fn delete(&self, user: UserId) -> AuthResult<bool> {
        Ok(self.open()?.signups.remove(&user).is_some())
    }

    async fn administrators(&self) -> AuthResult<Vec<Email>> {
        let state = self.open()?;
        let mut emails: Vec<Email> = state
            .users
            .values()
            .filter(|user| user.is_active_administrator())
            .filter_map(|user| user.verified_email().cloned())
            .collect();
        emails.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        Ok(emails)
    }
}

#[async_trait]
impl OpaqueRepository for MemoryStore {
    async fn find(&self, username: &Username) -> AuthResult<Option<(User, Option<OpaqueRecord>)>> {
        let state = self.open()?;
        let canonical = username.canonical();
        Ok(state
            .users
            .values()
            .find(|user| user.username.canonical() == canonical)
            .map(|user| (user.clone(), state.records.get(&user.id).cloned())))
    }

    async fn identifier(
        &self,
        user: UserId,
        suite: &str,
        keys: &[String],
    ) -> AuthResult<Option<Vec<u8>>> {
        Ok(self
            .open()?
            .records
            .get(&user)
            .filter(|record| record.suite == suite && keys.contains(&record.server_key))
            .map(|record| record.identifier.clone()))
    }

    async fn count(&self, suite: &str, server_key: &str) -> AuthResult<u64> {
        let count = self
            .open()?
            .records
            .values()
            .filter(|record| record.suite == suite && record.server_key == server_key)
            .count();
        Ok(u64::try_from(count).unwrap_or(u64::MAX))
    }

    async fn rekey(
        &self,
        user: UserId,
        from: &str,
        proved: &[u8],
        record: NewRecord,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        let Some(existing) = state.records.get(&user).filter(|existing| {
            existing.suite == record.suite
                && existing.server_key == from
                && existing.identifier == proved
        }) else {
            return Ok(false);
        };
        let created_at = existing.created_at;
        state
            .records
            .insert(user, to_record(user, record, created_at));
        Ok(true)
    }

    async fn sign_up(
        &self,
        user: NewUser,
        record: NewRecord,
        policy: RegisterPolicy,
    ) -> AuthResult<User> {
        let mut state = self.open()?;
        let admission = policy.decide(state.administrators())?;
        let user = state.add(user, admission.role, admission.pending)?;
        let at = record.at;
        state
            .records
            .insert(user.id, to_record(user.id, record, at));
        Ok(user)
    }

    async fn save(&self, user: UserId, record: NewRecord) -> AuthResult<()> {
        let mut state = self.open()?;
        state.user(user)?;
        let created_at = state
            .records
            .get(&user)
            .map_or(record.at, |existing| existing.created_at);
        state
            .records
            .insert(user, to_record(user, record, created_at));
        state.enrollments.remove(&user);
        Ok(())
    }

    async fn invite(&self, user: NewUser, enrollment: &OpaqueEnrollment) -> AuthResult<User> {
        let mut state = self.open()?;
        let role = user.role;
        let user = state.add(user, role, false)?;
        state.enrollments.insert(user.id, enrollment.clone());
        Ok(user)
    }

    async fn reset(&self, enrollment: &OpaqueEnrollment) -> AuthResult<()> {
        let mut state = self.open()?;
        let user = enrollment.user_id;
        state.user(user)?;
        state.records.remove(&user);
        state.enrollments.insert(user, enrollment.clone());
        Ok(())
    }

    async fn offer(&self, enrollment: &OpaqueEnrollment) -> AuthResult<()> {
        let mut state = self.open()?;
        state.user(enrollment.user_id)?;
        state
            .enrollments
            .insert(enrollment.user_id, enrollment.clone());
        Ok(())
    }

    async fn enrollment(
        &self,
        hash: &TokenHash,
        at: DateTime<Utc>,
    ) -> AuthResult<Option<(User, OpaqueEnrollment)>> {
        let state = self.open()?;
        Ok(state
            .enrollments
            .values()
            .find(|enrollment| enrollment.token_hash == *hash && enrollment.expires_at > at)
            .and_then(|enrollment| {
                let user = state.users.get(&enrollment.user_id)?;
                Some((user.clone(), enrollment.clone()))
            }))
    }

    async fn enroll(&self, user: UserId, hash: &TokenHash, record: NewRecord) -> AuthResult<bool> {
        let mut state = self.open()?;
        let open = state.enrollments.get(&user).is_some_and(|enrollment| {
            enrollment.token_hash == *hash && enrollment.expires_at > record.at
        });
        if !open || !state.users.contains_key(&user) {
            return Ok(false);
        }
        state.enrollments.remove(&user);
        let created_at = state
            .records
            .get(&user)
            .map_or(record.at, |existing| existing.created_at);
        state
            .records
            .insert(user, to_record(user, record, created_at));
        Ok(true)
    }

    async fn start(&self, opaque: &OpaqueState) -> AuthResult<()> {
        let mut state = self.open()?;
        if let Some(user) = opaque.user_id {
            state.user(user)?;
        }
        state
            .opaque_states
            .insert(opaque.token_hash, opaque.clone());
        Ok(())
    }

    async fn take(
        &self,
        hash: &TokenHash,
        purpose: OpaquePurpose,
        at: DateTime<Utc>,
    ) -> AuthResult<Option<OpaqueState>> {
        let mut state = self.open()?;
        let open = state
            .opaque_states
            .get(hash)
            .is_some_and(|opaque| opaque.purpose == purpose && opaque.expires_at > at);
        Ok(if open {
            state.opaque_states.remove(hash)
        } else {
            None
        })
    }

    async fn purge(&self, before: DateTime<Utc>) -> AuthResult<u64> {
        let mut state = self.open()?;
        let count = state.opaque_states.len() + state.enrollments.len();
        state
            .opaque_states
            .retain(|_, opaque| opaque.expires_at >= before);
        state
            .enrollments
            .retain(|_, enrollment| enrollment.expires_at >= before);
        Ok((count - state.opaque_states.len() - state.enrollments.len()) as u64)
    }
}

#[async_trait]
impl SessionRepository for MemoryStore {
    async fn insert(&self, session: &Session) -> AuthResult<()> {
        let mut state = self.open()?;
        if state
            .sessions
            .values()
            .any(|existing| existing.token_hash == session.token_hash)
        {
            return Err(AuthError::internal(
                "rsauth.sessions.insert.failed",
                "duplicate token hash",
            ));
        }
        state.sessions.insert(session.id, session.clone());
        Ok(())
    }

    async fn find(&self, hash: &TokenHash) -> AuthResult<Option<(Session, User)>> {
        let state = self.open()?;
        Ok(state
            .sessions
            .values()
            .find(|session| session.token_hash == *hash)
            .and_then(|session| {
                state
                    .users
                    .get(&session.user_id)
                    .map(|user| (session.clone(), user.clone()))
            }))
    }

    async fn touch(
        &self,
        id: SessionId,
        last_used_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut state = self.open()?;
        if let Some(session) = state.sessions.get_mut(&id) {
            session.last_used_at = last_used_at;
            session.expires_at = expires_at;
        }
        Ok(())
    }

    async fn list(&self, user: UserId) -> AuthResult<Vec<Session>> {
        let state = self.open()?;
        Ok(state
            .sessions
            .values()
            .filter(|session| session.user_id == user)
            .cloned()
            .collect())
    }

    async fn delete(&self, user: UserId, id: SessionId) -> AuthResult<bool> {
        let mut state = self.open()?;
        let owned = state
            .sessions
            .get(&id)
            .is_some_and(|session| session.user_id == user);
        if owned {
            state.sessions.remove(&id);
        }
        Ok(owned)
    }

    async fn delete_all(&self, user: UserId, except: Option<SessionId>) -> AuthResult<u64> {
        let mut state = self.open()?;
        let before = state.sessions.len();
        state
            .sessions
            .retain(|id, session| session.user_id != user || Some(*id) == except);
        Ok((before - state.sessions.len()) as u64)
    }

    async fn purge_expired(&self, before: DateTime<Utc>) -> AuthResult<u64> {
        let mut state = self.open()?;
        let count = state.sessions.len();
        state
            .sessions
            .retain(|_, session| session.expires_at > before);
        Ok((count - state.sessions.len()) as u64)
    }
}

#[async_trait]
impl IdentityRepository for MemoryStore {
    async fn find(&self, key: &IdentityKey) -> AuthResult<Option<User>> {
        let state = self.open()?;
        Ok(state
            .identities
            .get(key)
            .and_then(|id| state.users.get(id))
            .cloned())
    }

    async fn link(
        &self,
        key: &IdentityKey,
        user: NewUser,
        pending: bool,
    ) -> AuthResult<(User, bool)> {
        let mut state = self.open()?;
        if let Some(existing) = state.identities.get(key).and_then(|id| state.users.get(id)) {
            return Ok((existing.clone(), false));
        }
        let role = user.role;
        let user = state.add(user, role, pending)?;
        state.identities.insert(key.clone(), user.id);
        Ok((user, true))
    }

    async fn claim(&self, user: UserId, at: DateTime<Utc>) -> AuthResult<User> {
        let mut state = self.open()?;
        if state.administrators() > 0 {
            return Err(AuthError::forbidden("Setup is already complete."));
        }
        let patch = UserPatch {
            role: Some(Role::Administrator),
            approve: true,
            ..UserPatch::default()
        };
        let stored = state.user(user)?;
        *stored = stored.patched(&patch, at);
        Ok(stored.clone())
    }
}

/// Whether `challenge` belongs to `key`.
fn key_matches(key: &ChallengeKey, challenge: &Challenge) -> bool {
    match key {
        ChallengeKey::SignIn(email) => {
            challenge.purpose == Purpose::SignIn && challenge.email == *email
        }
        ChallengeKey::Change(user) => {
            challenge.purpose == Purpose::Change && challenge.user_id == Some(*user)
        }
        ChallengeKey::Recover(user) => {
            challenge.purpose == Purpose::Recover && challenge.user_id == Some(*user)
        }
    }
}

#[async_trait]
impl EmailRepository for MemoryStore {
    async fn account(&self, email: &Email) -> AuthResult<Option<User>> {
        Ok(self.open()?.verified(email).cloned())
    }

    async fn issue(
        &self,
        challenge: &Challenge,
        since: DateTime<Utc>,
        limit: u32,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        let mailbox = challenge.email.mailbox();
        let recent = state
            .challenges
            .values()
            .filter(|stored| stored.email.mailbox() == mailbox && stored.created_at > since)
            .count();
        if recent >= limit as usize {
            return Ok(false);
        }
        if let Some(user) = challenge.user_id {
            let changes = state
                .challenges
                .values()
                .filter(|stored| {
                    stored.user_id == Some(user)
                        && stored.purpose == challenge.purpose
                        && stored.created_at > since
                })
                .count();
            if changes >= limit as usize {
                return Ok(false);
            }
        }
        let key = match challenge.user_id {
            Some(user) if challenge.purpose == Purpose::Change => ChallengeKey::Change(user),
            Some(user) if challenge.purpose == Purpose::Recover => ChallengeKey::Recover(user),
            _ => ChallengeKey::SignIn(challenge.email.clone()),
        };
        for stored in state.challenges.values_mut() {
            if stored.consumed_at.is_none() && key_matches(&key, stored) {
                stored.consumed_at = Some(challenge.created_at);
            }
        }
        state.challenges.insert(challenge.id, challenge.clone());
        Ok(true)
    }

    async fn redeem(
        &self,
        key: &ChallengeKey,
        code_hashes: &[TokenHash],
        at: DateTime<Utc>,
        max_attempts: u32,
    ) -> AuthResult<Option<Challenge>> {
        let mut state = self.open()?;
        let Some(challenge) = state.open_challenge(key) else {
            return Ok(None);
        };
        match challenge.attempt(code_hashes, at, max_attempts) {
            Attempt::Redeemed => {
                challenge.consumed_at = Some(at);
                Ok(Some(challenge.clone()))
            }
            Attempt::Failed => {
                challenge.attempts += 1;
                Ok(None)
            }
            Attempt::Spent => Ok(None),
        }
    }

    async fn redeem_link(
        &self,
        purpose: Purpose,
        token_hashes: &[TokenHash],
        at: DateTime<Utc>,
    ) -> AuthResult<Option<Challenge>> {
        let mut state = self.open()?;
        let Some(challenge) = state.challenges.values_mut().find(|challenge| {
            challenge.purpose == purpose && token_hashes.contains(&challenge.token_hash)
        }) else {
            return Ok(None);
        };
        // Wrong codes do not close the link: its token is too long to guess.
        if challenge.consumed_at.is_some() || at >= challenge.expires_at {
            return Ok(None);
        }
        challenge.consumed_at = Some(at);
        Ok(Some(challenge.clone()))
    }

    async fn enroll(
        &self,
        user: NewUser,
        email: &Email,
        pending: bool,
    ) -> AuthResult<(User, bool)> {
        let mut state = self.open()?;
        if let Some(existing) = state.verified(email) {
            return Ok((existing.clone(), false));
        }
        let role = user.role;
        let created_at = user.created_at;
        let user = state.add(user, role, pending)?;
        let stored = state.user(user.id)?;
        stored.email = Some(email.clone());
        stored.email_verified_at = Some(created_at);
        Ok((stored.clone(), true))
    }

    async fn verify(&self, user: UserId, email: &Email, at: DateTime<Utc>) -> AuthResult<User> {
        let mut state = self.open()?;
        if state.verified(email).is_some_and(|other| other.id != user) {
            return Err(AuthError::EmailTaken);
        }
        let stored = state.user(user)?;
        stored.email = Some(email.clone());
        stored.email_verified_at = Some(at);
        stored.updated_at = at;
        Ok(stored.clone())
    }

    async fn promote(&self, user: UserId, at: DateTime<Utc>) -> AuthResult<User> {
        IdentityRepository::claim(self, user, at).await
    }

    async fn purge(&self, before: DateTime<Utc>) -> AuthResult<u64> {
        let mut state = self.open()?;
        let count = state.challenges.len();
        state
            .challenges
            .retain(|_, challenge| challenge.expires_at >= before);
        Ok((count - state.challenges.len()) as u64)
    }
}

#[async_trait]
impl ReplayRepository for MemoryStore {
    async fn take(
        &self,
        hash: &TokenHash,
        until: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        match state.replays.get(hash) {
            Some(held) if *held > now => Ok(false),
            _ => {
                state.replays.insert(*hash, until);
                Ok(true)
            }
        }
    }

    async fn release(&self, hash: &TokenHash) -> AuthResult<()> {
        self.open()?.replays.remove(hash);
        Ok(())
    }

    async fn purge(&self, before: DateTime<Utc>) -> AuthResult<u64> {
        let mut state = self.open()?;
        let count = state.replays.len();
        state.replays.retain(|_, until| *until >= before);
        Ok((count - state.replays.len()) as u64)
    }
}

#[async_trait]
impl VaultRepository for MemoryStore {
    async fn find(&self, user: UserId) -> AuthResult<Option<Vault>> {
        Ok(self.open()?.vaults.get(&user).cloned())
    }

    async fn status(&self, user: UserId) -> AuthResult<Option<VaultStatus>> {
        Ok(self.open()?.vaults.get(&user).map(Vault::status))
    }

    async fn insert(&self, vault: &Vault) -> AuthResult<bool> {
        let mut state = self.open()?;
        state.user(vault.user_id)?;
        if state.vaults.contains_key(&vault.user_id) {
            return Ok(false);
        }
        state.vaults.insert(vault.user_id, vault.clone());
        Ok(true)
    }

    async fn save(&self, vault: &Vault, epoch: i64) -> AuthResult<bool> {
        let mut state = self.open()?;
        match state.vaults.get_mut(&vault.user_id) {
            Some(stored) if stored.epoch == epoch && stored.created_at == vault.created_at => {
                *stored = vault.clone();
                stored.slots.sort_by_key(|slot| slot.id);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn delete(
        &self,
        user: UserId,
        epoch: i64,
        created_at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        if state
            .vaults
            .get(&user)
            .is_some_and(|stored| stored.epoch == epoch && stored.created_at == created_at)
        {
            state.vaults.remove(&user);
            let retired = state.retired.entry(user).or_default();
            *retired = (*retired).max(epoch);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn retired(&self, user: UserId) -> AuthResult<i64> {
        Ok(self.open()?.retired.get(&user).copied().unwrap_or(0))
    }

    async fn touch(&self, user: UserId, slot: SlotId, at: DateTime<Utc>) -> AuthResult<bool> {
        let mut state = self.open()?;
        let found = state
            .vaults
            .get_mut(&user)
            .and_then(|vault| vault.slots.iter_mut().find(|stored| stored.id == slot));
        match found {
            Some(stored) => {
                stored.last_used_at = Some(at);
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

impl State {
    fn confirmed(&self, user: UserId) -> bool {
        self.totp
            .get(&user)
            .is_some_and(|factor| factor.confirmed_at.is_some())
    }

    fn passkeys(&self, user: UserId) -> usize {
        self.passkeys
            .iter()
            .filter(|key| key.user_id == user)
            .count()
    }

    /// Whether the account has a primary factor (an authenticator or a security key).
    fn primary(&self, user: UserId) -> bool {
        self.confirmed(user) || self.passkeys(user) > 0
    }
}

#[async_trait]
// Named by path, so the tests' `store.reserve` keeps meaning the user lockout.
impl crate::ports::MfaRepository for MemoryStore {
    async fn factors(&self, user: UserId) -> AuthResult<Factors> {
        let state = self.open()?;
        let recovery_codes = state
            .codes
            .iter()
            .filter(|(owner, _, used)| *owner == user && used.is_none())
            .count();
        Ok(Factors {
            totp: state.confirmed(user),
            recovery_codes: u32::try_from(recovery_codes).unwrap_or(u32::MAX),
            passkeys: u32::try_from(state.passkeys(user)).unwrap_or(u32::MAX),
        })
    }

    async fn totp(&self, user: UserId) -> AuthResult<Option<TotpFactor>> {
        Ok(self.open()?.totp.get(&user).cloned())
    }

    async fn begin(&self, factor: &TotpFactor) -> AuthResult<bool> {
        let mut state = self.open()?;
        state.user(factor.user_id)?;
        if state.confirmed(factor.user_id) {
            return Ok(false);
        }
        state.totp.insert(factor.user_id, factor.clone());
        Ok(true)
    }

    async fn confirm(
        &self,
        seen: &TotpFactor,
        step: i64,
        secret: Option<&[u8]>,
        at: DateTime<Utc>,
        challenge: Option<&TokenHash>,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        let open = challenge.is_none_or(|hash| {
            state
                .mfa_challenges
                .get(hash)
                .is_some_and(|stored| stored.is_open(at))
        });
        // Through a challenge, a security key enrolled meanwhile wins.
        if !open || (challenge.is_some() && state.passkeys(seen.user_id) > 0) {
            return Ok(false);
        }
        let confirmed = match state.totp.get_mut(&seen.user_id) {
            Some(factor)
                if factor.confirmed_at.is_none()
                    && factor.secret == seen.secret
                    && factor.last_step < step =>
            {
                factor.last_step = step;
                factor.confirmed_at = Some(at);
                if let Some(secret) = secret {
                    factor.secret = secret.to_vec();
                }
                true
            }
            _ => false,
        };
        if confirmed && let Some(hash) = challenge {
            state.mfa_challenges.remove(hash);
        }
        Ok(confirmed)
    }

    async fn advance(
        &self,
        seen: &TotpFactor,
        step: i64,
        secret: Option<&[u8]>,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        match state.totp.get_mut(&seen.user_id) {
            Some(factor)
                if factor.confirmed_at.is_some()
                    && factor.secret == seen.secret
                    && factor.last_step < step =>
            {
                factor.last_step = step;
                if let Some(secret) = secret {
                    factor.secret = secret.to_vec();
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn remove(&self, user: UserId, keep: bool, keys: bool) -> AuthResult<Removal> {
        let mut state = self.open()?;
        if !state.totp.contains_key(&user) {
            return Ok(Removal::Missing);
        }
        let others = state.passkeys(user) > 0;
        if keep && !(keys && others) {
            return Ok(Removal::Last);
        }
        state.totp.remove(&user);
        if !others {
            state.codes.retain(|(owner, _, _)| *owner != user);
        }
        Ok(Removal::Removed)
    }

    async fn replace_codes(
        &self,
        user: UserId,
        hashes: &[TokenHash],
        _at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        if !state.primary(user) {
            return Ok(false);
        }
        state.codes.retain(|(owner, _, _)| *owner != user);
        state
            .codes
            .extend(hashes.iter().map(|hash| (user, *hash, None)));
        Ok(true)
    }

    async fn redeem_code(
        &self,
        user: UserId,
        hashes: &[TokenHash],
        at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        if !state.primary(user) {
            return Ok(false);
        }
        let found = state
            .codes
            .iter_mut()
            .find(|(owner, hash, used)| *owner == user && used.is_none() && hashes.contains(hash));
        match found {
            Some(code) => {
                code.2 = Some(at);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn delete_codes(&self, user: UserId) -> AuthResult<u64> {
        let mut state = self.open()?;
        let before = state.codes.len();
        state.codes.retain(|(owner, _, _)| *owner != user);
        Ok((before - state.codes.len()) as u64)
    }

    async fn issue(&self, challenge: &MfaChallenge) -> AuthResult<()> {
        let mut state = self.open()?;
        state.user(challenge.user_id)?;
        state
            .mfa_challenges
            .insert(challenge.token_hash, challenge.clone());
        Ok(())
    }

    async fn challenge(
        &self,
        hash: &TokenHash,
        at: DateTime<Utc>,
    ) -> AuthResult<Option<MfaChallenge>> {
        Ok(self
            .open()?
            .mfa_challenges
            .get(hash)
            .filter(|challenge| challenge.is_open(at))
            .cloned())
    }

    async fn consume(&self, hash: &TokenHash, at: DateTime<Utc>) -> AuthResult<bool> {
        let mut state = self.open()?;
        match state.mfa_challenges.get(hash) {
            Some(challenge) if challenge.is_open(at) => {
                state.mfa_challenges.remove(hash);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn revoke_challenges(&self, user: UserId) -> AuthResult<u64> {
        let mut state = self.open()?;
        let before = state.mfa_challenges.len();
        state
            .mfa_challenges
            .retain(|_, challenge| challenge.user_id != user);
        let revoked = (before - state.mfa_challenges.len()) as u64;
        state.ceremonies.retain(|(owner, _), _| *owner != user);
        Ok(revoked)
    }

    async fn reserve(
        &self,
        user: UserId,
        at: DateTime<Utc>,
        since: DateTime<Utc>,
        threshold: u32,
    ) -> AuthResult<Reservation> {
        let mut state = self.open()?;
        let lockout = state.mfa_failures.entry(user).or_default();
        let reservation = lockout.reserve(at, since, threshold);
        if let Reservation::Granted(next) = reservation {
            *lockout = next;
        }
        Ok(reservation)
    }

    async fn lock(&self, user: UserId, seen: Lockout, until: DateTime<Utc>) -> AuthResult<bool> {
        let mut state = self.open()?;
        match state.mfa_failures.get_mut(&user) {
            Some(lockout) if lockout.holds(&seen) => {
                *lockout = lockout.lock(until);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn clear(&self, user: UserId, at: DateTime<Utc>) -> AuthResult<Option<Lockout>> {
        let mut state = self.open()?;
        match state.mfa_failures.get(&user) {
            Some(lockout) if lockout.locked(at).is_some() => Ok(Some(*lockout)),
            _ => {
                state.mfa_failures.remove(&user);
                Ok(None)
            }
        }
    }

    async fn step_up(
        &self,
        user: UserId,
        session: SessionId,
        method: AuthMethod,
        at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        match state.sessions.get_mut(&session) {
            Some(stored) if stored.user_id == user => {
                stored.assurance = Assurance::Aal2;
                stored.stepped_up_at = Some(at);
                if !stored.methods.contains(&method) {
                    stored.methods.push(method);
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    async fn purge(&self, expired: DateTime<Utc>, stale: DateTime<Utc>) -> AuthResult<u64> {
        let mut state = self.open()?;
        let before = state.mfa_challenges.len() + state.totp.len() + state.mfa_failures.len();
        state
            .mfa_challenges
            .retain(|_, challenge| challenge.expires_at > expired);
        state
            .totp
            .retain(|_, factor| factor.confirmed_at.is_some() || factor.created_at > stale);
        state
            .mfa_failures
            .retain(|_, lockout| lockout.locked(expired).is_some() || !lockout.is_stale(stale));
        let after = state.mfa_challenges.len() + state.totp.len() + state.mfa_failures.len();
        let ceremonies = state.ceremonies.len();
        state
            .ceremonies
            .retain(|_, ceremony| ceremony.expires_at > expired);
        Ok((before - after + ceremonies - state.ceremonies.len()) as u64)
    }

    async fn reset(&self, user: UserId) -> AuthResult<u64> {
        let mut state = self.open()?;
        let totp = u64::from(state.totp.remove(&user).is_some());
        let before = state.passkeys.len();
        state.passkeys.retain(|key| key.user_id != user);
        let keys = (before - state.passkeys.len()) as u64;
        state.codes.retain(|(owner, _, _)| *owner != user);
        state
            .mfa_challenges
            .retain(|_, challenge| challenge.user_id != user);
        state.ceremonies.retain(|(owner, _), _| *owner != user);
        state.mfa_failures.remove(&user);
        Ok(totp + keys)
    }
}

#[async_trait]
impl PasskeyRepository for MemoryStore {
    async fn list(&self, user: UserId) -> AuthResult<Vec<Passkey>> {
        Ok(self
            .open()?
            .passkeys
            .iter()
            .filter(|key| key.user_id == user)
            .cloned()
            .collect())
    }

    async fn add(
        &self,
        key: &Passkey,
        max: usize,
        enrollment: Option<&TokenHash>,
    ) -> AuthResult<Added> {
        let mut state = self.open()?;
        state.user(key.user_id)?;
        if let Some(hash) = enrollment {
            let open = state.mfa_challenges.get(hash).is_some_and(|challenge| {
                challenge.user_id == key.user_id && challenge.is_open(key.created_at)
            });
            if !open {
                return Ok(Added::Spent);
            }
            if state.primary(key.user_id) {
                return Ok(Added::Enrolled);
            }
        }
        if state.passkeys(key.user_id) >= max {
            return Ok(Added::Full);
        }
        if state
            .passkeys
            .iter()
            .any(|stored| stored.credential_id == key.credential_id)
        {
            return Ok(Added::Taken);
        }
        if let Some(hash) = enrollment {
            state.mfa_challenges.remove(hash);
        }
        state.passkeys.push(key.clone());
        Ok(Added::Added)
    }

    async fn rename(&self, user: UserId, id: PasskeyId, label: &str) -> AuthResult<bool> {
        let mut state = self.open()?;
        match state
            .passkeys
            .iter_mut()
            .find(|key| key.user_id == user && key.id == id)
        {
            Some(key) => {
                label.clone_into(&mut key.label);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn remove(&self, user: UserId, id: PasskeyId, keep: bool) -> AuthResult<Removal> {
        let mut state = self.open()?;
        if !state
            .passkeys
            .iter()
            .any(|key| key.user_id == user && key.id == id)
        {
            return Ok(Removal::Missing);
        }
        let others = state.confirmed(user) || state.passkeys(user) > 1;
        if keep && !others {
            return Ok(Removal::Last);
        }
        state
            .passkeys
            .retain(|key| !(key.user_id == user && key.id == id));
        if !others {
            state.codes.retain(|(owner, _, _)| *owner != user);
        }
        Ok(Removal::Removed)
    }

    async fn used(
        &self,
        seen: &Passkey,
        sign_count: u32,
        backup_state: bool,
        at: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut state = self.open()?;
        match state
            .passkeys
            .iter_mut()
            .find(|key| key.id == seen.id && key.sign_count == seen.sign_count)
        {
            Some(key) => {
                key.sign_count = sign_count;
                key.backup_state = backup_state;
                key.last_used_at = Some(at);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn start(&self, ceremony: &Ceremony) -> AuthResult<()> {
        let mut state = self.open()?;
        state.user(ceremony.user_id)?;
        state
            .ceremonies
            .insert((ceremony.user_id, ceremony.purpose), ceremony.clone());
        Ok(())
    }

    async fn take(
        &self,
        user: UserId,
        purpose: CeremonyPurpose,
        binding: &[u8],
        at: DateTime<Utc>,
    ) -> AuthResult<Option<Ceremony>> {
        let mut state = self.open()?;
        let matches = state
            .ceremonies
            .get(&(user, purpose))
            .is_some_and(|ceremony| ceremony.binding == binding && ceremony.is_open(at));
        Ok(if matches {
            state.ceremonies.remove(&(user, purpose))
        } else {
            None
        })
    }

    async fn find(&self, credential_id: &[u8]) -> AuthResult<Option<Passkey>> {
        Ok(self
            .open()?
            .passkeys
            .iter()
            .find(|key| key.credential_id == credential_id)
            .cloned())
    }

    async fn issue(&self, challenge: &PasskeyChallenge) -> AuthResult<()> {
        self.open()?
            .passkey_challenges
            .insert(challenge.token_hash, challenge.clone());
        Ok(())
    }

    async fn redeem(
        &self,
        hash: &TokenHash,
        at: DateTime<Utc>,
    ) -> AuthResult<Option<PasskeyChallenge>> {
        let mut state = self.open()?;
        Ok(state
            .passkey_challenges
            .remove(hash)
            .filter(|challenge| challenge.is_open(at)))
    }

    async fn purge(&self, before: DateTime<Utc>) -> AuthResult<u64> {
        let mut state = self.open()?;
        let count = state.passkey_challenges.len();
        state
            .passkey_challenges
            .retain(|_, challenge| challenge.expires_at > before);
        Ok((count - state.passkey_challenges.len()) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Signups;
    use crate::values::DisplayName;

    fn new_user(username: &str) -> NewUser {
        NewUser {
            id: UserId::generate(),
            username: Username::new(username).expect("valid"),
            display_name: DisplayName::new(username).expect("valid"),
            role: Role::Manager,
            created_at: DateTime::UNIX_EPOCH,
        }
    }

    fn record() -> NewRecord {
        NewRecord {
            suite: "fake-v1".to_owned(),
            server_key: "key".to_owned(),
            identifier: b"identifier".to_vec(),
            record: b"record".to_vec(),
            at: DateTime::UNIX_EPOCH,
        }
    }

    fn enrollment(user: UserId) -> OpaqueEnrollment {
        let mut hash = [0; 32];
        hash[..16].copy_from_slice(user.as_uuid().as_bytes());
        OpaqueEnrollment {
            user_id: user,
            token_hash: TokenHash::new(hash),
            created_at: DateTime::UNIX_EPOCH,
            expires_at: DateTime::UNIX_EPOCH + chrono::TimeDelta::hours(1),
        }
    }

    async fn create(store: &MemoryStore, username: &str) -> AuthResult<User> {
        let user = new_user(username);
        let id = user.id;
        store.invite(user, &enrollment(id)).await
    }

    /// What a service decides while it still sees zero users.
    const STALE_FIRST: RegisterPolicy = RegisterPolicy {
        registration: Signups::Off,
        setup_token_ok: true,
    };

    #[tokio::test]
    async fn decides_the_first_administrator_under_its_lock() {
        let store = MemoryStore::new();
        let first = store
            .sign_up(new_user("alice"), record(), STALE_FIRST)
            .await
            .expect("first");
        assert_eq!(first.role, Role::Administrator);
        // A second caller that also saw zero users, with the right setup token, is refused.
        let second = store
            .sign_up(new_user("bob"), record(), STALE_FIRST)
            .await
            .expect_err("closed");
        assert!(matches!(second, AuthError::RegistrationClosed));
        // With open registration it becomes a plain user, never a second administrator.
        let open = RegisterPolicy {
            registration: Signups::Open,
            ..STALE_FIRST
        };
        let third = store
            .sign_up(new_user("carol"), record(), open)
            .await
            .expect("open");
        assert_eq!(third.role, Role::User);
    }

    #[tokio::test]
    async fn compares_usernames_case_insensitively() {
        let store = MemoryStore::new();
        create(&store, "Alice").await.expect("created");
        let duplicate = create(&store, "aLiCe").await.expect_err("taken");
        assert!(matches!(duplicate, AuthError::UsernameTaken));
        let username = Username::new("ALICE").expect("valid");
        let (user, record) = OpaqueRepository::find(&store, &username)
            .await
            .expect("found")
            .expect("exists");
        assert_eq!(user.username.as_str(), "Alice");
        assert!(record.is_none(), "an invited account has no record yet");
    }

    #[tokio::test]
    async fn locks_once_for_concurrent_failures() {
        let store = MemoryStore::new();
        let user = create(&store, "alice").await.expect("created");
        let subject = Subject::User(user.id);
        let at = DateTime::UNIX_EPOCH;
        let since = at - chrono::TimeDelta::minutes(15);
        let Reservation::Granted(seen) = store.reserve(&subject, at, since, 1).await.expect("ok")
        else {
            panic!("the first check is granted");
        };
        // The window holds one running check: a second one is refused.
        assert!(matches!(
            store.reserve(&subject, at, since, 1).await.expect("ok"),
            Reservation::Refused(_)
        ));
        let until = at + chrono::TimeDelta::minutes(15);
        assert!(store.lock(&subject, seen, until).await.expect("locked"));
        // A second failure that saw the same state does not lock again.
        assert!(!store.lock(&subject, seen, until).await.expect("not locked"));
        let stored = UserRepository::get(&store, user.id)
            .await
            .expect("read")
            .expect("exists");
        assert_eq!(stored.lockout.lockouts, 1);
        // A correct password cannot clear it while it lasts.
        let locked = store.clear(&subject, at).await.expect("ok");
        assert_eq!(locked.and_then(|lockout| lockout.locked(at)), Some(until));
    }

    #[tokio::test]
    async fn tracks_usernames_without_an_account_by_lowercase_name() {
        let store = MemoryStore::new();
        let at = DateTime::UNIX_EPOCH;
        let since = at - chrono::TimeDelta::minutes(15);
        let lower = Subject::Name(Username::new("ghost").expect("valid"));
        let upper = Subject::Name(Username::new("GHOST").expect("valid"));
        store.reserve(&lower, at, since, 5).await.expect("ok");
        let second = store.reserve(&upper, at, since, 5).await.expect("ok");
        assert!(matches!(
            second,
            Reservation::Granted(Lockout {
                failed_count: 2,
                ..
            })
        ));
        // Still inside the window: kept. Afterwards: pruned.
        assert_eq!(store.prune(since).await.expect("pruned"), 0);
        assert_eq!(
            store
                .prune(at + chrono::TimeDelta::seconds(1))
                .await
                .expect("pruned"),
            1
        );
        let missing = store
            .reserve(&Subject::User(UserId::generate()), at, since, 5)
            .await
            .expect_err("missing");
        assert!(matches!(missing, AuthError::NotFound { .. }));
    }

    #[tokio::test]
    async fn fails_while_set_failing() {
        let store = MemoryStore::new();
        store.set_failing(true);
        let error = UserRepository::count(&store).await.expect_err("failing");
        assert_eq!(error.code(), "INTERNAL_ERROR");
        store.set_failing(false);
        assert_eq!(UserRepository::count(&store).await.expect("works"), 0);
    }
}
