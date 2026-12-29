//! The module: its tokens and its sessions, and what is done in each. No
//! `unsafe` here: what comes in and goes out are values (`memory.rs`).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use cryptoki_sys::*;
use zeroize::Zeroizing;

use crate::config::Server;
use crate::memory::{Mechanism, Output, Rv, ulong};
use crate::operation::{Digest, Job, Operation};
use crate::token::Token;

/// What is locked, whatever happened to who had it.
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The tokens and the sessions of a process.
pub struct Module {
    /// What a child of the process starts from; `None` once it ends.
    servers: Mutex<Option<Vec<Server>>>,
    /// The token of each slot, whose number is its place.
    pub tokens: Vec<Token>,
    sessions: Mutex<Sessions>,
}

#[derive(Default)]
struct Sessions {
    last: CK_SESSION_HANDLE,
    open: HashMap<CK_SESSION_HANDLE, Arc<Session>>,
}

/// A session: what a thread of the program is doing with a token.
pub struct Session {
    pub slot: usize,
    pub writes: bool,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The objects of the search that is on, still to be given.
    found: Option<VecDeque<CK_OBJECT_HANDLE>>,
    /// The operations that are on, one of each at most.
    operations: HashMap<Job, Operation>,
    digest: Option<Digest>,
}

impl Module {
    pub fn new(servers: Vec<Server>) -> Module {
        Module {
            tokens: servers.iter().map(Token::new).collect(),
            servers: Mutex::new(Some(servers)),
            sessions: Mutex::default(),
        }
    }

    /// What the module was made from; `None` if it ended, or if who had it when
    /// the process was copied is not here to say.
    pub fn servers(&self) -> Option<Vec<Server>> {
        self.servers.try_lock().ok()?.clone()
    }

    /// Erases what it can in a child of the process that made it, which has a
    /// module of its own by now: the sessions, with the data of their operations,
    /// and the settings of the servers. What [`Token::forget`] leaves stays.
    pub fn forget(&self) {
        // Who had a lock when the process was copied is not here to leave it.
        if let Ok(mut sessions) = self.sessions.try_lock() {
            sessions.open.clear();
        }
        if let Ok(mut servers) = self.servers.try_lock() {
            servers.take();
        }
        for token in &self.tokens {
            token.forget();
        }
    }

    /// Closes the connections and erases the credentials.
    pub fn close(&self) {
        lock(&self.sessions).open.clear();
        lock(&self.servers).take();
        for token in &self.tokens {
            token.close();
        }
    }

    pub fn token(&self, slot: CK_SLOT_ID) -> Rv<&Token> {
        usize::try_from(slot)
            .ok()
            .and_then(|slot| self.tokens.get(slot))
            .ok_or(CKR_SLOT_ID_INVALID)
    }

    pub fn open(&self, slot: CK_SLOT_ID, writes: bool) -> Rv<CK_SESSION_HANDLE> {
        self.token(slot)?;
        let mut sessions = lock(&self.sessions);
        // The numbers begin again after the last one, which a long life reaches
        // where they have 32 bits.
        let handle = loop {
            sessions.last = sessions.last.wrapping_add(1);
            if sessions.last != CK_INVALID_HANDLE && !sessions.open.contains_key(&sessions.last) {
                break sessions.last;
            }
        };
        let session = Session {
            slot: slot as usize,
            writes,
            state: Mutex::default(),
        };
        sessions.open.insert(handle, Arc::new(session));
        Ok(handle)
    }

    pub fn session(&self, handle: CK_SESSION_HANDLE) -> Rv<Arc<Session>> {
        let sessions = lock(&self.sessions);
        let session = sessions.open.get(&handle);
        session.cloned().ok_or(CKR_SESSION_HANDLE_INVALID)
    }

    /// The token of a session.
    pub fn token_of(&self, session: &Session) -> &Token {
        &self.tokens[session.slot]
    }

    /// Logs the user in, for all the sessions of the token.
    pub fn login(&self, handle: CK_SESSION_HANDLE, pin: &str) -> Rv {
        let session = self.session(handle)?;
        let token = self.token_of(&session);
        let pool = token.check(pin)?;
        // Meanwhile the session may have been closed, or the module ended: the
        // PIN would stay with nobody to log out.
        let sessions = lock(&self.sessions);
        if !sessions.open.contains_key(&handle) {
            return Err(CKR_SESSION_CLOSED);
        }
        token.enter(pool)
    }

    /// Logs the user out. PKCS#11 lets the operations that are on go on or not.
    /// Here they end where the token shows nothing without a login: their keys are
    /// of before, and the next login may be of somebody else.
    pub fn logout(&self, handle: CK_SESSION_HANDLE) -> Rv {
        let session = self.session(handle)?;
        let token = self.token_of(&session);
        if !token.logout() {
            return Err(CKR_USER_NOT_LOGGED_IN);
        }
        if token.needs_pin {
            // Not with the sessions locked: one of them may be waiting for the KMS.
            let open: Vec<_> = lock(&self.sessions).open.values().cloned().collect();
            for one in open.iter().filter(|one| one.slot == session.slot) {
                let mut state = lock(&one.state);
                state.found = None;
                state.operations.clear();
            }
        }
        Ok(())
    }

    /// Closes a session, and with the last one of a token its login.
    pub fn close_session(&self, handle: CK_SESSION_HANDLE) -> Rv {
        let mut sessions = lock(&self.sessions);
        let closed = sessions.open.remove(&handle);
        let slot = closed.ok_or(CKR_SESSION_HANDLE_INVALID)?.slot;
        if !sessions.open.values().any(|session| session.slot == slot) {
            self.tokens[slot].logout();
        }
        Ok(())
    }

    pub fn close_all(&self, slot: CK_SLOT_ID) -> Rv {
        let token = self.token(slot)?;
        let mut sessions = lock(&self.sessions);
        let slot = slot as usize;
        sessions.open.retain(|_, session| session.slot != slot);
        token.logout();
        Ok(())
    }

    /// How many sessions a token has, and how many of them may write.
    pub fn count(&self, slot: CK_SLOT_ID) -> (CK_ULONG, CK_ULONG) {
        let sessions = lock(&self.sessions);
        let of = |writes: bool| {
            let mine = sessions.open.values();
            ulong(
                mine.filter(|one| ulong(one.slot) == slot && (one.writes || !writes))
                    .count(),
            )
        };
        (of(false), of(true))
    }
}

impl Session {
    pub fn find(&self, token: &Token, template: &[(CK_ATTRIBUTE_TYPE, Vec<u8>)]) -> Rv {
        let mut state = lock(&self.state);
        if state.found.is_some() {
            return Err(CKR_OPERATION_ACTIVE);
        }
        state.found = Some(token.find(template)?.into());
        Ok(())
    }

    pub fn found(&self, most: usize) -> Rv<Vec<CK_OBJECT_HANDLE>> {
        let mut state = lock(&self.state);
        let found = state.found.as_mut().ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        let most = most.min(found.len());
        Ok(found.drain(..most).collect())
    }

    pub fn find_ends(&self) -> Rv {
        let found = lock(&self.state).found.take();
        found.map(drop).ok_or(CKR_OPERATION_NOT_INITIALIZED)
    }

    /// Begins an operation with a key.
    pub fn begin(
        &self,
        token: &Token,
        job: Job,
        mechanism: Mechanism,
        key: CK_OBJECT_HANDLE,
    ) -> Rv {
        let mut state = lock(&self.state);
        if state.operations.contains_key(&job) {
            return Err(CKR_OPERATION_ACTIVE);
        }
        // The handles of before a logout are of nothing, also to verify, which
        // does not ask the KMS.
        if token.locked() {
            return Err(CKR_USER_NOT_LOGGED_IN);
        }
        let key = match job {
            Job::Verify => token.now(key)?,
            _ => token.object(key).ok_or(CKR_KEY_HANDLE_INVALID)?,
        };
        let operation = Operation::new(job, mechanism, key)?;
        state.operations.insert(job, operation);
        Ok(())
    }

    /// More of the data of an operation.
    pub fn update(&self, job: Job, data: &[u8]) -> Rv {
        let mut state = lock(&self.state);
        let operation = state.operations.get_mut(&job);
        let added = operation.ok_or(CKR_OPERATION_NOT_INITIALIZED)?.add(data);
        if added.is_err() {
            state.operations.remove(&job);
        }
        added
    }

    /// Whether an operation is on, and takes so many bytes more.
    pub fn takes(&self, job: Job, more: usize) -> Rv {
        let state = lock(&self.state);
        let operation = state.operations.get(&job);
        let operation = operation.ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        operation.fits(more).map(drop)
    }

    /// Ends an operation with the last of its data. It goes on if the caller
    /// only asked how long the result is, or had too little room for it.
    pub fn end(&self, token: &Token, job: Job, last: &[u8], room: Option<usize>) -> Rv<Output> {
        let mut state = lock(&self.state);
        let operation = state.operations.get_mut(&job);
        let operation = operation.ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
        let answer = operation.end(token, last, room);
        if !matches!(answer, Ok(Output::Size(_))) {
            state.operations.remove(&job);
        }
        answer
    }

    /// Ends the operation of a job, or the digest, without a result.
    pub fn cancel(&self, job: Option<Job>) {
        let mut state = lock(&self.state);
        match job {
            Some(job) => drop(state.operations.remove(&job)),
            None => state.digest = None,
        }
    }

    /// Ends a verification.
    pub fn verify(&self, last: &[u8], signature: &[u8]) -> Rv {
        let operation = lock(&self.state).operations.remove(&Job::Verify);
        operation
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?
            .verify(last, signature)
    }

    pub fn digest_begins(&self, mechanism: &Mechanism) -> Rv {
        let mut state = lock(&self.state);
        if state.digest.is_some() {
            return Err(CKR_OPERATION_ACTIVE);
        }
        state.digest = Some(Digest::new(mechanism)?);
        Ok(())
    }

    pub fn digest(&self, data: &[u8]) -> Rv {
        let mut state = lock(&self.state);
        let digest = state.digest.as_mut();
        digest.ok_or(CKR_OPERATION_NOT_INITIALIZED)?.add(data)
    }

    pub fn digest_ends(&self, last: &[u8], room: Option<usize>) -> Rv<Output> {
        let mut state = lock(&self.state);
        let digest = state.digest.as_ref();
        let size = digest.ok_or(CKR_OPERATION_NOT_INITIALIZED)?.size;
        match state
            .digest
            .take_if(|_| room.is_some_and(|room| room >= size))
        {
            Some(digest) => digest.end(last),
            None => Ok(Output::Size(size)),
        }
    }
}

/// Adds `more` to `data` without leaving a copy of it behind when it grows.
pub fn append(data: &mut Zeroizing<Vec<u8>>, more: &[u8]) {
    if data.capacity() - data.len() < more.len() {
        let size = (data.len() + more.len()).max(2 * data.capacity());
        let mut larger = Zeroizing::new(Vec::with_capacity(size));
        larger.extend_from_slice(data);
        *data = larger;
    }
    data.extend_from_slice(more);
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn module() -> Module {
        Module::new(vec![Server {
            name: "one".into(),
            builder: kmipkit::Client::builder("localhost"),
            asks_for: None,
            pool: 1,
            find_timeout: Duration::MAX,
            exchange_timeout: Duration::MAX,
            remember_labels: None,
            address: "localhost:5696".into(),
        }])
    }

    #[test]
    fn a_session_never_has_the_number_of_another() {
        let module = module();
        assert_eq!(module.open(0, false), Ok(1));
        lock(&module.sessions).last = CK_SESSION_HANDLE::MAX - 1;
        assert_eq!(module.open(0, false), Ok(CK_SESSION_HANDLE::MAX));
        // Neither 0, which is none, nor that of the first.
        assert_eq!(module.open(0, false), Ok(2));
    }

    #[test]
    fn a_child_keeps_no_session_nor_settings_of_its_parent() {
        let module = module();
        let session = module.open(0, false).unwrap();
        // With the data of its operations.
        let kept = Arc::downgrade(&module.session(session).unwrap());
        module.forget();
        assert!(kept.upgrade().is_none());
        assert!(module.servers().is_none());
        assert_eq!(
            module.tokens[0].client().err(),
            Some(CKR_CRYPTOKI_NOT_INITIALIZED)
        );
    }
}
