//! Signing in to the web version: one admin password, kept only as a salted
//! PBKDF2-HMAC-SHA512 hash in the data folder, and sessions held in memory
//! (a restart signs everyone out). Wrong passwords from one address lock it
//! out for longer and longer, and passwords are checked one at a time, so
//! guessing is slow and cannot tie up the processor.

use std::{
    collections::HashMap,
    fs,
    io::{self, Write},
    net::IpAddr,
    num::NonZeroU32,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime},
};

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ring::{
    pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};

/// OWASP's figure for PBKDF2-HMAC-SHA512.
const ITERATIONS: u32 = 210_000;
const SALT_LEN: usize = 16;
const HASH_LEN: usize = 64;
pub(crate) const MIN_PASSWORD: usize = 8;
const MAX_PASSWORD: usize = 1024;
/// A session unused this long ends; none lasts longer than `SESSION_MAX`.
const SESSION_IDLE: Duration = Duration::from_secs(12 * 3600);
const SESSION_MAX: Duration = Duration::from_secs(7 * 24 * 3600);
const MAX_SESSIONS: usize = 64;
/// Wrong passwords from one address allowed before it has to wait.
const FREE_TRIES: u32 = 5;
const MAX_WAIT: Duration = Duration::from_secs(300);
const FILE: &str = "admin-password.json";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Stored {
    iterations: u32,
    salt: String,
    hash: String,
}

#[derive(Clone, Copy, Debug)]
struct Session {
    created: Instant,
    used: Instant,
}

#[derive(Clone, Copy, Debug)]
struct Failures {
    count: u32,
    wait_until: Instant,
}

/// Why a password could not be checked or set.
#[derive(Debug)]
pub(crate) enum AuthError {
    /// Too many wrong passwords from this address: try again after this long.
    Wait(Duration),
    /// Not a password Captun takes (too short, too long).
    Rejected(String),
    Io(io::Error),
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Wait(wait) => write!(f, "Too many wrong passwords. Try again in {} s.", wait.as_secs().max(1)),
            Self::Rejected(why) => f.write_str(why),
            Self::Io(e) => write!(f, "The password could not be saved: {e}"),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Auth {
    path: PathBuf,
    /// The hash as last read, and when its file was last changed: a password
    /// set from the command line meanwhile is read again (see [`Auth::refresh`]).
    stored: Mutex<(Option<Stored>, Option<SystemTime>)>,
    sessions: Mutex<HashMap<String, Session>>,
    failures: Mutex<HashMap<IpAddr, Failures>>,
    /// One password check at a time: each costs a good fraction of a second.
    checking: tokio::sync::Mutex<()>,
    rng: SystemRandom,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Auth {
    /// Reads the saved password hash from `dir`, if one was set.
    pub(crate) fn load(dir: &Path) -> io::Result<Self> {
        let path = dir.join(FILE);
        let stored = read(&path)?;
        let modified = fs::metadata(&path).and_then(|m| m.modified()).ok();
        Ok(Self {
            path,
            stored: Mutex::new((stored, modified)),
            sessions: Mutex::default(),
            failures: Mutex::default(),
            checking: tokio::sync::Mutex::new(()),
            rng: SystemRandom::new(),
        })
    }

    /// Whether an admin password has been set yet.
    pub(crate) fn is_set(&self) -> bool {
        self.refresh().is_some()
    }

    /// The hash, read again when its file changed since (`--set-password` run
    /// while this program serves): a new password then signs everyone out.
    fn refresh(&self) -> Option<Stored> {
        let modified = fs::metadata(&self.path).and_then(|m| m.modified()).ok();
        let mut stored = lock(&self.stored);
        if modified != stored.1 {
            match read(&self.path) {
                Ok(now) => {
                    if now != stored.0 {
                        lock(&self.sessions).clear();
                    }
                    *stored = (now, modified);
                }
                Err(e) => tracing::warn!("the admin password file cannot be read: {e}"),
            }
        }
        stored.0.clone()
    }

    /// Sets the first password, unless one is set already. Returns whether it did.
    pub(crate) fn set_initial(&self, password: &str) -> Result<bool, AuthError> {
        if self.is_set() {
            return Ok(false);
        }
        self.set(password)?;
        Ok(true)
    }

    /// Sets the password and signs every session out.
    pub(crate) fn set(&self, password: &str) -> Result<(), AuthError> {
        let chars = password.chars().count();
        if chars < MIN_PASSWORD {
            return Err(AuthError::Rejected(format!("Use at least {MIN_PASSWORD} characters.")));
        }
        if password.len() > MAX_PASSWORD {
            return Err(AuthError::Rejected("That password is too long.".into()));
        }
        let mut salt = [0u8; SALT_LEN];
        self.rng.fill(&mut salt).map_err(|_| AuthError::Io(io::Error::other("no random numbers")))?;
        let mut hash = [0u8; HASH_LEN];
        pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA512, iterations(ITERATIONS), &salt, password.as_bytes(), &mut hash);
        let stored = Stored { iterations: ITERATIONS, salt: B64.encode(salt), hash: B64.encode(hash) };
        save(&self.path, &stored).map_err(AuthError::Io)?;
        let modified = fs::metadata(&self.path).and_then(|m| m.modified()).ok();
        *lock(&self.stored) = (Some(stored), modified);
        lock(&self.sessions).clear();
        Ok(())
    }

    /// Checks `password` for a sign-in from `from`. Wrong ones count against
    /// that address; while it has to wait, nothing is checked at all.
    pub(crate) async fn check(self: &Arc<Self>, password: String, from: IpAddr) -> Result<bool, AuthError> {
        if let Some(wait) = self.must_wait(from) {
            return Err(AuthError::Wait(wait));
        }
        let Some(stored) = self.refresh() else { return Ok(false) };
        let _one_at_a_time = self.checking.lock().await;
        let right = tokio::task::spawn_blocking(move || verify(&stored, &password)).await.unwrap_or(false);
        let mut failures = lock(&self.failures);
        if right {
            failures.remove(&from);
        } else {
            let now = Instant::now();
            if failures.len() > 4096 {
                failures.retain(|_, f| f.wait_until > now);
            }
            let entry = failures.entry(from).or_insert(Failures { count: 0, wait_until: now });
            entry.count += 1;
            if entry.count >= FREE_TRIES {
                let doubling = entry.count - FREE_TRIES;
                let wait = Duration::from_secs(1u64 << doubling.min(16)).min(MAX_WAIT);
                entry.wait_until = now + wait;
            }
        }
        Ok(right)
    }

    fn must_wait(&self, from: IpAddr) -> Option<Duration> {
        let failures = lock(&self.failures);
        let entry = failures.get(&from)?;
        entry.wait_until.checked_duration_since(Instant::now()).filter(|w| !w.is_zero())
    }

    /// A new session's token: 256 random bits.
    pub(crate) fn start_session(&self) -> Option<String> {
        let mut bytes = [0u8; 32];
        self.rng.fill(&mut bytes).ok()?;
        let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let now = Instant::now();
        let mut sessions = lock(&self.sessions);
        sessions.retain(|_, s| alive(s, now));
        while sessions.len() >= MAX_SESSIONS {
            let oldest = sessions.iter().min_by_key(|(_, s)| s.used).map(|(t, _)| t.clone())?;
            sessions.remove(&oldest);
        }
        sessions.insert(token.clone(), Session { created: now, used: now });
        Some(token)
    }

    /// Whether `token` is a live session; using it keeps it alive.
    pub(crate) fn session(&self, token: &str) -> bool {
        self.refresh();
        let now = Instant::now();
        let mut sessions = lock(&self.sessions);
        match sessions.get_mut(token) {
            Some(session) if alive(session, now) => {
                session.used = now;
                true
            }
            Some(_) => {
                sessions.remove(token);
                false
            }
            None => false,
        }
    }

    pub(crate) fn end_session(&self, token: &str) {
        lock(&self.sessions).remove(token);
    }
}

fn read(path: &Path) -> io::Result<Option<Stored>> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice::<Stored>(&bytes)
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{}: {e}", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn alive(session: &Session, now: Instant) -> bool {
    now.duration_since(session.used) < SESSION_IDLE && now.duration_since(session.created) < SESSION_MAX
}

fn iterations(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).unwrap_or(NonZeroU32::MIN)
}

fn verify(stored: &Stored, password: &str) -> bool {
    let (Ok(salt), Ok(hash)) = (B64.decode(&stored.salt), B64.decode(&stored.hash)) else { return false };
    if password.len() > MAX_PASSWORD {
        return false;
    }
    pbkdf2::verify(pbkdf2::PBKDF2_HMAC_SHA512, iterations(stored.iterations), &salt, password.as_bytes(), &hash).is_ok()
}

/// Writes the hash to a new file beside the old one, readable by this
/// program's account alone, then puts it in place.
fn save(path: &Path, stored: &Stored) -> io::Result<()> {
    let text = serde_json::to_vec_pretty(stored).map_err(io::Error::other)?;
    let new = path.with_extension("json.new");
    let _ = fs::remove_file(&new);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&new)?;
    file.write_all(&text)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&new, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("captun-web-auth-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn a_password_is_kept_as_a_hash_and_checked() {
        let dir = temp_dir("hash");
        let auth = Arc::new(Auth::load(&dir).unwrap());
        assert!(!auth.is_set());
        assert!(matches!(auth.set("short"), Err(AuthError::Rejected(_))), "too short");
        assert!(auth.set_initial("correct horse battery").unwrap());
        assert!(!auth.set_initial("something else entirely").unwrap(), "only the first time");
        let saved = fs::read_to_string(dir.join(FILE)).unwrap();
        assert!(!saved.contains("correct horse"), "never the password itself: {saved}");
        let from: IpAddr = "192.0.2.7".parse().unwrap();
        assert!(auth.check("correct horse battery".into(), from).await.unwrap());
        assert!(!auth.check("wrong".into(), from).await.unwrap());
        // Read back by a new run.
        let again = Arc::new(Auth::load(&dir).unwrap());
        assert!(again.check("correct horse battery".into(), from).await.unwrap());
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn wrong_passwords_lock_that_address_out_for_a_while() {
        let dir = temp_dir("lockout");
        let auth = Arc::new(Auth::load(&dir).unwrap());
        auth.set("correct horse battery").unwrap();
        let from: IpAddr = "192.0.2.8".parse().unwrap();
        for _ in 0..FREE_TRIES {
            assert!(!auth.check("nope nope".into(), from).await.unwrap());
        }
        assert!(matches!(auth.check("correct horse battery".into(), from).await, Err(AuthError::Wait(_))), "even the right one waits");
        let other: IpAddr = "192.0.2.9".parse().unwrap();
        assert!(auth.check("correct horse battery".into(), other).await.unwrap(), "other addresses are not held");
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_password_set_from_the_command_line_is_taken_at_once() {
        let dir = temp_dir("cli");
        let serving = Arc::new(Auth::load(&dir).unwrap());
        serving.set("first password here").unwrap();
        let session = serving.start_session().unwrap();
        // Another run of the program, as `--set-password` is.
        std::thread::sleep(Duration::from_millis(20));
        Auth::load(&dir).unwrap().set("second password here").unwrap();
        let from: IpAddr = "192.0.2.10".parse().unwrap();
        assert!(serving.check("second password here".into(), from).await.unwrap(), "the new one works");
        assert!(!serving.check("first password here".into(), from).await.unwrap(), "the old one no longer");
        assert!(!serving.session(&session), "everyone signed out");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sessions_are_random_and_end() {
        let dir = temp_dir("sessions");
        let auth = Auth::load(&dir).unwrap();
        let a = auth.start_session().unwrap();
        let b = auth.start_session().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), 64);
        assert!(auth.session(&a) && auth.session(&b));
        assert!(!auth.session("0000"), "made-up tokens are not sessions");
        auth.end_session(&a);
        assert!(!auth.session(&a));
        auth.set("a new password here").unwrap();
        assert!(!auth.session(&b), "a new password signs everyone out");
        fs::remove_dir_all(dir).unwrap();
    }
}
