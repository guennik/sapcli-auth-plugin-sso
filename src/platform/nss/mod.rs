//! NSS backend (Linux and other Unix): certificates and keys from an NSS
//! database, the same store Chromium (`~/.pki/nssdb`) and Firefox (its profile
//! directory) use. Every PKCS#11 module registered in the database, such as
//! OpenSC for smart cards, is visible automatically.
//!
//! * Database: the `nss_db` parameter (or `--nss-db`). With neither, the
//!   default is probed on disk like Chromium (M146+): the legacy
//!   `~/.pki/nssdb` if it exists, else `~/.local/share/pki/nssdb`. Opened
//!   read-only, so it can stay open in Firefox or Chromium at the same time.
//! * Password / PIN: read from the file named by `nss_password_file`. The
//!   tool is never interactive, so without that parameter a token that needs
//!   a password or PIN is an error.

mod ffi;
mod signer;

use std::ffi::{CString, c_char, c_void};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use anyhow::{Context, Result, bail};
use rustls::pki_types::CertificateDer;

use self::signer::NssKey;
use super::{Identity, IdentityStore};
use crate::cert;
use crate::protocol::{PARAM_NSS_DB, PARAM_NSS_PASSWORD_FILE, PluginParameters};
use crate::session::{HttpRequest, HttpResponse};
use crate::transport::rustls::{ClientIdentity, fetch_set_cookies};
use crate::transport::signing::KeystoreSigningKey;

/// NSS initialized for one database. NSS state is global to the process; it is
/// shut down when the last store, identity and key referring to it is gone.
pub(crate) struct Nss {
    db: String,
}

/// The live NSS instance, if any.
static ACTIVE: Mutex<Weak<Nss>> = Mutex::new(Weak::new());

/// Where the password callback gets the password from.
static PASSWORD_FILE: Mutex<Option<PathBuf>> = Mutex::new(None);
/// A token asked for a password and there was no `nss_password_file`. NSS
/// then reports SEC_ERROR_BAD_PASSWORD, which would mislead.
static PASSWORD_MISSING: AtomicBool = AtomicBool::new(false);

/// Did a token need a password while `nss_password_file` was not set?
pub(crate) fn password_was_missing() -> bool {
    PASSWORD_MISSING.load(Ordering::Relaxed)
}

impl Nss {
    fn init(db: &str) -> Result<Arc<Nss>> {
        let mut active = ACTIVE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(nss) = active.upgrade() {
            if nss.db == db {
                return Ok(nss);
            }
            bail!(
                "NSS is already open with {}; cannot open {db} in the same process",
                nss.db
            );
        }

        let configdir = CString::new(db).context("the NSS database path contains a NUL byte")?;
        // SAFETY: valid C strings; NSS copies what it keeps.
        let status = unsafe {
            ffi::NSS_Initialize(
                configdir.as_ptr(),
                c"".as_ptr(),
                c"".as_ptr(),
                c"secmod.db".as_ptr(),
                ffi::NSS_INIT_READONLY | ffi::NSS_INIT_NOROOTINIT,
            )
        };
        if status != ffi::SEC_SUCCESS {
            bail!("cannot open the NSS database {db}: {}", ffi::last_error());
        }
        // SAFETY: registers a plain function pointer.
        unsafe { ffi::PK11_SetPasswordFunc(Some(password_callback)) };

        let nss = Arc::new(Nss { db: db.to_string() });
        *active = Arc::downgrade(&nss);
        Ok(nss)
    }
}

impl Drop for Nss {
    fn drop(&mut self) {
        // SAFETY: no NSS object outlives this (they all hold an Arc<Nss>).
        if unsafe { ffi::NSS_Shutdown() } != ffi::SEC_SUCCESS {
            crate::verbose!("NSS_Shutdown: {}", ffi::last_error());
        }
    }
}

/// An NSS database.
pub struct Store {
    nss: Arc<Nss>,
}

/// A certificate with a private key in the database or on a token.
pub struct NssIdentity {
    cert: *mut ffi::CERTCertificate,
    der: Vec<u8>,
    // Dropped after `cert` is destroyed (Drop::drop runs before the fields).
    nss: Arc<Nss>,
}

impl Drop for NssIdentity {
    fn drop(&mut self) {
        // SAFETY: we own this reference (CERT_DupCertificate).
        unsafe { ffi::CERT_DestroyCertificate(self.cert) }
    }
}

impl Identity for NssIdentity {
    fn cert_der(&self) -> &[u8] {
        &self.der
    }
}

impl NssIdentity {
    /// Leaf plus the intermediates NSS can find in the database (no root).
    /// The server may not know our intermediate CA, so send what we have,
    /// like SChannel does on Windows.
    fn chain(&self) -> Vec<CertificateDer<'static>> {
        let mut chain = vec![CertificateDer::from(self.der.clone())];
        // SAFETY: `self.cert` is live; the list is destroyed below.
        unsafe {
            let list =
                ffi::CERT_CertChainFromCert(self.cert, ffi::CERT_USAGE_SSL_CLIENT, ffi::PR_FALSE);
            if list.is_null() {
                crate::verbose!("Sending only the leaf certificate: {}", ffi::last_error());
                return chain;
            }
            let len = usize::try_from((*list).len).unwrap_or(0);
            let items: &[ffi::SECItem] = if len == 0 || (*list).certs.is_null() {
                &[]
            } else {
                std::slice::from_raw_parts((*list).certs, len)
            };
            if items
                .first()
                .is_some_and(|leaf| leaf.as_slice() == self.der.as_slice())
            {
                chain.extend(
                    items[1..]
                        .iter()
                        .map(|item| CertificateDer::from(item.as_slice().to_vec())),
                );
            }
            ffi::CERT_DestroyCertificateList(list);
        }
        crate::verbose!("Sending {} certificate(s) in the client chain", chain.len());
        chain
    }
}

impl IdentityStore for Store {
    type Identity = NssIdentity;

    fn open(params: &PluginParameters) -> Result<Self> {
        let db = database_from(params.get_non_empty(PARAM_NSS_DB))?;
        let dir = db.split_once(':').map_or(db.as_str(), |(_, path)| path);
        if !Path::new(dir).is_dir() {
            let mut msg = format!("The NSS database directory {dir} does not exist.");
            if let Some(hint) = firefox_hint() {
                msg.push('\n');
                msg.push_str(&hint);
            }
            bail!(msg);
        }

        *PASSWORD_FILE.lock().unwrap_or_else(|e| e.into_inner()) = params
            .get_non_empty(PARAM_NSS_PASSWORD_FILE)
            .map(|p| PathBuf::from(expand_home(p)));

        crate::verbose!("Opening NSS database {db}");
        Ok(Store {
            nss: Nss::init(&db)?,
        })
    }

    fn describe(&self) -> String {
        format!("NSS database {}", self.nss.db)
    }

    fn identities(&self) -> Result<Vec<NssIdentity>> {
        let mut identities = Vec::new();
        // SAFETY: walks the PRCList NSS returns, as the CERT_LIST_* macros do;
        // every certificate we keep is reference-counted with CERT_DupCertificate.
        unsafe {
            let list = ffi::PK11_ListCerts(ffi::PK11_CERT_LIST_USER_UNIQUE, std::ptr::null_mut());
            if list.is_null() {
                bail!(
                    "cannot list the certificates in {}: {}",
                    self.describe(),
                    ffi::last_error()
                );
            }
            let head = &raw mut (*list).list;
            let mut node = (*list).list.next;
            while !node.is_null() && node != head {
                let cert = (*node.cast::<ffi::CERTCertListNode>()).cert;
                let mut der = ffi::SECItem::empty();
                if !cert.is_null()
                    && ffi::CERT_GetCertificateDer(cert, &mut der) == ffi::SEC_SUCCESS
                {
                    identities.push(NssIdentity {
                        der: der.as_slice().to_vec(),
                        cert: ffi::CERT_DupCertificate(cert),
                        nss: Arc::clone(&self.nss),
                    });
                }
                node = (*node).next;
            }
            ffi::CERT_DestroyCertList(list);
        }
        Ok(identities)
    }

    fn fetch_set_cookies(&self, id: &NssIdentity, req: &HttpRequest) -> Result<HttpResponse> {
        let info = cert::parse(&id.der)?;
        let key = NssKey::find(id.cert, Arc::clone(&id.nss))?;
        let key = KeystoreSigningKey::new(Arc::new(key), &info.key)?;
        fetch_set_cookies(
            ClientIdentity {
                chain: id.chain(),
                key: Arc::new(key),
            },
            req,
        )
    }

    fn hint_when_empty(&self) -> Option<String> {
        firefox_hint()
    }
}

/// `nss_db` → NSS config string. With no parameter the default is probed on
/// disk (see [`default_database`]); an explicit path without a
/// `sql:`/`dbm:` prefix gets `sql:`; `~/` is expanded.
pub fn database_from(param: Option<&str>) -> Result<String> {
    let raw = match param {
        Some(db) => db.to_string(),
        None => {
            let home = std::env::var("HOME")
                .context("HOME is not set; name the NSS database with the nss_db parameter")?;
            let legacy_exists = Path::new(&format!("{home}/.pki/nssdb")).is_dir();
            let shared_exists = Path::new(&format!("{home}/.local/share/pki/nssdb")).is_dir();
            return default_database(&home, legacy_exists, shared_exists);
        }
    };
    let (prefix, path) = match raw.split_once(':') {
        Some((prefix @ ("sql" | "dbm" | "extern" | "rdb"), path)) => (prefix, path),
        _ => ("sql", raw.as_str()),
    };
    Ok(format!("{prefix}:{}", expand_home(path)))
}

/// Default NSS database when no `nss_db` is given, matching Chromium's
/// precedence (since M146): the legacy `~/.pki/nssdb` wins when it exists,
/// else the shared-DB default `~/.local/share/pki/nssdb` when it exists. If
/// neither does, there is no database to open — unlike Chromium this tool only
/// reads, so fail with an actionable message instead of a cryptic NSS error.
/// Firefox keeps its database elsewhere, so the error also lists any Firefox
/// profiles found — the same hint [`Store::open`] shows when the database
/// directory is missing (and `hint_when_empty` shows when the database holds
/// no user certificates).
fn default_database(home: &str, legacy_exists: bool, shared_exists: bool) -> Result<String> {
    if legacy_exists {
        Ok(format!("sql:{home}/.pki/nssdb"))
    } else if shared_exists {
        Ok(format!("sql:{home}/.local/share/pki/nssdb"))
    } else {
        let mut msg = format!(
            "no NSS database found at {home}/.pki/nssdb or \
             {home}/.local/share/pki/nssdb; name one with the nss_db parameter"
        );
        if let Some(hint) = firefox_hint() {
            msg.push('\n');
            msg.push_str(&hint);
        }
        bail!("{msg}")
    }
}

fn expand_home(path: &str) -> String {
    match (path.strip_prefix("~/"), std::env::var("HOME")) {
        (Some(rest), Ok(home)) => format!("{home}/{rest}"),
        _ => path.to_string(),
    }
}

/// Firefox keeps its own NSS database in every profile. List the profiles so
/// the user can point `nss_db` at one; never pick one silently.
fn firefox_hint() -> Option<String> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    let mut profiles: Vec<String> = [
        ".mozilla/firefox",
        "snap/firefox/common/.mozilla/firefox",
        ".var/app/org.mozilla.firefox/.mozilla/firefox",
    ]
    .iter()
    .filter_map(|base| std::fs::read_dir(home.join(base)).ok())
    .flatten()
    .flatten()
    .map(|entry| entry.path())
    .filter(|path| path.join("cert9.db").is_file())
    .map(|path| format!("  sql:{}", path.display()))
    .collect();
    if profiles.is_empty() {
        return None;
    }
    profiles.sort();
    Some(format!(
        "Firefox keeps its own NSS database. Firefox profiles found:\n{}\n\
         Use one with the nss_db parameter (or --nss-db).",
        profiles.join("\n")
    ))
}

/// NSS calls this when a token (the database itself, or a smart card) needs
/// a password or PIN. Returns the one from `nss_password_file`, allocated by
/// NSS, or NULL, which makes NSS give up on the token. Never interactive.
unsafe extern "C" fn password_callback(
    slot: *mut ffi::PK11SlotInfo,
    retry: ffi::PRBool,
    _arg: *mut c_void,
) -> *mut c_char {
    // SAFETY: NSS passes a valid slot; the name is copied.
    let token = unsafe { ffi::string_from(ffi::PK11_GetTokenName(slot)) };
    let retry = retry != ffi::PR_FALSE;
    // Never unwind into C.
    let password = std::panic::catch_unwind(|| password_from_file(&token, retry))
        .ok()
        .flatten();
    let Some(password) = password else {
        return std::ptr::null_mut();
    };
    let Ok(password) = CString::new(password) else {
        return std::ptr::null_mut();
    };
    // SAFETY: NSS frees the copy with PORT_Free.
    let copy = unsafe { ffi::PORT_Strdup(password.as_ptr()) };
    let mut bytes = password.into_bytes_with_nul();
    bytes.fill(0);
    copy
}

/// The password or PIN for `token` from `nss_password_file`, or `None` with
/// an error message. There is no prompt and no second attempt.
fn password_from_file(token: &str, retry: bool) -> Option<String> {
    let file = PASSWORD_FILE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let Some(file) = file else {
        PASSWORD_MISSING.store(true, Ordering::Relaxed);
        eprintln!(
            "error: \"{token}\" needs a password or PIN, and this tool does not ask for \
             it. Put it in a file (chmod 600) and name that file in the nss_password_file \
             parameter."
        );
        return None;
    };
    if retry {
        eprintln!(
            "error: the password in {} was not accepted by \"{token}\"",
            file.display()
        );
        return None;
    }
    match read_password_file(&file) {
        Ok(password) => Some(password),
        Err(err) => {
            eprintln!("error: {err:#}");
            None
        }
    }
}

/// First line of the password file. Warns if others can read the file.
fn read_password_file(path: &Path) -> Result<String> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("cannot read nss_password_file {}", path.display()))?;
    if metadata.permissions().mode() & 0o077 != 0 {
        eprintln!(
            "warning: nss_password_file {} is readable by other users; chmod 600 it",
            path.display()
        );
    }
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read nss_password_file {}", path.display()))?;
    Ok(content.lines().next().unwrap_or_default().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_names() {
        assert_eq!(
            database_from(Some("sql:/home/jakub/.pki/nssdb")).unwrap(),
            "sql:/home/jakub/.pki/nssdb"
        );
        assert_eq!(
            database_from(Some("/home/jakub/victorious.default-release")).unwrap(),
            "sql:/home/jakub/victorious.default-release"
        );
        assert_eq!(database_from(Some("dbm:/old/db")).unwrap(), "dbm:/old/db");
        let home = std::env::var("HOME").unwrap();
        assert_eq!(
            database_from(Some("~/.pki/nssdb")).unwrap(),
            format!("sql:{home}/.pki/nssdb")
        );
    }

    #[test]
    fn default_database_matches_chromium_precedence() {
        // Both present → legacy wins (Chromium prefers the existing legacy DB).
        assert_eq!(
            default_database("/home/user", true, true).unwrap(),
            "sql:/home/user/.pki/nssdb"
        );
        // Legacy only.
        assert_eq!(
            default_database("/home/user", true, false).unwrap(),
            "sql:/home/user/.pki/nssdb"
        );
        // Shared only → the M146+ default location.
        assert_eq!(
            default_database("/home/user", false, true).unwrap(),
            "sql:/home/user/.local/share/pki/nssdb"
        );
        // Neither → actionable error naming both locations and the nss_db
        // parameter, not just any error.
        let err = default_database("/home/user", false, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("/home/user/.pki/nssdb"), "{err}");
        assert!(err.contains("/home/user/.local/share/pki/nssdb"), "{err}");
        assert!(err.contains("nss_db"), "{err}");
    }

    #[test]
    fn password_file_takes_the_first_line() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pw");
        std::fs::write(&path, "WILL_WIN\nsecond line\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_password_file(&path).unwrap(), "WILL_WIN");
        assert!(read_password_file(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn missing_database_is_reported() {
        let mut params = PluginParameters::new();
        params.insert(PARAM_NSS_DB, "sql:/nonexistent/jakub/nssdb");
        let err = Store::open(&params).err().unwrap().to_string();
        assert!(
            err.contains("The NSS database directory /nonexistent/jakub/nssdb does not exist"),
            "{err}"
        );
    }
}
