//! Hand-written declarations of the NSS functions we use.
//!
//! Written by hand instead of with bindgen, so building needs neither
//! libclang nor the NSS headers. Layouts and constants were checked against
//! NSS 3.124 headers (`secitem`/`certt.h`/`pkcs11t.h`); NSS keeps its ABI
//! stable. Linking is set up by build.rs: libnss3 (NSS_*, PK11_*, CERT_*,
//! SECKEY_*), libnssutil3 (PORT_*) and libnspr4 (PR_*).
//!
//! Minimum NSS version: 3.44 (CERT_GetCertificateDer).

#![allow(non_camel_case_types, non_snake_case)]

use std::ffi::{CStr, c_char, c_int, c_uint, c_ulong, c_void};
use std::marker::{PhantomData, PhantomPinned};

pub type SECStatus = c_int;
pub const SEC_SUCCESS: SECStatus = 0;

pub type PRBool = c_int;
pub const PR_FALSE: PRBool = 0;

pub type PRErrorCode = i32;

/// `CK_MECHANISM_TYPE`, `CK_ULONG`: `unsigned long` in PKCS#11 on Unix.
pub type CK_MECHANISM_TYPE = c_ulong;
pub type CK_ULONG = c_ulong;

pub const CKM_RSA_PKCS: CK_MECHANISM_TYPE = 0x0000_0001;
pub const CKM_RSA_PKCS_PSS: CK_MECHANISM_TYPE = 0x0000_000D;
pub const CKM_ECDSA: CK_MECHANISM_TYPE = 0x0000_1041;
pub const CKM_SHA256: CK_MECHANISM_TYPE = 0x0000_0250;
pub const CKM_SHA384: CK_MECHANISM_TYPE = 0x0000_0260;
pub const CKM_SHA512: CK_MECHANISM_TYPE = 0x0000_0270;
pub const CKG_MGF1_SHA256: CK_ULONG = 0x0000_0002;
pub const CKG_MGF1_SHA384: CK_ULONG = 0x0000_0003;
pub const CKG_MGF1_SHA512: CK_ULONG = 0x0000_0004;

/// `KeyType` (keythi.h)
pub type KeyType = c_int;
pub const RSA_KEY: KeyType = 1;
pub const EC_KEY: KeyType = 6;
pub const RSA_PSS_KEY: KeyType = 7;

/// `PK11CertListType` (secmodt.h)
pub type PK11CertListType = c_int;
/// One instance of every certificate that has a private key.
pub const PK11_CERT_LIST_USER_UNIQUE: PK11CertListType = 5;

/// `SECCertUsage` (certt.h)
pub type SECCertUsage = c_int;
pub const CERT_USAGE_SSL_CLIENT: SECCertUsage = 0;

/// NSS_Initialize flags (nss.h)
pub const NSS_INIT_READONLY: u32 = 0x1;
pub const NSS_INIT_NOROOTINIT: u32 = 0x10;

/// `SECItemType::siBuffer`
pub const SI_BUFFER: c_int = 0;

#[repr(C)]
pub struct SECItem {
    pub type_: c_int,
    pub data: *mut u8,
    pub len: c_uint,
}

impl SECItem {
    pub fn empty() -> Self {
        SECItem {
            type_: SI_BUFFER,
            data: std::ptr::null_mut(),
            len: 0,
        }
    }

    /// An item pointing at `bytes`. NSS only reads through it.
    pub fn borrowed(bytes: &[u8]) -> Self {
        SECItem {
            type_: SI_BUFFER,
            data: bytes.as_ptr().cast_mut(),
            len: bytes.len() as c_uint,
        }
    }

    /// # Safety
    /// `data`/`len` must describe valid memory for the returned lifetime.
    pub unsafe fn as_slice<'a>(&self) -> &'a [u8] {
        if self.data.is_null() || self.len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.data, self.len as usize) }
        }
    }
}

#[repr(C)]
pub struct PRCList {
    pub next: *mut PRCList,
    pub prev: *mut PRCList,
}

#[repr(C)]
pub struct CERTCertListNode {
    pub links: PRCList,
    pub cert: *mut CERTCertificate,
    pub app_data: *mut c_void,
}

#[repr(C)]
pub struct CERTCertList {
    pub list: PRCList,
    pub arena: *mut c_void,
}

#[repr(C)]
pub struct CERTCertificateList {
    pub certs: *mut SECItem,
    pub len: c_int,
    pub arena: *mut c_void,
}

#[repr(C)]
pub struct CK_RSA_PKCS_PSS_PARAMS {
    pub hash_alg: CK_MECHANISM_TYPE,
    pub mgf: CK_ULONG,
    pub s_len: CK_ULONG,
}

macro_rules! opaque {
    ($($name:ident),*) => {$(
        #[repr(C)]
        pub struct $name {
            _data: [u8; 0],
            _marker: PhantomData<(*mut u8, PhantomPinned)>,
        }
    )*};
}

opaque!(CERTCertificate, SECKEYPrivateKey, PK11SlotInfo);

pub type PK11PasswordFunc =
    Option<unsafe extern "C" fn(*mut PK11SlotInfo, PRBool, *mut c_void) -> *mut c_char>;

unsafe extern "C" {
    pub fn NSS_Initialize(
        configdir: *const c_char,
        cert_prefix: *const c_char,
        key_prefix: *const c_char,
        secmod_name: *const c_char,
        flags: u32,
    ) -> SECStatus;
    pub fn NSS_Shutdown() -> SECStatus;

    pub fn PK11_SetPasswordFunc(func: PK11PasswordFunc);
    pub fn PK11_ListCerts(type_: PK11CertListType, pwarg: *mut c_void) -> *mut CERTCertList;
    pub fn PK11_FindKeyByAnyCert(
        cert: *mut CERTCertificate,
        wincx: *mut c_void,
    ) -> *mut SECKEYPrivateKey;
    pub fn PK11_SignatureLen(key: *mut SECKEYPrivateKey) -> c_int;
    pub fn PK11_GetSlotFromPrivateKey(key: *mut SECKEYPrivateKey) -> *mut PK11SlotInfo;
    pub fn PK11_FreeSlot(slot: *mut PK11SlotInfo);
    pub fn PK11_DoesMechanism(slot: *mut PK11SlotInfo, mechanism: CK_MECHANISM_TYPE) -> PRBool;
    pub fn PK11_GetTokenName(slot: *mut PK11SlotInfo) -> *mut c_char;
    pub fn PK11_SignWithMechanism(
        key: *mut SECKEYPrivateKey,
        mechanism: CK_MECHANISM_TYPE,
        param: *const SECItem,
        sig: *mut SECItem,
        hash: *const SECItem,
    ) -> SECStatus;

    pub fn CERT_DestroyCertList(list: *mut CERTCertList);
    pub fn CERT_DupCertificate(cert: *mut CERTCertificate) -> *mut CERTCertificate;
    pub fn CERT_DestroyCertificate(cert: *mut CERTCertificate);
    pub fn CERT_GetCertificateDer(cert: *const CERTCertificate, der: *mut SECItem) -> SECStatus;
    pub fn CERT_CertChainFromCert(
        cert: *mut CERTCertificate,
        usage: SECCertUsage,
        include_root: PRBool,
    ) -> *mut CERTCertificateList;
    pub fn CERT_DestroyCertificateList(list: *mut CERTCertificateList);

    pub fn SECKEY_DestroyPrivateKey(key: *mut SECKEYPrivateKey);
    pub fn SECKEY_GetPrivateKeyType(key: *const SECKEYPrivateKey) -> KeyType;

    pub fn PORT_GetError() -> c_int;
    pub fn PORT_Strdup(s: *const c_char) -> *mut c_char;

    pub fn PR_ErrorToName(code: PRErrorCode) -> *const c_char;
    pub fn PR_ErrorToString(code: PRErrorCode, language: u32) -> *const c_char;
}

/// Copy a C string owned by NSS (may be NULL).
///
/// # Safety
/// `ptr` must be NULL or a valid NUL-terminated string.
pub unsafe fn string_from(ptr: *const c_char) -> String {
    if ptr.is_null() {
        String::new()
    } else {
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }
}

/// The last NSS error of this thread, e.g.
/// `SEC_ERROR_BAD_DATABASE (-8174): security library: bad database.`
pub fn last_error() -> String {
    // SAFETY: plain error-code lookups; NSPR returns static strings or NULL.
    unsafe {
        let code = PORT_GetError();
        if code == 0 {
            return "no NSS error code set".to_string();
        }
        let name = string_from(PR_ErrorToName(code));
        let text = string_from(PR_ErrorToString(code, 0));
        let name = if name.is_empty() {
            "unknown NSS error".to_string()
        } else {
            name
        };
        if text.is_empty() {
            format!("{name} ({code})")
        } else {
            format!("{name} ({code}): {text}")
        }
    }
}
