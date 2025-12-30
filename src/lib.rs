extern crate core;

pub mod callback;
#[cfg(feature = "client")]
pub mod client;
#[cfg(feature = "server")]
pub mod server;
pub mod utils;
pub mod traits;
pub(crate) mod secret;
#[cfg(test)]
mod testing;

use num_enum::{IntoPrimitive, TryFromPrimitive};
use sasl2_sys::prelude::*;
use std::collections::BTreeMap;
use std::ffi::{CString, c_char, CStr};
use std::fmt::Display;
use std::ptr;
use strum::Display;
use crate::client::SaslInteract;

/// Outcomes of the step and start functions for [`server::SaslClient`] and [`server::SaslServer`]
/// respectively
#[derive(Debug)]
pub enum SaslOutcome<'a, O, T, C> {
    /// Success with optional data to be passed to the peer
    Ok(Option<O>),
    /// Negotiation incomplete
    Continue(O),
    /// Interaction needed
    #[cfg(feature = "client")]
    Interact(Vec<SaslInteract<'a, T, C>>),
    /// Unexpected status code encountered
    Error(SaslStatus),
}

/// Logging levels for use with the logging callback function.
#[derive(Clone, Copy, Debug, TryFromPrimitive, Display, IntoPrimitive)]
#[repr(isize)]
pub enum SaslLogLevel {
    /// don't log anything
    None = SASL_LOG_NONE as isize,
    /// log unusual errors (default)
    Err = SASL_LOG_ERR as isize,
    /// log all authentication failures
    Fail = SASL_LOG_FAIL as isize,
    /// log non-fatal warnings
    Warn = SASL_LOG_WARN as isize,
    /// more verbose than `SaslLogLevel::Warn`
    Note = SASL_LOG_NOTE as isize,
    /// more verbose than `SaslLogLevel::Note`
    Debug = SASL_LOG_DEBUG as isize,
    /// traces of internal protocols
    Trace = SASL_LOG_TRACE as isize,
    /// traces of internal protocols, including passwords
    Pass = SASL_LOG_PASS as isize,
}

#[repr(isize)]
#[derive(Copy, Clone, Debug, TryFromPrimitive)]
pub enum SaslStatus {
    /// successful result
    Ok = SASL_OK as isize,
    /// another step is needed in authentication
    Continue = SASL_CONTINUE as isize,
    /// needs user interaction
    Interact = SASL_INTERACT as isize,

    /// generic failure
    Fail = SASL_FAIL as isize,
    /// memory shortage failure
    NoMem = SASL_NOMEM as isize,
    /// overflowed buffer
    BufOver = SASL_BUFOVER as isize,
    /// mechanism not supported
    NoMech = SASL_NOMECH as isize,
    /// bad protocol / cancel
    BadProt = SASL_BADPROT as isize,
    /// can't request info until later in exchange
    NotDone = SASL_NOTDONE as isize,
    /// invalid parameter supplied
    BadParam = SASL_BADPARAM as isize,
    /// transient failure (e.g., weak key)
    TryAgain = SASL_TRYAGAIN as isize,
    /// integrity check failed
    BadMac = SASL_BADMAC as isize,
    /// SASL library not initialized
    NotInit = SASL_NOTINIT as isize,

    // Client specific errors
    /// server failed mutual authentication step
    BadServ = SASL_BADSERV as isize,
    /// mechanism doesn't support requested feature
    WrongMech = SASL_WRONGMECH as isize,

    // Server-specific errors
    /// authentication failure
    BadAuth = SASL_BADAUTH as isize,
    /// authorization failure
    NoAuthZ = SASL_NOAUTHZ as isize,
    /// mechanism too weak for this user
    TooWeak = SASL_TOOWEAK as isize,
    /// encryption needed to use mechanism
    Encrypt = SASL_ENCRYPT as isize,
    /// One time use of a plaintext password will enable requested mechanism for user
    Trans = SASL_TRANS as isize,
    /// passphrase expired, has to be reset
    Expired = SASL_EXPIRED as isize,
    /// account disabled
    Disabled = SASL_DISABLED as isize,
    /// user not found
    NoUser = SASL_NOUSER as isize,
    /// version mismatch with plug-in
    BadVers = SASL_BADVERS as isize,
    /// remote authentication server unavailable
    Unavailable = SASL_UNAVAIL as isize,
    /// user exists, but no verifier for user
    NoVerify = SASL_NOVERIFY as isize,

    // Password-specific errors
    /// passphrase locked
    PwLock = SASL_PWLOCK as isize,
    /// requested change was not needed
    NoChange = SASL_NOCHANGE as isize,
    /// passphrase is too weak for security policy
    WeakPass = SASL_WEAKPASS as isize,
    /// user supplied passwords not permitted
    NoUserPass = SASL_NOUSERPASS as isize,
    /// sasl_setpass needs old password in order to perform password change
    NeedOldPasswd = SASL_NEED_OLD_PASSWD as isize,
    /// a property can't be stored, because of some constrains/policy violation
    ConstraintViolation = SASL_CONSTRAINT_VIOLAT as isize,

    // Other errors
    /// channel binding failure
    BadBinding = SASL_BADBINDING as isize,
    //ConfigErr = SASL_CONFIGERR
}
impl Display for SaslStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let out_lang = ptr::null_mut();
        let s = unsafe { CStr::from_ptr(sasl_errstring(*self as i32, ptr::null(), out_lang)) };

        write!(f, "{}", s.to_string_lossy().to_string())
    }
}
impl SaslStatus {
    /// Translate an `SaslStatus` into a string
    ///
    /// # Parameters
    /// `languages`
    /// : List of RFC 1766 languages
    ///
    /// # Returns
    /// A tuple containing the string, and the chosen language.
    pub fn err_string(&self, languages: &[&str]) -> (String, String) {
        let languages = if languages.is_empty() {
            CString::new(languages.join(",")).ok()
        } else {
            None
        };

        let ptr = languages
            .as_ref()
            .map(|l| l.as_ptr())
            .unwrap_or(ptr::null());

        let mut outlang_ptr: *const c_char = ptr::null();

        let (out, out_lang) = unsafe {
            let out = CStr::from_ptr(sasl_errstring(
                *self as i32,
                ptr,
                &mut outlang_ptr,
            ));
            (out, CStr::from_ptr(outlang_ptr))
        };

        (out.to_string_lossy().to_string(), out_lang.to_string_lossy().to_string())
    }
    /// Checks if status is `SaslStatus::Ok`
    /// # Returns
    /// `true`
    /// : Is `SaslStatus::Ok`
    ///
    /// `false`
    /// : Is not `SaslStatus::Ok`
    pub fn is_ok(&self) -> bool {
        match self {
            SaslStatus::Ok => true,
            _ => false,
        }
    }
}

bitflags::bitflags! {
    /// usage flags provided to sasl_server_new and sasl_client_new:
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
    pub struct SaslUsage: usize {
        /// server supports data on success
        const SUCCESS_DATA = SASL_SUCCESS_DATA as usize;
        /// require a mech that allows proxying
        const NEED_PROXY = SASL_NEED_PROXY as usize;
        /// require a mech that can do HTTP auth
        const NEED_HTTP = SASL_NEED_HTTP as usize;
    }
}

bitflags::bitflags! {
    /// These are the various security flags apps can specify.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct SaslSec: u32 {
        /// don't permit mechanisms susceptible to simple passive attack (e.g., PLAIN, LOGIN)
        const NOPLAINTEXT = SASL_SEC_NOPLAINTEXT as u32;
        /// protection from active (non-dictionary) attacks during authentication exchange.
        /// Authenticates server.
        const NOACTIVE = SASL_SEC_NOACTIVE as u32;
        /// don't permit mechanisms susceptible to passive dictionary attack
        const NODICTIONARY  = SASL_SEC_NODICTIONARY as u32;
        /// require forward secrecy between sessions (breaking one won't help break next)
        const FORWARD_SECRECY = SASL_SEC_FORWARD_SECRECY as u32;
        /// don't permit mechanisms that allow anonymous login
        const NOANONYMOUS = SASL_SEC_NOANONYMOUS as u32;
        /// require mechanisms which pass client credentials, and allow mechanisms which can pass
        /// credentials to do so
        const PASS_CREDENTIALS = SASL_SEC_PASS_CREDENTIALS as u32;
        /// require mechanisms which provide mutual authentication
        const MUTUAL_AUTH = SASL_SEC_MUTUAL_AUTH as u32;
        const MAXIMUM = SASL_SEC_MAXIMUM as u32;
    }
}

pub struct SaslSecurityProperties {
    cstruct: sasl_security_properties_t,
    kv: BTreeMap<CString, CString>,
    names: Vec<*const c_char>,
    values: Vec<*const c_char>,
}
impl SaslSecurityProperties {
    pub fn new(min_ssf: u32, max_ssf: u32, maxbufsize: u32, security_flags: SaslSec) -> Self {
        let mut names = vec![ptr::null()];
        let mut values = vec![ptr::null()];
        Self {
            cstruct: sasl_security_properties {
                min_ssf,
                max_ssf,
                maxbufsize,
                security_flags: security_flags.bits(),
                property_names: names.as_mut_ptr(),
                property_values: values.as_mut_ptr(),
            },
            kv: BTreeMap::new(),
            names,
            values,
        }
    }
    pub fn get_security_flags(&self) -> SaslSec {
        SaslSec::from_bits_truncate(self.cstruct.security_flags)
    }
    pub fn get_maxbufsize(&self) -> u32 {
        self.cstruct.maxbufsize
    }
    pub fn get_max_ssf(&self) -> u32 {
        self.cstruct.max_ssf
    }
    pub fn get_min_ssf(&self) -> u32 {
        self.cstruct.min_ssf
    }
    pub fn get_property_names(&self) -> Vec<&str> {
        self.kv
            .keys()
            .map(|k| k.to_str().expect("invalid UTF-8"))
            .collect()
    }

    pub fn set_property(&mut self, key: &str, value: &str) -> Option<CString> {
        let key_c = CString::new(key).unwrap();
        let val_c = CString::new(value).unwrap();

        let res = self.kv.insert(key_c, val_c);

        self.names = self.kv.keys().map(|k| k.as_ptr()).collect();
        self.values = self.kv.values().map(|v| v.as_ptr()).collect();
        self.names.push(ptr::null());
        self.values.push(ptr::null());

        self.cstruct.property_names = self.names.as_mut_ptr();
        self.cstruct.property_values = self.values.as_mut_ptr();

        res
    }

    pub fn remove_property(&mut self, key: &str) -> Option<CString> {
        let key_c = CString::new(key).unwrap();

        let res = self.kv.remove(&key_c);

        self.names = self.kv.keys().map(|k| k.as_ptr()).collect();
        self.values = self.kv.values().map(|v| v.as_ptr()).collect();
        self.names.push(ptr::null());
        self.values.push(ptr::null());

        self.cstruct.property_names = self.names.as_mut_ptr();
        self.cstruct.property_values = self.values.as_mut_ptr();

        res
    }

    pub fn as_c_struct(&self) -> &sasl_security_properties_t {
        &self.cstruct
    }

    pub fn as_mut_c_struct(&mut self) -> &mut sasl_security_properties_t {
        &mut self.cstruct
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn test_add_properties() {
        let mut props = SaslSecurityProperties::new(1, 5, 1024, SaslSec::empty());

        // Add first property
        props.set_property("key1", "value1");
        let names = props.get_property_names();
        assert_eq!(names, vec!["key1"]);

        // Add second property
        props.set_property("key2", "value2");
        let names = props.get_property_names();
        assert_eq!(names, vec!["key1", "key2"]);

        // Check underlying C pointers
        let c_names = props.as_c_struct().property_names;
        let c_values = props.as_c_struct().property_values;

        unsafe {
            let n0 = CStr::from_ptr(*c_names).to_str().unwrap();
            let n1 = CStr::from_ptr(*c_names.add(1)).to_str().unwrap();
            let n2 = *c_names.add(2); // should be null

            assert_eq!(n0, "key1");
            assert_eq!(n1, "key2");
            assert!(n2.is_null());

            let v0 = CStr::from_ptr(*c_values).to_str().unwrap();
            let v1 = CStr::from_ptr(*c_values.add(1)).to_str().unwrap();
            let v2 = *c_values.add(2);

            assert_eq!(v0, "value1");
            assert_eq!(v1, "value2");
            assert!(v2.is_null());
        }
    }

    #[test]
    fn test_remove_property() {
        let mut props = SaslSecurityProperties::new(1, 5, 1024, SaslSec::empty());

        props.set_property("key1", "value1");
        props.set_property("key2", "value2");
        props.set_property("key3", "value3");

        // Remove middle property
        let removed = props.remove_property("key2");
        assert!(removed.is_some());
        let names = props.get_property_names();
        assert_eq!(names, vec!["key1", "key3"]);

        // Remove non-existent property
        let removed = props.remove_property("does_not_exist");
        assert!(removed.is_none());

        // Remove first property
        let removed = props.remove_property("key1");
        assert!(removed.is_some());
        let names = props.get_property_names();
        assert_eq!(names, vec!["key3"]);

        // Remove last property
        let removed = props.remove_property("key3");
        assert!(removed.is_some());
        let names = props.get_property_names();
        assert_eq!(names.len(), 0); // no properties left
    }

    #[test]
    fn test_update_property() {
        let mut props = SaslSecurityProperties::new(1, 5, 1024, SaslSec::empty());

        props.set_property("key1", "value1");
        let old = props.set_property("key1", "new_value");
        assert!(old.is_some());

        // Check that the value updated
        let c_values = props.as_c_struct().property_values;
        unsafe {
            let v0 = CStr::from_ptr(*c_values).to_str().unwrap();
            assert_eq!(v0, "new_value");
        }
    }

    #[test]
    fn test_security_fields() {
        let sec_flags = SaslSec::MUTUAL_AUTH | SaslSec::NOANONYMOUS;
        let props = SaslSecurityProperties::new(1, 5, 2048, sec_flags);

        assert_eq!(props.get_min_ssf(), 1);
        assert_eq!(props.get_max_ssf(), 5);
        assert_eq!(props.get_maxbufsize(), 2048);
        assert_eq!(props.get_security_flags(), sec_flags);
    }

    #[test]
    fn test_saslstatus_tostring() {
        eprintln!("{}", SaslStatus::Ok);
        eprintln!("{}", SaslStatus::Fail);
        eprintln!("{}", SaslStatus::BufOver);

        eprintln!("{:?}", SaslStatus::Ok.err_string([""].as_ref()));
    }
}
