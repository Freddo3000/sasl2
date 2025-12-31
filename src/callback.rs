use crate::secret::SaslSecret;
use crate::server::SaslSetFlags;
use crate::traits::SaslConn;
use crate::{SaslLogLevel, SaslStatus};
use bitflags::bitflags;
use log::{error, trace};
use num_enum::TryFromPrimitive;
use sasl2_sys::prelude::*;
use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_ulong, c_void};
use std::fmt::Debug;
use std::sync::Mutex;
use std::{mem, ptr};

#[derive(Debug, Clone, Copy)]
#[repr(usize)]
pub enum SaslVerifyType {
    Plugin = SASL_VRFY_PLUGIN as usize,
    Conf = SASL_VRFY_CONF as usize,
    Passwd = SASL_VRFY_PASSWD as usize,
    Other = SASL_VRFY_OTHER as usize,
}

bitflags! {
    #[derive(Debug, Clone, Copy)]
    pub struct SaslCanonUserFlags: u32 {
        const NONE = SASL_CU_NONE;
        const AUTHID = SASL_CU_AUTHID;
        const AUTHZID = SASL_CU_AUTHZID;
        const EXTERNALLY_VERIFIEDY = SASL_CU_EXTERNALLY_VERIFIED;
        const OVERRIDE = SASL_CU_OVERRIDE;
        const ASIS_MASK = SASL_CU_ASIS_MASK;
        const VERIFY_AGAINST_HASH = SASL_CU_VERIFY_AGAINST_HASH;
    }
}

#[derive(Debug)]
pub(crate) struct SaslCallbackContext<T> {
    context: *mut T,
    function: fn() -> c_int,
    strings: Mutex<Vec<CString>>,
    secrets: Mutex<Vec<SaslSecret>>,
}
impl<T> SaslCallbackContext<T> {
    fn new(context: *mut T, function: fn() -> c_int) -> Self {
        SaslCallbackContext {
            context,
            function,
            strings: Default::default(),
            secrets: Default::default(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
#[repr(usize)]
pub enum SaslCallback<T: Debug> {
    /// Client authentication name
    ///
    /// # Parameters
    /// `context`
    /// : Arbitrary context data
    ///
    /// # Returns
    /// `Ok(Some(String))`
    /// : Client authentication name
    /// `Ok(None)`
    /// : Client cancel
    #[cfg(feature = "client")]
    AuthName(Option<fn(context: &T) -> Result<Option<String>, SaslStatus>>) =
        SASL_CB_AUTHNAME as usize,

    /// Client user identity to login as
    ///
    /// # Parameters
    /// `context`
    /// : Arbitrary context data
    ///
    /// # Returns
    /// `Ok(Some(String))`
    /// : Client authentication name
    /// `Ok(None)`
    /// : Client cancel
    #[cfg(feature = "client")]
    User(Option<fn(context: &T) -> Result<Option<String>, SaslStatus>>) = SASL_CB_USER as usize,

    /// [`Vec`] of RFC 1766 language codes in order of preference to be used to
    /// localize client prompts or server error codes
    ///
    /// # Parameters
    /// `context`
    /// : Arbitrary context data
    ///
    /// # Returns
    /// `Ok(Some(String))`
    /// : Client authentication name
    /// `Ok(None)`
    /// : Client cancel
    Language(Option<fn(context: &T) -> Result<Option<String>, SaslStatus>>) =
        SASL_CB_LANGUAGE as usize,

    /// Caller supplied client-nonce primarily for testing purposes
    ///
    /// # Parameters
    /// `context`
    /// : Arbitrary context data
    ///
    /// # Returns
    /// `Ok(Some(String))`
    /// : Client authentication name
    /// `Ok(None)`
    /// : Client cancel
    #[cfg(feature = "client")]
    CNonce(Option<fn(context: &T) -> Result<Option<String>, SaslStatus>>) = SASL_CB_CNONCE as usize,

    /// Get a plaintext password
    ///
    /// # Parameters
    /// `context`
    /// : Arbitrary context data
    ///
    /// # Returns
    /// `Ok(Some(String))`
    /// : Password
    ///
    /// `Ok(None)`
    /// : Client cancel
    #[cfg(feature = "client")]
    Pass(Option<fn(context: &T) -> Result<Option<String>, SaslStatus>>) = SASL_CB_PASS as usize,

    /// Prompt for input in response to a challenge.
    /// # Parameters
    /// `context`
    /// : Arbitrary context data
    ///
    /// `challenge`
    /// : Server challenge
    ///
    /// # Returns
    /// `Ok(Some(String))`
    /// : Result
    ///
    /// `Ok(None)`
    /// : User cancel
    #[cfg(feature = "client")]
    EchoPrompt(
        Option<
            fn(
                context: &T,
                challenge: &str,
                prompt: &str,
                defresult: &str,
            ) -> Result<Option<String>, SaslStatus>,
        >,
    ) = SASL_CB_ECHOPROMPT as usize,

    /// Prompt for input in response to a challenge.
    /// # Parameters
    /// `context`
    /// : Arbitrary context data
    ///
    /// `challenge`
    /// : Server challenge
    ///
    /// # Returns
    /// `Ok(Some(String))`
    /// : Result
    ///
    /// `Ok(None)`
    /// : User cancel
    #[cfg(feature = "client")]
    NoEchoPrompt(
        Option<
            fn(
                context: &T,
                challenge: &str,
                prompt: &str,
                defresult: &str,
            ) -> Result<Option<String>, SaslStatus>,
        >,
    ) = SASL_CB_NOECHOPROMPT as usize,

    /// Prompt (or autoselect) the realm to do authentication in.
    ///
    /// # Parameters
    /// `context`
    /// : Arbitrary context data
    ///
    /// `avail_realms`
    /// : [`Vec`] of available realms, may be empty.
    ///
    /// # Returns
    /// `Ok(Some(String))`
    /// : Realm to authenticate in
    ///
    /// `Ok(None)`
    /// : Attempt authentication in `""`
    #[cfg(feature = "client")]
    GetRealm(
        Option<fn(context: &T, avail_realms: Vec<&str>) -> Result<Option<String>, SaslStatus>>,
    ) = SASL_CB_GETREALM as usize,

    /// end of list
    ListEnd = SASL_CB_LIST_END as usize,

    /// Option reading callback -- this allows a SASL configuration to be encapsulated in the
    /// caller's configuration system. Some implementations may use default config file(s) if this
    /// is omitted. Configuration items may be plugin-specific and are arbitrary strings.
    ///
    /// # Parameters
    /// `context`
    /// : Arbitrary context data
    ///
    /// `plugin`
    /// : Name of plugin, [None] means a general SASL option
    ///
    /// `option`
    /// : Name of option
    ///
    /// # Returns
    /// `Ok(Some(String))`
    /// : Found option
    ///
    /// `Ok(None)`
    /// : Option not found
    ///
    /// [`SaslStatus::Fail`]
    /// : Error
    GetOpt(
        Option<
            fn(
                context: &T,
                plugin: Option<&str>,
                option: &str,
            ) -> Result<Option<String>, SaslStatus>,
        >,
    ) = SASL_CB_GETOPT as usize,

    /// Logging callback -- this allows plugins and the middleware to log operations they perform.
    ///
    /// # Parameters
    /// `context`
    /// : Arbitrary context data
    ///
    /// `level`
    /// : See [`SaslLogLevel`]
    ///
    /// `message`
    /// : Message to log
    ///
    /// # Returns
    /// [`SaslStatus::Ok`]
    /// : No error
    ///
    /// [`SaslStatus::Fail`]
    /// : Error
    Log(Option<fn(context: &T, level: SaslLogLevel, message: &str) -> SaslStatus>) =
        SASL_CB_LOG as usize,

    /// GetPath callback -- this allows applications to specify the colon-separated path to search
    /// for plugins (by default, taken from an implementation-specific location).
    ///
    /// # Parameters
    /// `context`
    /// : Arbitrary context data
    ///
    /// # Returns
    /// `Ok(Vec<String>)`
    /// : Paths to search for plugins
    ///
    /// `Err(`[`SaslStatus::Fail`]`)`
    /// : Error
    #[cfg(feature = "server")]
    GetPath(Option<fn(context: &T) -> Result<Vec<String>, SaslStatus>>) = SASL_CB_GETPATH as usize,

    /// Verify file callback -- this allows applications to check if they want SASL to use files,
    /// file by file.  This is intended to allow applications to sanity check the environment to
    /// make sure plugins or the configuration file can't be written to, etc.
    ///
    /// # Parameters
    /// `context`
    /// : Arbitrary context data
    ///
    /// `file`
    /// : Full path to file to verify
    ///
    /// `type`
    /// : Type of file to verify (see [SaslVerifyType])
    ///
    /// # Returns
    /// [`SaslStatus::Ok`]
    /// : No error (file can be safely used)
    ///
    /// [`SaslStatus::Continue`]
    /// : continue WITHOUT using this file
    ///
    /// [`SaslStatus::Fail`]
    /// : error
    VerifyFile(Option<fn(context: &T, file: &str, type_: SaslVerifyType) -> SaslStatus>) =
        SASL_CB_VERIFYFILE as usize,
    #[cfg(feature = "server")]
    GetConfPath(Option<fn(context: &T) -> Result<String, SaslStatus>>) =
        SASL_CB_GETCONFPATH as usize,
    #[cfg(feature = "server")]
    ProxyPolicy = SASL_CB_PROXY_POLICY as usize,
    #[cfg(feature = "server")]
    ServerUserDBCheckPass(
        Option<
            fn(
                conn: &dyn SaslConn,
                context: &T,
                user: &str,
                pass: &str, /* todo: propctx */
            ) -> SaslStatus,
        >,
    ) = SASL_CB_SERVER_USERDB_CHECKPASS as usize,
    #[cfg(feature = "server")]
    ServerUserDBSetPass(
        Option<
            fn(
                conn: &dyn SaslConn,
                context: &T,
                user: &str,
                pass: &str,
                /* todo: propctx */ flags: SaslSetFlags,
            ),
        >,
    ) = SASL_CB_SERVER_USERDB_SETPASS as usize,
    #[cfg(feature = "server")]
    CanonUser(
        Option<
            fn(
                conn: &dyn SaslConn,
                context: &T,
                in_: &str,
                realm: &str,
            ) -> Result<String, SaslStatus>,
        >,
    ) = SASL_CB_CANON_USER as usize,
}
impl<T: Debug> SaslCallback<T> {
    pub(crate) fn into_c(
        self,
        ctx: *mut T,
    ) -> (sasl_callback_t, Option<*mut SaslCallbackContext<T>>) {
        match self {
            SaslCallback::Log(cb) => cb.map(|cb| {
                let (wrapper, cb) = unsafe {
                    (
                        mem::transmute::<
                            unsafe extern "C" fn(*mut c_void, c_int, *const c_char) -> c_int,
                            unsafe extern "C" fn() -> c_int
                        >(log::<T>),
                        mem::transmute::<
                            fn(&T, SaslLogLevel, &str) -> SaslStatus,
                            fn() -> c_int
                        >(cb),
                    )
                };
                let ctx = Box::into_raw(Box::new(SaslCallbackContext::new(ctx, cb)));
                (sasl_callback_t {
                    id: SASL_CB_LOG,
                    proc_: Some(wrapper),
                    context: ctx as _,
                }, Some(ctx))
            }).unwrap_or((blank_callback(SaslCallbackType::LOG), None)),

            SaslCallback::User(cb) => cb.map(|cb| {
                let (wrapper, cb) = unsafe {
                    (
                        mem::transmute::<
                            unsafe extern "C" fn(*mut c_void, c_int, *mut *const c_char, *mut c_uint) -> c_int,
                            unsafe extern "C" fn() -> c_int
                        >(simple::<T>),
                        mem::transmute::<
                            fn(&T) -> Result<Option<String>, SaslStatus>,
                            fn() -> c_int
                        >(cb),
                    )
                };
                let ctx = Box::into_raw(Box::new(SaslCallbackContext::new(ctx, cb)));
                (sasl_callback_t {
                    id: SASL_CB_USER,
                    proc_: Some(wrapper),
                    context: ctx as _,
                }, Some(ctx))
            }).unwrap_or((blank_callback(SaslCallbackType::USER), None)),

            SaslCallback::AuthName(cb) => cb.map(|cb| {
                let (wrapper, cb) = unsafe {
                    (
                        mem::transmute::<
                            unsafe extern "C" fn(*mut c_void, c_int, *mut *const c_char, *mut c_uint) -> c_int,
                            unsafe extern "C" fn() -> c_int
                        >(simple::<T>),
                        mem::transmute::<
                            fn(&T) -> Result<Option<String>, SaslStatus>,
                            fn() -> c_int
                        >(cb),
                    )
                };
                let ctx = Box::into_raw(Box::new(SaslCallbackContext::new(ctx, cb)));
                (sasl_callback_t {
                    id: SASL_CB_AUTHNAME,
                    proc_: Some(wrapper),
                    context: ctx as _,
                }, Some(ctx))
            }).unwrap_or((blank_callback(SaslCallbackType::AUTHNAME), None)),

            SaslCallback::Language(cb) => cb.map(|cb| {
                let (wrapper, cb) = unsafe {
                    (
                        mem::transmute::<
                            unsafe extern "C" fn(*mut c_void, c_int, *mut *const c_char, *mut c_uint) -> c_int,
                            unsafe extern "C" fn() -> c_int
                        >(simple::<T>),
                        mem::transmute::<
                            fn(&T) -> Result<Option<String>, SaslStatus>,
                            fn() -> c_int
                        >(cb),
                    )
                };
                let ctx = Box::into_raw(Box::new(SaslCallbackContext::new(ctx, cb)));
                (sasl_callback_t {
                    id: SASL_CB_LANGUAGE,
                    proc_: Some(wrapper),
                    context: ctx as _,
                }, Some(ctx))
            }).unwrap_or((blank_callback(SaslCallbackType::LANGUAGE), None)),

            SaslCallback::CNonce(cb) => cb.map(|cb| {
                let (wrapper, cb) = unsafe {
                    (
                        mem::transmute::<
                            unsafe extern "C" fn(*mut c_void, c_int, *mut *const c_char, *mut c_uint) -> c_int,
                            unsafe extern "C" fn() -> c_int
                        >(simple::<T>),
                        mem::transmute::<
                            fn(&T) -> Result<Option<String>, SaslStatus>,
                            fn() -> c_int
                        >(cb),
                    )
                };
                let ctx = Box::into_raw(Box::new(SaslCallbackContext::new(ctx, cb)));
                (sasl_callback_t {
                    id: SASL_CB_CNONCE,
                    proc_: Some(wrapper),
                    context: ctx as _,
                }, Some(ctx))
            }).unwrap_or((blank_callback(SaslCallbackType::CNONCE), None)),

            SaslCallback::Pass(cb) => cb.map(|cb| {
                let (wrapper, cb) = unsafe {
                    (
                        mem::transmute::<
                            unsafe extern "C" fn(*mut sasl_conn_t, *mut c_void, c_int, *mut *mut sasl_secret_t) -> c_int,
                            unsafe extern "C" fn() -> c_int
                        >(get_secret::<T>),
                        mem::transmute::<
                            fn(&T) -> Result<Option<String>, SaslStatus>,
                            fn() -> c_int
                        >(cb),
                    )
                };
                let ctx = Box::into_raw(Box::new(SaslCallbackContext::new(ctx, cb)));
                (sasl_callback_t {
                    id: SASL_CB_PASS,
                    proc_: Some(wrapper),
                    context: ctx as _,
                }, Some(ctx))
            }).unwrap_or((blank_callback(SaslCallbackType::PASS), None)),

            SaslCallback::GetRealm(cb) => cb.map(|cb| {
                let (wrapper, cb) = unsafe {
                    (
                        mem::transmute::<
                            unsafe extern "C" fn(*mut c_void, c_int, *mut *const c_char, *mut *const c_char) -> c_int,
                            unsafe extern "C" fn() -> c_int
                        >(get_realm::<T>),
                        mem::transmute::<
                            fn(&T, Vec<&str>) -> Result<Option<String>, SaslStatus>,
                            fn() -> c_int
                        >(cb),
                    )
                };
                let ctx = Box::into_raw(Box::new(SaslCallbackContext::new(ctx, cb)));
                (sasl_callback_t {
                    id: SASL_CB_GETREALM,
                    proc_: Some(wrapper),
                    context: ctx as _,
                }, Some(ctx))
            }).unwrap_or((blank_callback(SaslCallbackType::GET_REALM), None)),
            _ => unimplemented!()
        }
    }
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy)]
    pub struct SaslCallbackType: u32 {
        /// client authentication name
        const AUTHNAME = SASL_CB_AUTHNAME as u32;
        /// client authentication name
        const USER = SASL_CB_USER as u32;
        /// comma separated list of RFC 1766 language codes in order of preference to be used to
        /// localize client prompts or server error codes
        const LANGUAGE = SASL_CB_LANGUAGE as u32;
        /// client passphrase-based secret
        const PASS = SASL_CB_PASS as u32;
        /// challenge and client enterred result
        const ECHO_PROMPT = SASL_CB_ECHOPROMPT as u32;
        /// challenge and client enterred result
        const NO_ECHO_PROMPT = SASL_CB_NOECHOPROMPT as u32;
        /// realm to attempt authentication in
        const GET_REALM = SASL_CB_GETREALM as u32;
        /// caller supplies client-nonce primarily for testing purposes
        const CNONCE = SASL_CB_CNONCE as u32;
        /// end of list
        const LIST_END = SASL_CB_LIST_END as u32;
        const GET_OPT = SASL_CB_GETOPT as u32;
        const LOG = SASL_CB_LOG as u32;
        const GET_PATH = SASL_CB_GETPATH as u32;
        const VERIFY_FILE = SASL_CB_VERIFYFILE as u32;
        const GET_CONF_PATH = SASL_CB_GETCONFPATH as u32;

        //Server callbacks
        const PROXY_POLICY = SASL_CB_PROXY_POLICY as u32;
        const SERVER_USERDB_CHECK_PASS = SASL_CB_SERVER_USERDB_CHECKPASS as u32;
        const SERVER_USERDB_SET_PASS = SASL_CB_SERVER_USERDB_SETPASS as u32;
        const CANON_USER = SASL_CB_CANON_USER as u32;
    }
}

fn blank_callback(t: SaslCallbackType) -> sasl_callback_t {
    sasl_callback_t {
        id: t.bits() as c_ulong,
        proc_: None,
        context: ptr::null_mut(),
    }
}

pub(crate) fn callbacks_c<T: Debug>(
    callbacks: Vec<SaslCallback<T>>,
    context: *mut T,
) -> (Vec<sasl_callback_t>, Vec<*mut SaslCallbackContext<T>>) {
    let (mut callbacks, contexts): (
        Vec<sasl_callback_t>,
        Vec<Option<*mut SaslCallbackContext<T>>>,
    ) = callbacks.into_iter().map(|c| c.into_c(context)).unzip();
    callbacks.push(sasl_callback_t {
        id: SASL_CB_LIST_END,
        proc_: None,
        context: ptr::null_mut(),
    });
    let contexts = contexts.into_iter().flatten().collect();
    (callbacks, contexts)
}

unsafe extern "C" fn log<T>(context: *mut c_void, level: c_int, message: *const c_char) -> c_int {
    trace!("callback::log");
    if context.is_null() || message.is_null() {
        return SASL_FAIL as c_int;
    }

    let level = match SaslLogLevel::try_from_primitive(level as isize) {
        Ok(level) => level,
        Err(_) => return SASL_FAIL as c_int,
    };
    let (callback, message) = unsafe {
        (
            &*(context as *mut SaslCallbackContext<T>),
            match CStr::from_ptr(message).to_str() {
                Ok(m) => m,
                Err(_) => return SASL_FAIL as c_int,
            },
        )
    };

    unsafe {
        let function = mem::transmute::<fn() -> c_int, fn(&T, SaslLogLevel, &str) -> SaslStatus>(
            callback.function,
        );
        function(&*callback.context, level, message) as c_int
    }
}

unsafe extern "C" fn simple<T>(
    context: *mut c_void,
    id: c_int,
    result: *mut *const c_char,
    len: *mut c_uint,
) -> c_int {
    trace!("callback::simple");
    if context.is_null() {
        return SASL_FAIL as c_int;
    }

    let callback = unsafe { &*(context as *mut SaslCallbackContext<T>) };

    let res = unsafe {
        let function = mem::transmute::<fn() -> c_int, fn(&T) -> Result<Option<String>, SaslStatus>>(
            callback.function,
        );
        match function(&*callback.context) {
            Ok(res) => res,
            Err(e) => return e as c_int,
        }
    };

    if let Some(res) = res {
        let res = CString::new(res).unwrap();
        unsafe {
            if !len.is_null() {
                *len = res.as_bytes().len() as c_uint;
            }
            *result = res.as_ptr();
        }
        match callback.strings.lock() {
            Ok(mut g) => g.push(res),
            Err(e) => {
                error!("callback::simple Failed to lock callback context: {}", e);
                return SaslStatus::Fail as c_int;
            }
        };
    } else {
        unsafe { *result = ptr::null() };
    }

    SaslStatus::Ok as c_int
}

unsafe extern "C" fn get_secret<T>(
    conn: *mut sasl_conn_t,
    context: *mut c_void,
    id: c_int,
    psecret: *mut *mut sasl_secret_t,
) -> c_int {
    trace!("callback::get_secret");
    if context.is_null() {
        return SASL_FAIL as c_int;
    }

    let callback = unsafe { &*(context as *mut SaslCallbackContext<T>) };

    let res = unsafe {
        let function = mem::transmute::<fn() -> c_int, fn(&T) -> Result<Option<String>, SaslStatus>>(
            callback.function,
        );
        match function(&*callback.context) {
            Ok(res) => res,
            Err(e) => return e as c_int,
        }
    };

    if let Some(res) = res {
        let secret = match SaslSecret::new(res.as_bytes()) {
            Some(secret) => secret,
            None => return SaslStatus::Fail as c_int,
        };
        unsafe {
            *psecret = secret.as_ptr();
        }
        match callback.secrets.lock() {
            Ok(mut g) => g.push(secret),
            Err(e) => {
                error!(
                    "callback::get_secret Failed to lock callback context: {}",
                    e
                );
                return SaslStatus::Fail as c_int;
            }
        };
    } else {
        unsafe {
            *psecret = ptr::null_mut();
        }
    }

    SaslStatus::Ok as c_int
}

unsafe extern "C" fn get_realm<T>(
    context: *mut c_void,
    id: c_int,
    availrealms: *mut *const c_char,
    result: *mut *const c_char,
) -> c_int {
    trace!("callback::get_realm");
    if context.is_null() {
        return SASL_FAIL as c_int;
    }

    let mut realms = vec![];
    while !availrealms.is_null() {
        match unsafe { CStr::from_ptr(*availrealms) }.to_str() {
            Ok(r) => realms.push(r),
            Err(e) => error!("callback::get_realm Failed to parse availrealm: {}", e),
        };
    }

    let callback = unsafe { &*(context as *mut SaslCallbackContext<T>) };

    let res = unsafe {
        let function = mem::transmute::<
            fn() -> c_int,
            fn(&T, Vec<&str>) -> Result<Option<String>, SaslStatus>,
        >(callback.function);
        match function(&*callback.context, realms) {
            Ok(res) => res,
            Err(e) => return e as c_int,
        }
    };

    if let Some(res) = res {
        let res = CString::new(res).unwrap();
        unsafe {
            *result = res.as_ptr();
        }
        match callback.strings.lock() {
            Ok(mut g) => g.push(res),
            Err(e) => {
                error!("callback::get_realm Failed to lock callback context: {}", e);
                return SaslStatus::Fail as c_int;
            }
        };
    } else {
        unsafe { *result = ptr::null() };
    }

    SaslStatus::Ok as c_int
}
