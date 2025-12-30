use crate::{SaslLogLevel, SaslStatus};
use num_enum::TryFromPrimitive;
use sasl2_sys::prelude::*;
use std::ffi::{c_char, c_int, c_ulong, c_void, CStr};
use std::fmt::Debug;
use std::{mem, ptr};
use std::sync::Mutex;
use bitflags::bitflags;
use crate::server::SaslSetFlags;
use crate::traits::SaslConn;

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
        const NONE = SASL_CU_NONE as u32;
        const AUTHID = SASL_CU_AUTHID as u32;
        const AUTHZID = SASL_CU_AUTHZID as u32;
        const EXTERNALLY_VERIFIEDY = SASL_CU_EXTERNALLY_VERIFIED as u32;
        const OVERRIDE = SASL_CU_OVERRIDE as u32;
        const ASIS_MASK = SASL_CU_ASIS_MASK as u32;
        const VERIFY_AGAINST_HASH = SASL_CU_VERIFY_AGAINST_HASH as u32;
    }
}

#[derive(Debug)]
pub struct SaslCallbackContext<T> {
    context: *mut T,
    function: fn() -> c_int,
}

#[derive(Debug, Clone, Copy)]
#[repr(usize)]
pub enum SaslCallback<T: Debug> {
    #[cfg(feature = "client")]
    AuthName(Option<fn(context: &T) -> Result<String, SaslStatus>>) = SASL_CB_AUTHNAME as usize,
    #[cfg(feature = "client")]
    User(Option<fn(context: &T) -> Result<String, SaslStatus>>) = SASL_CB_USER as usize,
    #[cfg(feature = "client")]
    Language(Option<fn(context: &T) -> Result<String, SaslStatus>>) = SASL_CB_LANGUAGE as usize,
    #[cfg(feature = "client")]
    Pass = SASL_CB_PASS as usize,
    #[cfg(feature = "client")]
    EchoPrompt(Option<fn(context: &T, challenge: &str, prompt: &str, defresult: &str) -> Result<String, SaslStatus>>) = SASL_CB_ECHOPROMPT as usize,
    #[cfg(feature = "client")]
    NoEchoPrompt(Option<fn(context: &T, challenge: &str, prompt: &str, defresult: &str) -> Result<String, SaslStatus>>) = SASL_CB_NOECHOPROMPT as usize,
    #[cfg(feature = "client")]
    GetRealm(Option<fn(context: &T, avail_realms: Vec<&str>) -> Result<String, SaslStatus>>) = SASL_CB_GETREALM as usize,
    #[cfg(feature = "client")]
    CNonce(Option<fn(context: &T) -> Result<String, SaslStatus>>) = SASL_CB_CNONCE as usize,
    ListEnd = SASL_CB_LIST_END as usize,
    GetOpt(Option<fn(context: &T, plugin: &str, option: &str) -> Result<String, SaslStatus>>) = SASL_CB_GETOPT as usize,
    Log(Option<fn(context: &T, level: SaslLogLevel, message: &str) -> SaslStatus>) = SASL_CB_LOG as usize,
    #[cfg(feature = "server")]
    GetPath(Option<fn(context: &T) -> Result<String, SaslStatus>>) = SASL_CB_GETPATH as usize,
    VerifyFile(Option<fn(context: &T, file: &str, type_: SaslVerifyType) -> SaslStatus>) = SASL_CB_VERIFYFILE as usize,
    #[cfg(feature = "server")]
    GetConfPath(Option<fn(context: &T) -> Result<String, SaslStatus>>) = SASL_CB_GETCONFPATH as usize,
    #[cfg(feature = "server")]
    ProxyPolicy = SASL_CB_PROXY_POLICY as usize,
    #[cfg(feature = "server")]
    ServerUserDBCheckPass(Option<fn(conn: &dyn SaslConn, context: &T, user: &str, pass: &str, /* todo: propctx */) -> SaslStatus>) = SASL_CB_SERVER_USERDB_CHECKPASS as usize,
    #[cfg(feature = "server")]
    ServerUserDBSetPass(Option<fn(conn: &dyn SaslConn, context: &T, user: &str, pass: &str, /* todo: propctx */flags: SaslSetFlags)>) = SASL_CB_SERVER_USERDB_SETPASS as usize,
    #[cfg(feature = "server")]
    CanonUser(Option<fn(conn: &dyn SaslConn, context: &T, in_: &str, realm: &str) -> Result<String, SaslStatus>>) = SASL_CB_CANON_USER as usize,
}
impl<T: Debug> SaslCallback<T> {
    pub(crate) fn into_c(self, ctx: *mut T) -> (sasl_callback_t, Option<*mut SaslCallbackContext<T>>) {
        match self {
            #[cfg(feature = "client")]
            SaslCallback::Log(callback) => match callback {
                None => (sasl_callback_t {
                    id: SASL_CB_LOG,
                    proc_: None,
                    context: ptr::null::<T>() as _,
                }, None),
                Some(cb) => {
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
                    let ctx = Box::into_raw(Box::new(SaslCallbackContext { context: ctx, function: cb }));
                    (sasl_callback_t {
                        id: SASL_CB_LOG,
                        proc_: Some(wrapper),
                        context: ctx as _,
                    }, Some(ctx))
                }
            }
            _ => todo!()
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

pub(crate) fn callbacks_c<T: Debug>(
    callbacks: Vec<SaslCallback<T>>,
    context: *mut T
) -> (Vec<sasl_callback_t>, Vec<*mut SaslCallbackContext<T>>) {
    let (mut callbacks, contexts): (Vec<sasl_callback_t>, Vec<Option<*mut SaslCallbackContext<T>>>) = callbacks
        .into_iter()
        .map(|c| c.into_c(context.clone()))
        .unzip();
    callbacks.push(sasl_callback_t {
        id: SASL_CB_LIST_END,
        proc_: None,
        context: ptr::null_mut()
    });
    let contexts = contexts
        .into_iter()
        .flatten()
        .collect();
    (callbacks, contexts)
}

unsafe extern "C" fn log<T>(context: *mut c_void, level: c_int, message: *const c_char) -> c_int {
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
            }
        )
    };

    unsafe {
        let function = mem::transmute::<
            fn() -> c_int,
            fn(&T, SaslLogLevel, &str) -> SaslStatus,
        >(callback.function);
        function(&*callback.context, level, message) as c_int
    }
}
