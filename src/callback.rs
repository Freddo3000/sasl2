use sasl2_sys::prelude::*;
use crate::{SaslLogLevel, SaslStatus};

bitflags::bitflags! {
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
#[cfg(test)]
pub(super) struct DummySaslCallback;
#[cfg(test)]
impl SaslCallback for DummySaslCallback {
    fn info(&self) -> SaslCallbackType {
        SaslCallbackType::LOG
    }
}

pub(super) fn callback_c(cb: &dyn SaslCallback) {
    let cbt = cb.info();

    if cbt.contains(SaslCallbackType::LOG) {

    }

}

pub trait SaslCallback {
    fn info(&self) -> SaslCallbackType {
        SaslCallbackType::LOG
    }

    /// logging callback -- this allows plugins and the middleware to
    /// log operations they perform.
    ///
    /// ## inputs:
    /// `context`          -- logging context from the callback record
    /// `level`            -- logging level; see `SaslLogLevel`
    /// `message`          -- message to log
    ///
    /// ## returns:
    /// `SaslStatus::Ok`   -- no error
    /// `SaslStatus::Fail` -- error
    fn log(&self, context: String, level: SaslLogLevel, message: String) -> SaslStatus {
        eprintln!("[SASL2] [{level}] {message}");
        SaslStatus::Ok
    }
}

