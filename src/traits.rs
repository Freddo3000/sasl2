use std::ffi::CStr;
use sasl2_sys::prelude::sasl_errdetail;
use crate::{SaslOutcome, SaslStatus};

pub trait SaslSecLayer {
    fn encode(&self, data: &[u8]) -> SaslOutcome;
    fn decode(&self, data: &[u8]) -> SaslOutcome;
}

pub trait SaslConn {
    /// This returns a list of mechanisms in a string
    ///
    /// # Parameters
    /// `user`
    /// : restricts mechanisms to those available to that user (may be `None`, not used for client
    ///   case)
    ///
    /// `prefix`
    /// : appended to beginning of result
    ///
    /// `sep`
    /// : appended between mechanisms
    ///
    /// `suffix`
    /// : appended to end of result
    /// # Returns
    /// `Ok((String, usize))`
    /// : String containing mechanisms found, and number of them
    ///
    /// `Err(SaslStatus::NoMem)`
    /// : Not enough memory
    ///
    /// `Err(SaslStatus::NoMech)`
    /// : No enabled mechanisms
    fn list_mechs(
        &self,
        user: Option<&str>,
        prefix: &str,
        sep: &str,
        suffix: &str,
    ) -> Result<(String, usize), SaslStatus>;

    /// get detail about the last error that occurred on a connection
    /// text is sanitized so it's suitable to send over the wire
    /// (e.g., no distinction between `SaslStatus:BadAuth` and `SaslStatus:Nouser`)
    ///
    /// ## Returns
    /// The error message in UTF-8 (only the US-ASCII subset permitted if no `SaslCallbackType::LANGUAGE`
    /// callback is present)
    fn errdetail(&self) -> String;
}