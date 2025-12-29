use crate::callback::{SaslCallback, SaslCallbackType};
use crate::traits::{SaslConn, SaslSecLayer};
use crate::utils::nul_terminated;
use crate::{SaslOutcome, SaslStatus, SaslUsage};
use core::slice;
use num_enum::TryFromPrimitive;
use sasl2_sys::prelude::*;
use std::ffi::{c_char, CStr, CString};
use std::ptr;
use std::ptr::NonNull;
use std::sync::{Arc, Mutex, OnceLock};

static SASL_CLIENT: OnceLock<SaslClient> = OnceLock::new();

#[derive(Debug)]
struct SaslClientInner {
    strings: Vec<CString>,
}
#[derive(Clone, Debug)]
pub struct SaslClient(Arc<SaslClientInner>);

#[derive(Debug)]
pub struct SaslInteract<'a> {
    conn: &'a SaslClientConn,
    interact: &'a mut sasl_interact_t
}
impl SaslInteract<'_> {
    pub fn id(&self) -> SaslCallbackType {
        SaslCallbackType::from_bits_retain(self.interact.id as u32)
    }
    pub fn challenge(&self) -> String {
        unsafe {
            CStr::from_ptr(self.interact.challenge)
        }.to_string_lossy().into_owned()
    }
    pub fn prompt(&self) -> String {
        unsafe {
            CStr::from_ptr(self.interact.prompt)
        }.to_string_lossy().into_owned()
    }
    pub fn default_result(&self) -> String {
        unsafe {
            CStr::from_ptr(self.interact.prompt)
        }.to_string_lossy().into_owned()
    }
    pub fn result<'a>(&self) -> Option<&'a str> {
        if self.interact.result.is_null() {
            return None
        }
        unsafe {
            CStr::from_ptr(self.interact.result as *mut c_char).to_str().ok()
        }
    }
    pub fn set_result(&mut self, result: &str) {
        let s = CString::new(result).unwrap();
        self.interact.len = result.len() as u32;
        self.conn.strings
            .lock()
            .expect("Expected mutex for connection strings")
            .push(s);
    }
}

impl SaslClient {
    pub fn init(callbacks: &dyn SaslCallback) -> SaslClient {
        SASL_CLIENT.get_or_init(|| {
            let res = unsafe { sasl_client_init(ptr::null()) };

            match SaslStatus::try_from_primitive(res as isize).expect("invalid SASL outcome") {
                SaslStatus::Ok => {
                    SaslClient(Arc::new(SaslClientInner {strings: vec![] }))
                },
                e => panic!("invalid SASL outcome: {:?}", e)
            }
        }).clone()
    }

    pub fn get() -> Option<SaslClient> {
        SASL_CLIENT.get().cloned()
    }

    /// initialize a client exchange based on the specified mechanism
    ///
    /// # Arguments
    /// `service`
    /// : registered name of the service using SASL (e.g. "imap")
    ///
    /// `fqdn`
    /// : The fully qualified domain name of the server
    ///
    /// `local_ip`
    /// : Client IPv4/IPv6 domain literal string with port (if `None`, then mechanisms requiring
    ///   IPaddr are disabled)
    ///
    /// `remote_ip`
    /// : Server IPv4/IPv6 domain literal string with port
    ///   (if `None`, then mechanisms requiring IPaddr are disabled)
    /// `prompt_supp`
    /// : list of client interactions supported may also include sasl_getopt_t context & call
    ///   NULL prompt_supp = user/pass via SASL_INTERACT only
    ///   NULL proc = interaction supported via SASL_INTERACT
    /// `flags`
    /// : server usage flags (see `SaslUsageFlags`)
    pub fn new_conn(
        &self,
        service: &str,
        params: SaslClientConnParams,
        prompt_supp: Option<Box<dyn SaslCallback>>,
    ) -> Result<SaslClientConn, SaslStatus> {
        let mut conn: *mut sasl_conn_t = ptr::null_mut();
        let service = CString::new(service).unwrap();
        let fqdn = params.fqdn.map(|v| CString::new(v).unwrap());
        let local_ip = params.local_ip.map(|v| CString::new(v).unwrap());
        let remote_ip = params.remote_ip.map(|v| CString::new(v).unwrap());

        let res = unsafe {
            sasl_client_new(
                service.as_ptr(),
                fqdn.as_ref().map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                local_ip.as_ref().map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                remote_ip.as_ref().map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                ptr::null(),
                params.flags.unwrap_or_default().bits() as u32,
                &mut conn,
            )
        };

        let strings = vec![Some(service), fqdn, local_ip, remote_ip]
            .into_iter()
            .flatten()
            .collect();


        match SaslStatus::try_from_primitive(res as isize).expect("invalid SASL outcome") {
            SaslStatus::Ok => Ok(SaslClientConn {
                client: self.clone(),
                conn,
                strings: Mutex::new(strings),
                prompts: None,
            }),
            e => Err(e),
        }
    }
}
impl Drop for SaslClientInner {
    fn drop(&mut self) {
        unsafe {
            sasl_client_done();
        }
    }
}
#[derive(Debug)]
pub struct SaslClientConn {
    client: SaslClient,
    conn: *mut sasl_conn_t,
    strings: Mutex<Vec<CString>>,
    prompts: Option<Box<dyn SaslCallback>>,
}
#[derive(Debug, Default)]
pub struct SaslClientConnParams {
    fqdn: Option<String>,
    local_ip: Option<String>,
    remote_ip: Option<String>,
    flags: Option<SaslUsage>,
}
impl Drop for SaslClientConn {
    fn drop(&mut self) {
        unsafe {
            sasl_dispose(&mut self.conn);
        }
    }
}
impl SaslClientConn {
    pub fn get_client(&self) -> SaslClient {
        self.client.clone()
    }
    /// Select a mechanism for a connection
    ///
    /// # Parameters
    /// `mech_list`
    /// : mechanisms server has available (punctuation ignored)
    ///   if `None`, then discard cached info and retry last mech
    /// # Returns
    /// ``
    pub fn start(&self, mech_list: &str) -> SaslOutcome<(Vec<u8>, String)> {
        let mech_list = CString::new(mech_list).unwrap();

        let mut out: *const c_char = ptr::null();
        let mut out_len: u32 = 0;

        let mut mech: *const c_char = ptr::null_mut();
        let mut interact: *mut sasl_interact_t = ptr::null_mut();

        let code = unsafe {sasl_client_start(
            self.conn,
            mech_list.as_ptr(),
            &mut interact as *mut *mut sasl_interact_t,
            &mut out as *mut *const c_char,
            &mut out_len as *mut u32,
            &mut mech as *mut *const c_char,
        )};

        let mut interacts = vec![];
        while interact != ptr::null_mut() {
            interacts.push(SaslInteract {
                conn: self,
                interact: unsafe {interact.as_mut().unwrap()}
            });
        }

        match SaslStatus::try_from_primitive(code as isize).expect("invalid SASL outcome") {
            SaslStatus::Ok => SaslOutcome::Ok(Some(unsafe {
                (
                    slice::from_raw_parts(out as *const u8, out_len as usize).to_vec(),
                    CStr::from_ptr(mech).to_str().unwrap().to_owned()
                )
            })),
            SaslStatus::Continue => SaslOutcome::Continue(unsafe {
                (
                    slice::from_raw_parts(out as *const u8, out_len as usize).to_vec(),
                    CStr::from_ptr(mech).to_str().unwrap().to_owned()
                )
            }),
            SaslStatus::Interact => SaslOutcome::Interact(interacts),
            e => SaslOutcome::Error(e),
        }
    }

    /// Do a single authentication step.
    /// # Parameters
    /// `data`
    /// : The server message received by the client
    /// # Returns
    ///
    pub fn step(&self, data: &Vec<u8>) -> SaslOutcome<Vec<u8>> {
        let data = nul_terminated(data);
        let data_len = data.len();
        let data_ptr = data.as_ptr() as *const c_char;
        let mut out: *const c_char = ptr::null();
        let mut out_len: u32 = 0;
        let mut interact: *mut sasl_interact_t = ptr::null_mut();
        let code = unsafe {
            sasl_client_step(
                self.conn,
                data_ptr,
                data_len as u32,
                &mut interact as *mut *mut sasl_interact_t,
                &mut out as *mut *const c_char,
                &mut out_len as *mut u32)
        };

        match SaslStatus::try_from_primitive(code as isize).expect("invalid SASL outcome") {
            SaslStatus::Ok => SaslOutcome::Ok(Some(unsafe {
                slice::from_raw_parts(out as *const u8, out_len as usize).to_vec()
            })),
            SaslStatus::Continue => SaslOutcome::Continue(unsafe {
                slice::from_raw_parts(out as *const u8, out_len as usize).to_vec()
            }),
            e => SaslOutcome::Error(e),
        }
    }


}

impl SaslConn for SaslClientConn {
    fn list_mechs(
        &self,
        user: Option<&str>,
        prefix: &str,
        sep: &str,
        suffix: &str,
    ) -> Result<(String, usize), SaslStatus> {
        let user = user.map(|s| CString::new(s).unwrap());
        let prefix = CString::new(prefix).unwrap();
        let sep = CString::new(sep).unwrap();
        let suffix = CString::new(suffix).unwrap();

        let mut res:  *const c_char = ptr::null_mut();
        let mut plen = 0;
        let mut pcount = 0;

        unsafe {
            let code = sasl_listmech(
                self.conn,
                user.map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                prefix.as_ptr(),
                sep.as_ptr(),
                suffix.as_ptr(),
                &mut res as *mut *const c_char,
                &mut plen,
                &mut pcount
            );

            match SaslStatus::try_from_primitive(code as isize).expect("invalid SASL outcome") {
                SaslStatus::Ok => {
                    let s = slice::from_raw_parts(res as *const u8, plen as usize);
                    let res = String::from_utf8_lossy(s).into_owned();

                    Ok((res, pcount as usize))
                },
                e => Err(e),
            }
        }
    }

    /// get detail about the last error that occurred on a connection
    /// text is sanitized so it's suitable to send over the wire
    /// (e.g., no distinction between `SaslStatus:BadAuth` and `SaslStatus:Nouser`)
    ///
    /// ## Returns
    /// The error message in UTF-8 (only the US-ASCII subset permitted if no `SaslCallbackType::LANGUAGE`
    /// callback is present)
    fn errdetail(&self) -> String {
        let res = unsafe { CStr::from_ptr(sasl_errdetail(self.conn)) };
        res.to_string_lossy().into_owned()
    }
}

impl SaslSecLayer for SaslClientConn {
    /// Encode a block of data for transmission using security layer,
    /// returning the input buffer if there is no security layer.
    /// # Returns
    /// `SaslStatus::Ok`       -- success (returns input if no layer negotiated)
    /// `SaslStatus::NotDone`  -- security layer negotiation not finished
    /// `SaslStatus::BadParam` -- Input is greater than `SASL_MAXOUTBUF`
    fn encode(&self, data: &[u8]) -> Result<Vec<u8>, SaslStatus> {
        let out_buf = ptr::null_mut();
        let mut out_len: u32 = 0;
        let code = unsafe {
            sasl_encode(
                self.conn,
                data.as_ptr() as *const c_char,
                data.len() as u32,
                out_buf,
                &mut out_len as *mut u32,
            )
        };

        match SaslStatus::try_from_primitive(code as isize)
            .expect("invalid SASL outcome") {
            SaslStatus::Ok => match NonNull::new(out_buf as *mut u8)
                .map(|p| unsafe {
                    slice::from_raw_parts(p.as_ptr(), out_len as usize).to_vec()
                }) {
                Some(v) => Ok(v),
                None => panic!("Failed to encode SASL outcome"),
            },
            s => Err(s),
        }
    }

    /// Decode a block of data received using security layer
    /// returning the input buffer if there is no security layer.
    ///
    /// # Parameters
    /// `data`
    /// : Data to be encoded
    ///
    /// # Returns
    /// `Vec<u8>`
    /// : Success (returns input if no layer negotiated)
    ///
    /// `SaslStatus::NotDone`
    /// : Security layer negotiation not finished
    ///
    /// `Err(SaslStatus::BadMac)`
    /// : Bad message integrity check
    fn decode(&self, data: &[u8]) -> Result<Vec<u8>, SaslStatus> {
        let out_buf = ptr::null_mut();
        let mut out_len: u32 = 0;
        let code = unsafe {
            sasl_decode(
                self.conn,
                data.as_ptr() as *const c_char,
                data.len() as u32,
                out_buf,
                &mut out_len as *mut u32,
            )
        };

        match SaslStatus::try_from_primitive(code as isize)
            .expect("invalid SASL outcome") {
            SaslStatus::Ok => match NonNull::new(out_buf as *mut u8)
                .map(|p| unsafe {
                    slice::from_raw_parts(p.as_ptr(), out_len as usize).to_vec()
                }) {
                Some(v) => Ok(v),
                None => panic!("Failed to read decoded output"),
            },
            s => Err(s),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::callback::DummySaslCallback;

    #[test]
    fn test_init_client() {
        // Make sure the server is dropped before the next test.
        let client = SaslClient::init(&DummySaslCallback);
        client.new_conn(
            "test",
            SaslClientConnParams::default(),
            None
        ).expect("failed to create SASL connection");
        let conn = client.new_conn(
            "test",
            SaslClientConnParams {
                local_ip: Some("127.0.0.1".to_string()),
                remote_ip: Some("8.8.8.8".to_string()),
                fqdn: Some(String::from("localhost")),
                ..Default::default()
            },
            None
        ).expect("failed to create SASL connection");
        eprintln!(
            "Cool mechs: {:?}",
            conn.list_mechs(None, "START ", " ", " END")
                .expect("Failed to list mechs")
        );

        match conn.start("SOMETHING") {
            SaslOutcome::Error(SaslStatus::NoMech) => assert!(true),
            e => panic!("Expected NoMech error, encountered: {:?}", e),
        };
        match conn.start("ANONYMOUS") {
            SaslOutcome::Ok(Some((v, mech))) => {
                assert_eq!(String::from_utf8_lossy(&v).to_string(), format!("anonymous@{}", hostname::get().unwrap().into_string().unwrap()))
            },
            e => panic!("Expected Continue, got '{:?}'", e),
        };
    }
}
