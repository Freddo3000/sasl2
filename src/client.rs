use crate::callback::{SaslCallback, SaslCallbackContext, SaslCallbackType, callbacks_c};
use crate::traits::{SaslConn, SaslSecLayer};
use crate::utils::nul_terminated;
use crate::{SaslOutcome, SaslStatus, SaslUsage};
use core::slice;
use log::{error, info, trace};
use num_enum::TryFromPrimitive;
use sasl2_sys::prelude::*;
use std::ffi::{CStr, CString, c_char};
use std::fmt::Debug;
use std::ptr;
use std::ptr::NonNull;
use std::sync::{Arc, Mutex};

#[derive(Debug)]
struct SaslClientInner<T> {
    _strings: Vec<CString>,
    context: *mut T,
    contexts: Vec<*mut SaslCallbackContext<T>>,
    _callbacks: Vec<sasl_callback_t>,
}
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct SaslClient<T>(Arc<SaslClientInner<T>>);

#[derive(Debug)]
pub struct SaslInteract<'a, T, C> {
    conn: &'a SaslClientConn<T, C>,
    interact: *mut sasl_interact_t,
}
impl<T, C> SaslInteract<'_, T, C> {
    pub fn id(&self) -> SaslCallbackType {
        unsafe { SaslCallbackType::from_bits_retain((*self.interact).id as u32) }
    }
    pub fn challenge(&self) -> String {
        unsafe { CStr::from_ptr((*self.interact).challenge) }
            .to_string_lossy()
            .into_owned()
    }
    pub fn prompt(&self) -> String {
        unsafe { CStr::from_ptr((*self.interact).prompt) }
            .to_string_lossy()
            .into_owned()
    }
    pub fn default_result(&self) -> String {
        unsafe { CStr::from_ptr((*self.interact).prompt) }
            .to_string_lossy()
            .into_owned()
    }
    pub unsafe fn result<'a>(&self) -> Option<&'a str> {
        unsafe {
            if (*self.interact).result.is_null() {
                return None;
            }
            CStr::from_ptr((*self.interact).result as *mut c_char)
                .to_str()
                .ok()
        }
    }
    pub unsafe fn set_result(&mut self, result: &str) {
        let s = CString::new(result).unwrap();
        unsafe {
            (*self.interact).len = result.len() as u32;
            (*self.interact).result = s.as_ref().as_ptr() as *mut _;
        }
        self.conn
            .strings
            .lock()
            .expect("Expected mutex for connection strings")
            .push(s);
    }
}

impl<T: Debug + Clone> SaslClient<T> {
    pub fn new(callbacks: Vec<SaslCallback<T>>, context: T) -> Result<SaslClient<T>, SaslStatus> {
        trace!("SaslClient::new");
        let context = Box::into_raw(Box::new(context));
        let (callbacks, mut contexts) = callbacks_c(callbacks, context);
        let callbacks_ptr = callbacks.as_ptr();
        let res = unsafe { sasl_client_init(callbacks_ptr) };

        match SaslStatus::try_from_primitive(res as isize).expect("invalid SASL outcome") {
            SaslStatus::Ok => Ok(SaslClient(Arc::new(SaslClientInner {
                _strings: vec![],
                context,
                contexts,
                _callbacks: callbacks,
            }))),
            e => {
                error!("SaslClient::new: Failed to initialize SASL client: {}", e);
                unsafe {
                    // Cleanup in case of error
                    let _ = Box::from_raw(context);
                    let _: Vec<Box<SaslCallbackContext<T>>> =
                        contexts.drain(..).map(|c| Box::from_raw(c)).collect();
                }
                Err(e)
            }
        }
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
    ///   IP addresses are disabled)
    ///
    /// `remote_ip`
    /// : Server IPv4/IPv6 domain literal string with port
    ///   (if `None`, then mechanisms requiring IP addresses are disabled)
    /// `prompt_supp`
    /// : list of client interactions supported may also include sasl_getopt_t context & call
    ///   NULL prompt_supp = user/pass via SASL_INTERACT only
    ///   NULL proc = interaction supported via SASL_INTERACT
    /// `flags`
    /// : server usage flags (see `SaslUsageFlags`)
    pub fn new_conn<C: Debug>(
        &self,
        service: &str,
        params: SaslClientConnParams,
        prompt_supp: Option<Vec<SaslCallback<C>>>,
        context: C,
    ) -> Result<SaslClientConn<T, C>, SaslStatus> {
        let mut conn: *mut sasl_conn_t = ptr::null_mut();
        let service = CString::new(service).unwrap();
        let fqdn = params.fqdn.map(|v| CString::new(v).unwrap());
        let local_ip = params.local_ip.map(|v| CString::new(v).unwrap());
        let remote_ip = params.remote_ip.map(|v| CString::new(v).unwrap());

        let context = Box::into_raw(Box::new(context));

        let (callbacks, mut contexts) = match prompt_supp {
            Some(ps) => callbacks_c(ps, context),
            None => (Vec::new(), Vec::new()),
        };
        let callbacks_ptr = if callbacks.is_empty() {
            ptr::null_mut()
        } else {
            callbacks.as_ptr()
        };

        let res = unsafe {
            sasl_client_new(
                service.as_ptr(),
                fqdn.as_ref().map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                local_ip.as_ref().map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                remote_ip
                    .as_ref()
                    .map(|s| s.as_ptr())
                    .unwrap_or(ptr::null()),
                callbacks_ptr,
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
                context,
                conn,
                _callbacks: callbacks,
                contexts,
                interacts: ptr::null_mut(),
                strings: Mutex::new(strings),
            }),
            e => {
                error!(
                    "SaslClient::new_conn: Failed to create new SASL connection: {}",
                    e
                );
                unsafe {
                    // Cleanup in case of error
                    let _ = Box::from_raw(context);
                    let _: Vec<Box<SaslCallbackContext<C>>> =
                        contexts.drain(..).map(|c| Box::from_raw(c)).collect();
                }
                Err(e)
            }
        }
    }
}
impl<T> Drop for SaslClientInner<T> {
    fn drop(&mut self) {
        trace!("SaslClientInner::drop");
        unsafe {
            match SaslStatus::try_from_primitive(sasl_client_done() as isize)
                .expect("invalid SASL outcome")
            {
                SaslStatus::Ok => info!("SaslServer successfully deinitialized"),
                e => panic!("SaslServerInner::drop failed: {}", e),
            };
            let _ = Box::from_raw(self.context);
            for c in self.contexts.drain(..) {
                let _ = Box::from_raw(c);
            }
        }
    }
}
#[derive(Debug)]
pub struct SaslClientConn<T, C> {
    client: SaslClient<T>,
    context: *mut C,
    contexts: Vec<*mut SaslCallbackContext<C>>,
    _callbacks: Vec<sasl_callback_t>,
    interacts: *mut sasl_interact_t,
    conn: *mut sasl_conn_t,
    strings: Mutex<Vec<CString>>,
}
#[derive(Debug, Default)]
pub struct SaslClientConnParams {
    pub fqdn: Option<String>,
    pub local_ip: Option<String>,
    pub remote_ip: Option<String>,
    pub flags: Option<SaslUsage>,
}
impl<T, C> Drop for SaslClientConn<T, C> {
    fn drop(&mut self) {
        unsafe {
            trace!("SaslClientConn::drop");
            sasl_dispose(&mut self.conn);
            let _ = Box::from_raw(self.context);
            for c in self.contexts.drain(..) {
                let _ = Box::from_raw(c);
            }
        }
    }
}
impl<T: Clone, C> SaslClientConn<T, C> {
    pub fn get_client(&self) -> SaslClient<T> {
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
    pub fn start(&mut self, mech_list: &str) -> SaslOutcome<'_, (Vec<u8>, Option<String>), T, C> {
        trace!("SaslClientConn::start");
        let mech_list = CString::new(mech_list).unwrap();

        let mut out: *const c_char = ptr::null();
        let mut out_len: u32 = 0;

        let mut mech: *const c_char = ptr::null_mut();

        let code = unsafe {
            sasl_client_start(
                self.conn,
                mech_list.as_ptr(),
                &mut self.interacts,
                &mut out as *mut *const c_char,
                &mut out_len as *mut u32,
                &mut mech as *mut *const c_char,
            )
        };

        let mut interacts = vec![];
        if !self.interacts.is_null() {
            unsafe {
                let mut interacts_ptr = self.interacts;
                while !interacts_ptr.is_null() && (*interacts_ptr).id != SASL_CB_LIST_END {
                    interacts.push(SaslInteract {
                        conn: self,
                        interact: interacts_ptr,
                    });
                    interacts_ptr = interacts_ptr.offset(1);
                }
            }
        }

        match SaslStatus::try_from_primitive(code as isize).expect("invalid SASL outcome") {
            SaslStatus::Ok => {
                trace!("SaslClientConn::start: Ok");
                if out.is_null() {
                    SaslOutcome::Ok(None)
                } else {
                    SaslOutcome::Ok(Some(unsafe {
                        (
                            slice::from_raw_parts(out as *const u8, out_len as usize).to_vec(),
                            if !mech.is_null() {
                                Some(CStr::from_ptr(mech).to_str().unwrap().to_owned())
                            } else { None },
                        )
                    }))
                }
            }
            SaslStatus::Continue => SaslOutcome::Continue(unsafe {
                trace!("SaslClientConn::start: Continue");
                (
                    slice::from_raw_parts(out as *const u8, out_len as usize).to_vec(),
                    if !mech.is_null() {
                        Some(CStr::from_ptr(mech).to_str().unwrap().to_owned())
                    } else { None },
                )
            }),
            SaslStatus::Interact => {
                trace!("SaslClientConn::start: Interact");
                SaslOutcome::Interact(interacts)
            },
            e => SaslOutcome::Error(e),
        }
    }

    /// Do a single authentication step.
    /// # Parameters
    /// `data`
    /// : The server message received by the client
    /// # Returns
    ///
    pub fn step(&'_ mut self, data: &[u8]) -> SaslOutcome<'_, Vec<u8>, T, C> {
        let data = nul_terminated(data);
        let data_len = data.len() - 1;
        let data_ptr = data.as_ptr() as *const c_char;
        let mut out: *const c_char = ptr::null();
        let mut out_len: u32 = 0;
        let code = unsafe {
            sasl_client_step(
                self.conn,
                data_ptr,
                data_len as u32,
                &mut self.interacts as *mut *mut sasl_interact_t,
                &mut out as *mut *const c_char,
                &mut out_len as *mut u32,
            )
        };

        match SaslStatus::try_from_primitive(code as isize).expect("invalid SASL outcome") {
            SaslStatus::Ok => {
                if out.is_null() {
                    SaslOutcome::Ok(None)
                } else {
                    SaslOutcome::Ok(Some(unsafe {
                        slice::from_raw_parts(out as *const u8, out_len as usize).to_vec()
                    }))
                }
            }
            SaslStatus::Continue => SaslOutcome::Continue(unsafe {
                slice::from_raw_parts(out as *const u8, out_len as usize).to_vec()
            }),
            e => SaslOutcome::Error(e),
        }
    }
}

impl<T, C> SaslConn for SaslClientConn<T, C> {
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

        let mut res: *const c_char = ptr::null_mut();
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
                &mut pcount,
            );

            match SaslStatus::try_from_primitive(code as isize).expect("invalid SASL outcome") {
                SaslStatus::Ok => {
                    let s = slice::from_raw_parts(res as *const u8, plen as usize);
                    let res = String::from_utf8_lossy(s).into_owned();

                    Ok((res, pcount as usize))
                }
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

impl<T, C> SaslSecLayer for SaslClientConn<T, C> {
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

        match SaslStatus::try_from_primitive(code as isize).expect("invalid SASL outcome") {
            SaslStatus::Ok => match NonNull::new(out_buf as *mut u8)
                .map(|p| unsafe { slice::from_raw_parts(p.as_ptr(), out_len as usize).to_vec() })
            {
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

        match SaslStatus::try_from_primitive(code as isize).expect("invalid SASL outcome") {
            SaslStatus::Ok => match NonNull::new(out_buf as *mut u8)
                .map(|p| unsafe { slice::from_raw_parts(p.as_ptr(), out_len as usize).to_vec() })
            {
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
    use crate::SaslLogLevel;
    fn log(_: &(), level: SaslLogLevel, message: &str) -> SaslStatus {
        eprintln!("[SASL LOG {level}] {message}");
        SaslStatus::Ok
    }

    fn user(_: &()) -> Result<Option<String>, SaslStatus> {
        Ok(Some(String::from("user")))
    }
    fn authname(_: &()) -> Result<Option<String>, SaslStatus> {
        Ok(Some(String::from("authname")))
    }
    fn pass(_: &()) -> Result<Option<String>, SaslStatus> {
        Ok(Some(String::from("pass")))
    }
    fn realm(_: &(), realms: Vec<&str>) -> Result<Option<String>, SaslStatus> {
        eprint!("Realms {:?}: ", realms);
        Ok(Some(String::from("test")))
    }

    #[test]
    fn test_init_client() {
        let callbacks = vec![
            SaslCallback::Log(Some(log)),
            SaslCallback::User(Some(user)),
            SaslCallback::AuthName(Some(authname)),
            SaslCallback::GetRealm(Some(realm)),
            SaslCallback::Pass(Some(pass)),
        ];
        // Make sure the server is dropped before the next test.
        let client = SaslClient::new(callbacks.clone(), ()).unwrap();
        client
            .new_conn(
                "test",
                SaslClientConnParams::default(),
                Some(callbacks.clone()),
                (),
            )
            .expect("failed to create SASL connection");
        let mut conn = client
            .new_conn(
                "test",
                SaslClientConnParams {
                    local_ip: Some("127.0.0.1".to_string()),
                    remote_ip: Some("8.8.8.8".to_string()),
                    fqdn: Some(String::from("localhost")),
                    ..Default::default()
                },
                Some(callbacks.clone()),
                (),
            )
            .expect("failed to create SASL connection");
        eprintln!(
            "Cool mechs: {:?}",
            conn.list_mechs(None, "START ", " ", " END")
                .expect("Failed to list mechs")
        );

        match conn.start("SOMETHING") {
            SaslOutcome::Error(SaslStatus::NoMech) => (),
            e => panic!("Expected NoMech error, encountered: {:?}", e),
        };
        match conn.start("PLAIN") {
            SaslOutcome::Ok(Some((v, mech))) => {
                eprintln!(
                    "Selected mech: {:?}, data: {}",
                    mech,
                    String::from_utf8_lossy(&v)
                );
            }
            e => panic!("Expected Continue, got '{:?}'", e),
        };
    }

    #[test]
    fn test_client_interact() {
        let callbacks = vec![SaslCallback::Log(Some(log)),
                             SaslCallback::User(None),
                             SaslCallback::AuthName(None),
                             SaslCallback::GetRealm(None),
                             SaslCallback::Pass(None)];

        let client = SaslClient::new(callbacks.clone(), ())
            .expect("Failed to create SASL client");

        let mut conn = client
            .new_conn("test", SaslClientConnParams::default(), Some(callbacks.clone()), ())
            .expect("failed to create SASL connection");

        let test = String::from("test");
        let mut interacts = match conn.start("PLAIN") {
            SaslOutcome::Interact(i) => i,
            e => panic!("Expected Interact, got '{:?}'", e),
        };
        loop {
            for interact in &mut interacts {
                unsafe { interact.set_result(&test) }
            }
            interacts = match conn.start("PLAIN") {
                SaslOutcome::Interact(i) => i,
                SaslOutcome::Ok(Some((d, m))) => {
                    eprintln!("Data: {:?}, mech: {:?}", String::from_utf8_lossy(&d), m);
                    break;
                },
                SaslOutcome::Ok(None) => break,
                SaslOutcome::Continue((d, mech)) => {
                    eprintln!("Data: {}, mech: {:?}", String::from_utf8_lossy(&d), mech);
                    break;
                },
                SaslOutcome::Error(e) => panic!("Encountered error, got '{:?}'", e),
            };
        }
    }
}
