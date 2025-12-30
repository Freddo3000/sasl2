use crate::callback::{callbacks_c, SaslCallback, SaslCallbackContext};
use crate::traits::{SaslConn, SaslSecLayer};
use crate::utils::nul_terminated;
use crate::{SaslOutcome, SaslStatus, SaslUsage};
use core::slice;
use log::{error, info, trace, warn};
use num_enum::TryFromPrimitive;
use sasl2_sys::prelude::*;
use std::ffi::{c_char, CStr, CString};
use std::fmt::Debug;
use std::ptr;
use std::ptr::NonNull;
use std::sync::{Arc, Once};

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
    pub struct SaslSetFlags: u32 {
        /// Create a new entry for user
        const CREATE = SASL_SET_CREATE;
        /// Disable user account
        const DISABLE = SASL_SET_DISABLE;
        /// Do not store secret in plain text
        const NOPLAIN = SASL_SET_NOPLAIN;
        /// Set the mechanism specific password only. `SaslStatus::Fail` if no current mechanism.
        const CURMECH_ONLY = SASL_SET_CURMECH_ONLY;
    }
}

static SASL_SERVER_INIT: Once = Once::new();

#[derive(Debug)]
struct SaslServerInner<T> {
    _name: CString,
    context: *mut T,
    contexts: Vec<*mut SaslCallbackContext<T>>,
    _callbacks: Vec<sasl_callback_t>,
}
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct SaslServer<T>(Arc<SaslServerInner<T>>);

impl<T: Debug + Clone> SaslServer<T> {
    pub fn new(callbacks: Vec<SaslCallback<T>>, context: T, appname: &str) -> Result<SaslServer<T>, SaslStatus> {
        trace!("SaslServer::new");
        let name = CString::new(appname).unwrap();
        let context = Box::into_raw(Box::new(context));

        let (callbacks, mut contexts) = callbacks_c(callbacks, context);
        let callbacks_ptr = callbacks.as_ptr();

        let res = unsafe { sasl_server_init(callbacks_ptr, name.as_ptr()) };

        match SaslStatus::try_from_primitive(res as isize).expect("invalid SASL outcome") {
            SaslStatus::Ok => {
                if SASL_SERVER_INIT.is_completed() {
                    warn!("Cyrus-SASL has already been initialized. If multiple instances are in use with different callbacks and contexts, undefined behaviour may occur.");
                } else {
                    SASL_SERVER_INIT.call_once(|| ());
                }
                info!("Cyrus-SASL has successfully initialized: {appname}");
                Ok(
                    SaslServer(Arc::new(SaslServerInner {
                        _name: name,
                        context,
                        contexts,
                        _callbacks: callbacks,
                    }))
                )
            },
            e => {
                error!("SaslServer::new: Failed to initialize SASL server: {}", e);
                unsafe {
                    // Cleanup in case of error
                    let _ = Box::from_raw(context);
                    let _: Vec<Box<SaslCallbackContext<T>>> = contexts
                        .drain(..)
                        .map(|c| Box::from_raw(c))
                        .collect();
                }
                Err(e)
            }
        }
    }

    /// Initialize a new SASL connection.
    ///
    /// # Parameters
    /// `service`
    /// : registered name of the service using SASL (e.g. "imap")
    ///
    /// [`SaslServerConnParams`]
    /// : Connection paramters
    ///
    /// `Vec<`[`SaslCallback`]`<C>>`
    /// : callbacks (e.g., authorization, lang, new getopt context)
    ///
    pub fn new_conn<C: Debug>(
        &self,
        service: &str,
        params: SaslServerConnParams,
        context: C,
        callbacks: Vec<SaslCallback<C>>,
    ) -> Result<SaslServerConn<T, C>, SaslStatus> {
        let mut conn: *mut sasl_conn_t = ptr::null_mut();
        let service = CString::new(service).unwrap();
        let fqdn = params.fqdn.map(|v| CString::new(v).unwrap());
        let realm = params.realm.map(|v| CString::new(v).unwrap());
        let local_ip = params.local_ip.map(|v| CString::new(v).unwrap());
        let remote_ip = params.remote_ip.map(|v| CString::new(v).unwrap());

        let context = Box::into_raw(Box::new(context));

        let (callbacks, mut contexts) = callbacks_c(callbacks, context);
        let callbacks_ptr = callbacks.as_ptr();

        let res = unsafe {
            sasl_server_new(
                service.as_ptr(),
                fqdn.as_ref().map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                realm.as_ref().map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                local_ip.as_ref().map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                remote_ip.as_ref().map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                callbacks_ptr,
                params.flags.unwrap_or_default().bits() as u32,
                &mut conn,
            )
        };

        let strings = vec![Some(service), fqdn, realm, local_ip, remote_ip]
            .into_iter()
            .flatten()
            .collect();

        match SaslStatus::try_from_primitive(res as isize).expect("invalid SASL outcome") {
            SaslStatus::Ok => Ok(SaslServerConn {
                server: self.to_owned(),
                context,
                contexts,
                _callbacks: callbacks,
                conn,
                _strings: strings
            }),
            e => {
                error!("SaslServer::new_conn: Failed to create new SASL connection: {}", e);
                unsafe {
                    // Cleanup in case of error
                    let _ = Box::from_raw(context);
                    let _: Vec<Box<SaslCallbackContext<C>>> = contexts
                        .drain(..)
                        .map(|c| Box::from_raw(c))
                        .collect();
                }
                Err(e)
            },
        }
    }
}
impl<T> Drop for SaslServerInner<T> {
    fn drop(&mut self) {
        trace!("SaslServerInner::drop");
        unsafe {
            match SaslStatus::try_from_primitive(sasl_server_done() as isize)
                .expect("invalid SASL outcome") {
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
pub struct SaslServerConn<T, C> {
    server: SaslServer<T>,
    context: *mut C,
    contexts: Vec<*mut SaslCallbackContext<C>>,
    _callbacks: Vec<sasl_callback_t>,
    conn: *mut sasl_conn_t,
    _strings: Vec<CString>,
}
#[derive(Debug, Default)]
pub struct SaslServerConnParams {
    pub fqdn: Option<String>,
    pub realm: Option<String>,
    pub local_ip: Option<String>,
    pub remote_ip: Option<String>,
    pub flags: Option<SaslUsage>,
}
impl<T, C> Drop for SaslServerConn<T, C> {
    fn drop(&mut self) {
        unsafe {
            trace!("SaslServerConn::drop");
            sasl_dispose(&mut self.conn);
            let _ = Box::from_raw(self.context);
            for c in self.contexts.drain(..) {
                let _ = Box::from_raw(c);
            }
        }
    }
}
impl<T: Clone, C> SaslServerConn<T, C> {
    pub fn get_server(&self) -> SaslServer<T> {
        trace!("SaslServerConn::get_server");
        self.server.clone()
    }
    pub fn start(&self, mech: &str, data: Option<&Vec<u8>>) -> SaslOutcome<Vec<u8>, T, C> {
        trace!("SaslServerConn::start");
        let mech = CString::new(mech).unwrap();
        let data = data.map(|d| nul_terminated(&d));

        let (data_len, data_ptr) = data
            .as_ref()
            .map(|d| (d.len() - 1, d.as_ptr()))
            .unwrap_or((0, ptr::null()));
        let mut out: *const c_char = ptr::null();
        let mut out_len: u32 = 0;

        let code = unsafe {sasl_server_start(
            self.conn,
            mech.as_ptr(),
            data_ptr as *const c_char,
            data_len as u32,
            &mut out as *mut *const c_char,
            &mut out_len as *mut u32
        )};

        match SaslStatus::try_from_primitive(code as isize).expect("invalid SASL outcome") {
            SaslStatus::Ok => if out.is_null() {
                SaslOutcome::Ok(None)
            } else {
                SaslOutcome::Ok(Some(unsafe {
                    slice::from_raw_parts(out as *const u8, out_len as usize).to_vec()
                }))
            },
            SaslStatus::Continue => SaslOutcome::Continue(unsafe {
                slice::from_raw_parts(out as *const u8, out_len as usize).to_vec()
            }),
            e => SaslOutcome::Error(e),
        }
    }

    pub fn step(&self, data: &Vec<u8>) -> SaslOutcome<Vec<u8>, T, C> {
        trace!("SaslServerConn::step");
        let data = nul_terminated(data);
        let data_len = data.len() - 1;
        let data_ptr = data.as_ptr() as *const c_char;
        let mut out: *const c_char = ptr::null();
        let mut out_len: u32 = 0;
        let code = unsafe {
            sasl_server_step(
                self.conn,
                data_ptr,
                data_len as u32,
                &mut out as *mut *const c_char,
                &mut out_len as *mut u32)
        };

        match SaslStatus::try_from_primitive(code as isize).expect("invalid SASL outcome") {
            SaslStatus::Ok => if out.is_null() {
                SaslOutcome::Ok(None)
            } else {
                SaslOutcome::Ok(Some(unsafe {
                    slice::from_raw_parts(out as *const u8, out_len as usize).to_vec()
                }))
            },
            SaslStatus::Continue => SaslOutcome::Continue(unsafe {
                slice::from_raw_parts(out as *const u8, out_len as usize).to_vec()
            }),
            e => SaslOutcome::Error(e),
        }
    }

    /// Checks if a plaintext password is valid.
    ///
    /// If `user` is `None`, this function checks if plaintext passwords are enabled.
    ///
    /// # Parameters
    ///
    /// `user`
    /// : The username to query in the current user domain. `None` to just check
    ///   whether plaintext passwords are enabled.
    ///
    /// `user_len`
    /// : Length of the username. Use `0` to have the length computed automatically.
    ///
    /// `pass`
    /// : The plaintext password to check.
    ///
    /// `pass_len`
    /// : Length of the password. Use `0` to have the length computed automatically.
    ///
    /// # Returns
    /// `SaslStatus::Ok`
    /// : password verification succeeded.
    ///
    /// `SaslStatus::NoMech`
    /// : mechanism not supported.
    ///
    /// `SaslStatus::NoVerify`
    /// : user found, but no verifier is available.
    ///
    /// `SaslStatus::NoUser`
    /// : user not found.
    pub fn check_pass(&self, user: Option<&str>, pass: &str) -> SaslStatus {
        trace!("SaslServerConn::check_pass");
        let user = user.map(|s| CString::new(s).unwrap());
        let user_ptr = user
            .as_ref()
            .map(|s| s.as_ptr())
            .unwrap_or(ptr::null());
        let pass = CString::new(pass).unwrap();

        let code = unsafe {
            sasl_checkpass(
                self.conn,
                user_ptr,
                0,
                pass.as_ptr(),
                0,
            )
        };

        SaslStatus::try_from_primitive(code as isize).expect("invalid SASL outcome")
    }

    /// Check if a user exists on server.
    ///
    /// # Parameters
    /// `service`
    /// : registered name of the service using SASL (e.g. "imap")
    ///
    /// `realm`
    /// : permits multiple user realms on server, `None` = default
    /// `user`
    /// : username.
    ///
    /// # Returns
    ///
    /// `SaslStatus::Ok`
    /// : success.
    ///
    /// `SaslStatus::Disabled`
    /// : account disabled.
    ///
    /// `SaslStatus::NoUser`
    /// : user not found.
    ///
    /// `SaslStatus::NoVerify`
    /// : user found, but no usable mechanism.
    ///
    /// `SaslStatus::NoMech`
    /// : no mechanisms enabled.
    ///
    /// `SaslStatus::Unavail`
    /// : remote authentication server unavailable, try again later.
    pub fn user_exists(&self, service: &str, realm: Option<&str>, user: &str) -> SaslStatus {
        trace!("SaslServerConn::user_exists");
        let service_c = CString::new(service).unwrap();
        let user_c = CString::new(user).unwrap();

        let realm_c = realm.map(|s| CString::new(s).unwrap());
        let realm_ptr = realm_c
            .as_ref()
            .map(|s| s.as_ptr())
            .unwrap_or(ptr::null());

        let code = unsafe {
            sasl_user_exists(
                self.conn,
                service_c.as_ptr(),
                realm_ptr,
                user_c.as_ptr(),
            )
        };

        SaslStatus::try_from_primitive(code as isize).expect("invalid SASL outcome")
    }

    /// Set the password for a user
    /// # Parameters
    /// `user`
    /// : user name
    ///
    /// `pass`
    /// : plaintext password, may be `None` to remove user
    ///
    /// `old_pass`
    /// : `None` will sometimes work
    ///
    /// `flags`
    /// : see `SaslSetFlags`
    ///
    /// # Returns
    /// `SaslStatus::NoChange`
    /// : proper entry already exists
    ///
    /// `SaslStatus::NoMech`
    /// : no authdb supports password setting as configured
    ///
    /// `SaslStatus::NoVerify`
    /// : user exists, but no settable password present
    ///
    /// `SaslStatus::Disabled`
    /// : account disabled
    ///
    /// `SaslStatus::PwLock`
    /// : password locked
    ///
    /// `SaslStatus::WeakPass`
    /// : password too weak for security policy
    ///
    /// `SaslStatus::NoUserPass`
    /// : user-supplied passwords not permitted
    ///
    /// `SaslStatus::Fail`
    /// : OS error
    ///
    /// `SaslStatus::BadParam`
    /// : password too long
    ///
    /// `SaslStatus::Ok`
    /// : successful
    pub fn set_pass(
        &self,
        user: &str,
        pass: Option<&str>,
        old_pass: Option<&str>,
        flags: SaslSetFlags,
    ) -> SaslStatus {
        let user_c = CString::new(user).unwrap();
        let pass_c = pass.map(|s| CString::new(s).unwrap());
        let pass_c_ptr = pass_c
            .as_ref()
            .map(|s| s.as_ptr())
            .unwrap_or(ptr::null());
        let old_pass_c = old_pass.map(|s| CString::new(s).unwrap());
        let old_pass_c_ptr = old_pass_c
            .as_ref()
            .map(|s| s.as_ptr())
            .unwrap_or(ptr::null());

        let code = unsafe {
            sasl_setpass(
                self.conn,
                user_c.as_ptr(),
                pass_c_ptr,
                pass.map(|p| p.len()).unwrap_or_default() as u32,
                old_pass_c_ptr,
                old_pass.map(|p| p.len()).unwrap_or_default() as u32,
                flags.bits(),
            )
        };

        SaslStatus::try_from_primitive(code as isize).expect("invalid SASL outcome")
    }

}

impl<T, C> SaslConn for SaslServerConn<T, C> {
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

impl<T, C> SaslSecLayer for SaslServerConn<T, C> {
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
    use crate::SaslLogLevel;

    fn log(_: &(), level: SaslLogLevel, message: &str) -> SaslStatus {
        eprintln!("[SASL LOG {level}] {message}");
        SaslStatus::Ok
    }

    #[test]
    fn test_init_server() {
        // Make sure the server is dropped before the next test.
        let server = SaslServer::new(vec![SaslCallback::Log(Some(log))], (), "test")
            .expect("failed to init");
        server.new_conn(
            "test",
            SaslServerConnParams::default(),
            (),
            vec![]
        ).expect("failed to create SASL connection");
        let conn = server.new_conn(
            "test",
            SaslServerConnParams {
                realm: Some("localhost".to_string()),
                local_ip: Some("127.0.0.1".to_string()),
                remote_ip: Some("8.8.8.8".to_string()),
                ..Default::default()
            },
            (),
            vec![]
        ).expect("failed to create SASL connection");
        eprintln!(
            "Cool mechs: {:?}",
            conn.list_mechs(None, "START ", " ", " END")
                .expect("Failed to list mechs")
        );

        match conn.start("SOMETHING", None) {
            SaslOutcome::Error(SaslStatus::NoMech) => assert!(true),
            _ => panic!("Expected NoMech error"),
        };
        match conn.start("ANONYMOUS", None) {
            SaslOutcome::Continue(_)=> assert!(true),
            _ => panic!("Expected Continue"),
        };
    }

    #[test]
    fn test_check_pass() {
        let server = SaslServer::new(vec![SaslCallback::Log(Some(log))], (), "test")
            .expect("failed to init");

        let conn = server.new_conn(
            "test",
            SaslServerConnParams {
                realm: Some("test".to_string()),
                ..Default::default()
            },
            (),
            vec![])
            .inspect(|c| eprintln!("Created conn: {}", c.errdetail()))
            .expect("failed to create SASL connection");

        match conn.check_pass(Some("test"), "test") {
            SaslStatus::Ok => assert!(true),
            e => {
                let ed = conn.errdetail();
                panic!("Expected Ok, got: {:?} ({ed})", e)
            },
        };
    }


    #[test]
    fn test_user_exists() {
        let server = SaslServer::new(vec![SaslCallback::Log(Some(log))], (), "test")
            .expect("failed to init");

        let conn = server.new_conn(
            "test",
            SaslServerConnParams {
                realm: Some("test".to_string()),
                ..Default::default()
            },
            (),
            vec![]
        ).expect("failed to create SASL connection");

        match conn.user_exists("test", Some("test"), "freddo") {
            SaslStatus::Ok => assert!(true),
            e => panic!("Expected Ok, got {:?}", e),
        };
    }

    #[test]
    fn test_set_pass_create_user() {
        let server = SaslServer::new(vec![SaslCallback::Log(Some(log))], (), "test")
            .expect("failed to init");

        let conn = server
            .new_conn(
                "test",
                SaslServerConnParams {
                    realm: Some("test".to_string()),
                    ..Default::default()
                },
                (),
                vec![],
            )
            .expect("failed to create SASL connection");

        let status = conn.set_pass(
            "alice",
            Some("correct-horse-battery-staple"),
            None,
            SaslSetFlags::empty(),
        );

        match status {
            SaslStatus::Ok
            | SaslStatus::NoChange
            | SaslStatus::NoMech => {
                // Acceptable depending on backend configuration
            }
            e => panic!(
                "Unexpected status from set_pass CREATE: {:?} ({})",
                e,
                conn.errdetail()
            ),
        }
    }
}
