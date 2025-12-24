use core::slice;
use crate::callback::SaslCallback;
use crate::{SaslOutcome, SaslStatus, SaslUsage};
use num_enum::TryFromPrimitive;
use sasl2_sys::prelude::*;
use std::ffi::{c_char, CStr, CString};
use std::ptr;
use std::sync::{Arc, Once, OnceLock, RwLock};
use crate::utils::nul_terminated;

static SASL_SERVER: RwLock<Option<Arc<SaslServer>>> = RwLock::new(None);

pub struct SaslServer {
    name: CString,
}
impl SaslServer {
    pub fn init(callbacks: &dyn SaslCallback, appname: &str) -> Result<bool, SaslStatus> {
        if let Ok(mut s) = SASL_SERVER.try_write() {
            if s.is_some() {
                return Ok(false);
            }

            let name = CString::new(appname).unwrap();
            let res = unsafe { sasl_server_init(ptr::null(), name.as_ptr()) };

            match SaslStatus::try_from_primitive(res as isize).expect("invalid SASL outcome") {
                SaslStatus::Ok => {
                    let _ = s.insert(Arc::new(SaslServer { name: name }))
                    Ok(true)
                },
                e => Err(e),
            }

        } else {
             Ok(false)
        }
    }

    pub fn deinit() -> bool {
        if let Ok(s) = SASL_SERVER.write() {
            s.take().is_some()
        } else {
            false
        }
    }

    pub fn get() -> Option<Arc<SaslServer>> {
        SASL_SERVER.get().map(|s| s.to_owned())
    }

    pub fn done() -> Result<(), SaslOutcome> {
        Arc::d
    }

    /// Initialize a new SASL connection.
    ///
    /// # Arguments
    ///
    /// * `service` - registered name of the service using SASL (e.g. "imap")
    /// * `fqdn` - Fully qualified domain name of server.  None means use gethostname() or
    ///            equivalent. Useful for multi-homed servers.
    /// * `realm` - permits multiple user realms on server, NULL = default
    /// * `local_ip` - server IPv4/IPv6 domain literal string with port (if NULL, then mechanisms
    ///                requiring IPaddr are disabled)
    /// * `remote_ip` - client IPv4/IPv6 domain literal string with port
    ///                 (if NULL, then mechanisms requiring IPaddr are disabled)
    /// * `callbacks` - callbacks (e.g., authorization, lang, new getopt context)
    /// * `flags` - usage flags
    pub fn new_conn(
        &'_ self,
        service: &str,
        fqdn: Option<&str>,
        realm: Option<&str>,
        local_ip: Option<&str>,
        remote_ip: Option<&str>,
        callbacks: Option<&dyn SaslCallback>,
        flags: Option<SaslUsage>,
    ) -> Result<SaslServerConn<'_>, SaslStatus> {
        let mut conn: *mut sasl_conn_t = std::ptr::null_mut();
        let service = CString::new(service).unwrap();
        let fqdn = fqdn.map(|s| CString::new(s).unwrap());
        let realm = realm.map(|s| CString::new(s).unwrap());
        let local_ip = local_ip.map(|s| CString::new(s).unwrap());
        let remote_ip = remote_ip.map(|s| CString::new(s).unwrap());

        let res = unsafe {
            sasl_server_new(
                service.as_ptr(),
                fqdn.as_ref().map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                realm.as_ref().map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                local_ip.as_ref().map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                remote_ip.as_ref().map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                ptr::null(),
                flags.unwrap_or_default().bits() as u32,
                &mut conn as *mut *mut sasl_conn_t,
            )
        };

        match SaslStatus::try_from_primitive(res as isize).expect("invalid SASL outcome") {
            SaslStatus::Ok => Ok(SaslServerConn {
                server: self,
                conn,
                service,
                fqdn,
                realm,
                local_ip,
                remote_ip,
            }),
            e => Err(e),
        }
    }
}
impl Drop for SaslServer {
    fn drop(&mut self) {
        unsafe {
            sasl_server_done();
        }
    }
}

pub struct SaslServerConn<'a> {
    server: &'a SaslServer,
    conn: *mut sasl_conn_t,
    service: CString,
    fqdn: Option<CString>,
    realm: Option<CString>,
    local_ip: Option<CString>,
    remote_ip: Option<CString>,
}
impl Drop for SaslServerConn<'_> {
    fn drop(&mut self) {
        unsafe {
            sasl_dispose(&mut self.conn);
        }
    }
}
impl SaslServerConn<'_> {
    pub fn get_service(&self) -> String {
        self.service.to_string_lossy().to_string()
    }
    pub fn get_fqdn(&self) -> Option<String> {
        self.fqdn.as_ref().map(|s| s.to_string_lossy().to_string())
    }
    pub fn get_realm(&self) -> Option<String> {
        self.realm.as_ref().map(|s| s.to_string_lossy().to_string())
    }
    pub fn get_local_ip(&self) -> Option<String> {
        self.local_ip.as_ref().map(|s| s.to_string_lossy().to_string())
    }
    pub fn get_remote_ip(&self) -> Option<String> {
        self.remote_ip.as_ref().map(|s| s.to_string_lossy().to_string())
    }
    pub fn get_server(&self) -> &SaslServer {
        self.server
    }

    pub fn list_mechs(
        &self,
        user: Option<&str>,
        prefix: &str,
        sep: &str,
        suffix: &str,
    ) -> Result<Option<(String, usize)>, SaslStatus> {
        let user = user.map(|s| CString::new(s).unwrap());
        let prefix = CString::new(prefix).unwrap();
        let sep = CString::new(sep).unwrap();
        let suffix = CString::new(suffix).unwrap();

        let mut res:  *const c_char = ptr::null_mut();
        let mut plen = ptr::null_mut();
        let mut pcount = ptr::null_mut();

        let (code, res, count) = unsafe {
            let code = sasl_listmech(
                self.conn,
                user.map(|s| s.as_ptr()).unwrap_or(ptr::null()),
                prefix.as_ptr(),
                sep.as_ptr(),
                suffix.as_ptr(),
                &mut res as *mut *const c_char,
                *&mut plen,
                *&mut pcount
            );
            let res = if plen.is_null() {
                CStr::from_ptr(res).to_string_lossy().to_string()
            } else {
                let s: &[u8] = slice::from_raw_parts(res as *mut u8, plen as usize + 1);
                CStr::from_bytes_with_nul_unchecked(s).to_string_lossy().to_string()
            };

            (code, res, pcount as usize)
        };


        match SaslStatus::try_from_primitive(code as isize).expect("invalid SASL outcome") {
            SaslStatus::Ok => Ok(Some((res, count))),
            SaslStatus::NoMech => Ok(None),
            e => Err(e),
        }
    }

    pub fn start(&self, mech: &str, data: Option<&Vec<u8>>) -> SaslOutcome {
        let mech = CString::new(mech).unwrap();
        let data = data.map(|d| nul_terminated(&d));

        let (data_len, data_ptr) = data
            .map(|d| (d.len(), d.as_ptr()))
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
            SaslStatus::Ok => SaslOutcome::Ok(Some(unsafe {
                std::slice::from_raw_parts(out as *const u8, out_len as usize).to_vec()
            })),
            SaslStatus::Continue => SaslOutcome::Continue(unsafe {
                std::slice::from_raw_parts(out as *const u8, out_len as usize).to_vec()
            }),
            e => SaslOutcome::Error(e),
        }
    }

    pub fn step(&self, data: &Vec<u8>) -> SaslOutcome {
        let data = nul_terminated(data);
        let data_len = data.len();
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
            SaslStatus::Ok => SaslOutcome::Ok(Some(unsafe {
                std::slice::from_raw_parts(out as *const u8, out_len as usize).to_vec()
            })),
            SaslStatus::Continue => SaslOutcome::Continue(unsafe {
                std::slice::from_raw_parts(out as *const u8, out_len as usize).to_vec()
            }),
            e => SaslOutcome::Error(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::callback::DummySaslCallback;

    #[test]
    fn test_init_server() {
        {
            let _server = SaslServer::new(&DummySaslCallback, "test")
                .expect("failed to initialize SASL server");
        }
        // Make sure the server is dropped before the next test.

        let server = SaslServer::new(&DummySaslCallback, "test")
            .unwrap()
            .unwrap();
        server.new_conn(
            "test",
            None,
            None,
            None,
            None,
            None,
            None
        ).expect("failed to create SASL connection");
        let conn = server.new_conn(
            "test",
            Some( "localhost" ),
            Some("EXAMPLE.COM"),
            Some("127.0.0.1"),
            Some("8.8.8.8"),
            None,
            None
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
}
