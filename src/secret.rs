use sasl2_sys::prelude::*;
use std::alloc::{alloc, dealloc, Layout};
use std::ffi::{c_uint, c_ulong};
use std::mem::{align_of, size_of};
use std::ptr;
use log::trace;

#[derive(Debug)]
pub struct SaslSecret {
    ptr: *mut sasl_secret,
}

impl SaslSecret {
    unsafe fn make_sasl_secret(secret: &[u8]) -> *mut sasl_secret {
        trace!("SaslSecret::make_sasl_secret");
        let len = secret.len();

        // sasl_secret already includes 1 byte of data[1]
        let size = size_of::<sasl_secret>() + len - 1;
        let layout = Layout::from_size_align(size, align_of::<sasl_secret>())
            .expect("invalid layout");

        unsafe {
            let ptr = alloc(layout) as *mut sasl_secret;
            if ptr.is_null() {
                return ptr::null_mut();
            }

            (*ptr).len = len as c_ulong;

            ptr::copy_nonoverlapping(
                secret.as_ptr(),
                (*ptr).data.as_mut_ptr(),
                len,
            );
            ptr
        }
    }

    pub fn new(secret: &[u8]) -> Option<Self> {
        trace!("SaslSecret::new()");
        unsafe {
            let ptr = Self::make_sasl_secret(secret);
            (!ptr.is_null()).then(|| Self { ptr })
        }
    }

    pub fn as_ptr(&self) -> *mut sasl_secret {
        trace!("SaslSecret::as_ptr()");
        self.ptr
    }
}

impl Drop for SaslSecret {
    fn drop(&mut self) {
        trace!("SaslSecret::drop");
        unsafe {
            let len = (*self.ptr).len as usize;
            let size = size_of::<sasl_secret>() + len - 1;
            let layout =
                Layout::from_size_align(size, align_of::<sasl_secret>())
                    .expect("invalid layout");

            dealloc(self.ptr as *mut u8, layout);
        }
    }
}
