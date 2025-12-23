use std::ffi::{CStr, c_char, c_int};
use std::ptr;

#[deprecated]
pub fn sasl_version() -> (String, isize) {
    let mut imp: *const c_char = ptr::null();
    let mut ver: c_int = 0;

    let imp = unsafe {
        sasl2_sys::sasl::sasl_version(&mut imp as *mut *const c_char, &mut ver);
        CStr::from_ptr(imp).to_string_lossy().to_string()
    };

    (imp, ver as isize)
}

pub fn sasl_version_info() -> (String, String, isize, isize, isize, isize) {
    let mut imp: *const c_char = ptr::null();
    let mut ver: *const c_char = ptr::null();
    let mut maj: c_int = 0;
    let mut min: c_int = 0;
    let mut step: c_int = 0;
    let mut patch: c_int = 0;

    let (imp, ver) = unsafe {
        sasl2_sys::sasl::sasl_version_info(
            &mut imp as *mut *const c_char,
            &mut ver as *mut *const c_char,
            &mut maj,
            &mut min,
            &mut step,
            &mut patch,
        );
        (
            CStr::from_ptr(imp).to_string_lossy().to_string(),
            CStr::from_ptr(ver).to_string_lossy().to_string(),
        )
    };

    (
        imp,
        ver,
        maj as isize,
        min as isize,
        step as isize,
        patch as isize,
    )
}

pub(crate) fn nul_terminated(data: &[u8]) -> Vec<u8> {
    if data.last() == Some(&0) {
        return data.to_vec()
    }

    let mut buf = Vec::with_capacity(data.len() + 1);
    buf.extend_from_slice(data);
    buf.push(0);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_version() {
        let (imp, ver) = sasl_version();
        eprintln!("SASL version: {} {}", imp, ver);
        assert!(imp.len() > 0);
        assert!(ver > 0);
    }

    #[test]
    fn test_version_info() {
        let (imp, ver, maj, min, step, patch) = sasl_version_info();
        eprintln!("SASL version: {} {}.{}.{}-{}", imp, maj, min, step, patch);
        assert!(imp.len() > 0);
        assert!(ver.len() > 0);
    }
}
