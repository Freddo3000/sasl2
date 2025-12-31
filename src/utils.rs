use crate::SaslStatus;
use num_enum::TryFromPrimitive;
use sasl2_sys::prelude::{sasl_decode64, sasl_encode64};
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

/// Returns a vector which lists all possible mechanisms that the library can supply
pub fn global_listmech() -> Option<Vec<String>> {
    let mut res = vec![];
    let mut i = 0;

    unsafe {
        let ptr = sasl2_sys::sasl::sasl_global_listmech();

        if ptr.is_null() {
            return None;
        }

        while !(*ptr.add(i)).is_null() {
            res.push(CStr::from_ptr(*ptr.add(i)).to_string_lossy().to_string());
            i += 1;
        }
    };

    Some(res)
}

/// base64 encode
/// # Parameters
/// `data`
/// : Input data
/// # Output
/// `Ok(String)`
/// : Base64 encoded string
///
/// `Err(SaslStatus::BufOver)`
/// : If result won't fit
pub fn encode64(data: &[u8]) -> Result<String, SaslStatus> {
    let bytes = 4 * data.len().div_ceil(3) + 1;
    let mut output: Vec<u8> = vec![0; bytes];
    let mut out_len = 0;

    let code = unsafe {
        sasl_encode64(
            data.as_ptr() as *const c_char,
            data.len() as u32,
            output.as_mut_ptr() as *mut c_char,
            bytes as u32,
            &mut out_len,
        )
    };

    match SaslStatus::try_from_primitive(code as isize).expect("invalid SASL outcome") {
        SaslStatus::Ok => Ok(unsafe {
            output.set_len(out_len as usize);
            String::from_utf8_unchecked(output)
        }),
        e => Err(e),
    }
}

/// base64 decode
/// # Parameters
/// `data`
/// : Input data
/// # Output
/// `Ok(Vec<u8>)`
/// : Base64 encoded string
///
/// `Err(SaslStatus::BufOver)`
/// : If result won't fit
///
/// `Err(SaslStatus::BadProt)`
/// : On bad base64
///
/// `Err(SaslStatus::Continue)`
/// : If the data does not end with `=` (undocumented)
pub fn decode64(data: String) -> Result<Vec<u8>, SaslStatus> {
    let len = data.len() / 4 * 3 + 3;
    let mut output: Vec<u8> = vec![0; len];
    let mut out_len = 0;

    let code = unsafe {
        sasl_decode64(
            data.as_ptr() as *const c_char,
            data.len() as u32,
            output.as_mut_ptr() as *mut c_char,
            len as u32,
            &mut out_len,
        )
    };

    match SaslStatus::try_from_primitive(code as isize).expect("invalid SASL outcome") {
        SaslStatus::Ok => Ok(unsafe {
            output.set_len(out_len as usize);
            output
        }),
        e => Err(e),
    }
}

pub(crate) fn nul_terminated(data: &[u8]) -> Vec<u8> {
    if data.last() == Some(&0) {
        return data.to_vec();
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
        #[allow(deprecated)]
        let (imp, ver) = sasl_version();
        eprintln!("SASL version: {} {}", imp, ver);
        assert!(!imp.is_empty());
        assert!(ver > 0);
    }

    #[test]
    fn test_version_info() {
        let (imp, ver, maj, min, step, patch) = sasl_version_info();
        eprintln!("SASL version: {} {}.{}.{}-{}", imp, maj, min, step, patch);
        assert!(!imp.is_empty());
        assert!(!ver.is_empty());
    }

    #[test]
    fn test_encode64_basic() {
        let data = b"hello world";
        let expected = "aGVsbG8gd29ybGQ=";

        let result = encode64(data);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), expected);
    }

    #[test]
    fn test_encode64_empty() {
        let data = b"";
        let expected = "";

        let result = encode64(data);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), expected);
    }

    #[test]
    fn test_encode64_partial_block() {
        let data = b"fo"; // 2 bytes
        let expected = "Zm8=";

        let result = encode64(data);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), expected);
    }

    #[test]
    fn test_decode64_basic() {
        let encoded = "aGVsbG8gd29ybGQ=".to_string();
        let expected = b"hello world";

        let result = decode64(encoded);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), expected);
    }

    #[test]
    fn test_decode64_empty() {
        let encoded = "".to_string();
        let expected: &[u8] = b"";

        let result = decode64(encoded);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), expected);
    }

    #[test]
    fn test_decode64_partial_block() {
        let encoded = "Zm8=".to_string(); // "fo"
        let expected = b"fo";

        let result = decode64(encoded);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), expected);
    }

    #[test]
    fn test_encode_then_decode() {
        let data = b"Base64 test data";
        let encoded = encode64(data).expect("encoding failed");
        let decoded = decode64(encoded).expect("decoding failed");
        assert_eq!(decoded, data);
    }

    #[test]
    fn test_decode_invalid_base64() {
        let invalid = "!!!=".to_string();

        let result = decode64(invalid);
        assert!(matches!(result, Err(SaslStatus::BadProt)));
    }
}
