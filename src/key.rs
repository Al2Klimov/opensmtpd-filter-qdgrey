// SPDX-License-Identifier: GPL-3.0-or-later

use crate::ffi;
use std::ffi::c_uint;
use std::ptr::null_mut;

fn sha256(data: &[u8]) -> Vec<u8> {
    let mut md = [0u8; ffi::EVP_MAX_MD_SIZE as usize];
    let mut len: c_uint = 0;

    let ok = unsafe {
        ffi::EVP_Digest(
            data.as_ptr() as *const _,
            data.len(),
            md.as_mut_ptr(),
            &mut len,
            ffi::EVP_sha256(),
            null_mut(),
        )
    };
    assert_eq!(ok, 1, "EVP_Digest failed");

    md[..len as usize].to_vec()
}

fn base64_raw_url(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);

    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &b)| acc | (b as u32) << (16 - 8 * i));

        for i in 0..=chunk.len() {
            out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }

    out
}

/// Returns the common prefix of the Redis keys for the given sender and recipient.
pub(crate) fn key_prefix(sender: &str, recipient: &str) -> String {
    let mut data = Vec::with_capacity(sender.len() + 1 + recipient.len());
    data.extend_from_slice(sender.as_bytes());
    data.push(b'\n');
    data.extend_from_slice(recipient.as_bytes());

    format!("opensmtpd-filter-qdgrey{{{}}}", base64_raw_url(&sha256(&data)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64() {
        assert_eq!(base64_raw_url(b""), "");
        assert_eq!(base64_raw_url(b"f"), "Zg");
        assert_eq!(base64_raw_url(b"fo"), "Zm8");
        assert_eq!(base64_raw_url(b"foo"), "Zm9v");
        assert_eq!(base64_raw_url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn sha() {
        assert_eq!(
            sha256(b"abc").iter().map(|b| format!("{:02x}", b)).collect::<String>(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
