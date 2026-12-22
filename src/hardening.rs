// SPDX-License-Identifier: GPL-3.0-or-later

use crate::redis::Addr;

#[cfg(not(target_os = "openbsd"))]
pub(crate) fn hardening(_: &Addr) {}

#[cfg(target_os = "openbsd")]
pub(crate) fn hardening(addr: &Addr) {
    use crate::ffi;
    use std::ffi::CString;
    use std::ptr::null;

    let mut promises = "stdio tty".to_string();

    match addr {
        Addr::Tcp(_, _) => promises.push_str(" dns inet"),
        Addr::Unix(sock) => {
            let path = CString::new(sock.as_str()).unwrap();
            let perms = CString::new("rw").unwrap();

            if unsafe { ffi::unveil(path.as_ptr(), perms.as_ptr()) } != 0 {
                panic!("unveil failed");
            }

            if unsafe { ffi::unveil(null(), null()) } != 0 {
                panic!("unveil failed");
            }

            promises.push_str(" unix");
        }
    }

    let promises = CString::new(promises).unwrap();
    if unsafe { ffi::pledge(promises.as_ptr(), null()) } != 0 {
        panic!("pledge failed");
    }
}
