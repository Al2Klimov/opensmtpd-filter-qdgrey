// SPDX-License-Identifier: GPL-3.0-or-later

use crate::ffi;
use std::ffi::{CStr, CString, c_char, c_int};
use std::ptr::null_mut;

const SCRIPT: &str = include_str!("redis.lua");

pub(crate) enum Addr {
    Tcp(String, u16),
    Unix(String),
}

impl Addr {
    pub(crate) fn parse(s: &str) -> Result<Self, String> {
        if s.starts_with('/') {
            return Ok(Addr::Unix(s.to_string()));
        }

        if s.is_empty() {
            return Ok(Addr::Tcp("localhost".to_string(), 6379));
        }

        match s.rsplit_once(':') {
            Some((host, port)) => Ok(Addr::Tcp(
                if host.is_empty() { "localhost" } else { host }.to_string(),
                port.parse().map_err(|_| format!("bad port: {}", port))?,
            )),
            None => Ok(Addr::Tcp(s.to_string(), 6379)),
        }
    }
}

pub(crate) struct Redis {
    addr: Addr,
    ctx: *mut ffi::redisContext,
}

impl Redis {
    pub(crate) fn new(addr: Addr) -> Self {
        Redis { addr, ctx: null_mut() }
    }

    fn connect(&mut self) -> Result<(), String> {
        if !self.ctx.is_null() {
            unsafe { ffi::redisFree(self.ctx) };
            self.ctx = null_mut();
        }

        let ctx = match &self.addr {
            Addr::Tcp(host, port) => {
                let h = CString::new(host.as_str()).map_err(|e| e.to_string())?;
                unsafe { ffi::redisConnect(h.as_ptr(), *port as c_int) }
            }
            Addr::Unix(path) => {
                let p = CString::new(path.as_str()).map_err(|e| e.to_string())?;
                unsafe { ffi::redisConnectUnix(p.as_ptr()) }
            }
        };

        if ctx.is_null() {
            return Err("out of memory".to_string());
        }

        let err = unsafe { (*ctx).err };
        if err != 0 {
            let msg = unsafe { c_str_to_string((*ctx).errstr.as_ptr()) };
            unsafe { ffi::redisFree(ctx) };
            return Err(msg);
        }

        self.ctx = ctx;
        Ok(())
    }

    /// Runs the greylisting script, (re)connecting lazily.
    pub(crate) fn run(&mut self, grey: &str, white: &str) -> Result<i64, String> {
        if self.ctx.is_null() {
            self.connect()?;
        }

        let args: [&[u8]; 5] = [b"EVAL", SCRIPT.as_bytes(), b"2", grey.as_bytes(), white.as_bytes()];
        let mut ptrs: Vec<*const c_char> = args.iter().map(|a| a.as_ptr() as *const c_char).collect();
        let lens: Vec<usize> = args.iter().map(|a| a.len()).collect();

        let reply = unsafe {
            ffi::redisCommandArgv(self.ctx, args.len() as c_int, ptrs.as_mut_ptr(), lens.as_ptr())
        } as *mut ffi::redisReply;

        if reply.is_null() {
            let msg = unsafe { c_str_to_string((*self.ctx).errstr.as_ptr()) };
            // Connection is broken, reconnect on next use.
            unsafe { ffi::redisFree(self.ctx) };
            self.ctx = null_mut();
            return Err(msg);
        }

        let res = unsafe {
            match (*reply).type_ as u32 {
                ffi::REDIS_REPLY_INTEGER => Ok((*reply).integer as i64),
                ffi::REDIS_REPLY_ERROR => Err(c_str_to_string((*reply).str_)),
                t => Err(format!("unexpected reply type {}", t)),
            }
        };

        unsafe { ffi::freeReplyObject(reply as *mut _) };
        res
    }
}

impl Drop for Redis {
    fn drop(&mut self) {
        if !self.ctx.is_null() {
            unsafe { ffi::redisFree(self.ctx) };
        }
    }
}

unsafe fn c_str_to_string(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }

    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}
