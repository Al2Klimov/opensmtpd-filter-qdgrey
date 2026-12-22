// SPDX-License-Identifier: GPL-3.0-or-later

mod ffi;
mod hardening;
mod key;
mod redis;

use hardening::hardening;
use redis::{Addr, Redis};
use std::collections::HashMap;
use std::env::args;
use std::io::{BufRead, Write, stdin, stdout};
use std::process::exit;

#[derive(Clone, Copy, PartialEq, PartialOrd)]
enum Level {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

fn log(lvl: Level, msg: &str, fields: &[(&str, &dyn std::fmt::Debug)]) {
    let name = match lvl {
        Level::Trace => "trace",
        Level::Debug => "debug",
        Level::Info => "info",
        Level::Warn => "warning",
        Level::Error => "error",
    };

    let mut line = format!("level={} msg={:?}", name, msg);
    for (k, v) in fields {
        line.push_str(&format!(" {}={:?}", k, v));
    }

    eprintln!("{}", line);
}

fn tokens2fields<'a>(
    tokens: &'a [&'a str],
    params: &'a &'a [&'a str],
) -> Vec<(&'static str, &'a dyn std::fmt::Debug)> {
    vec![
        ("protocol", &tokens[1]),
        ("timestamp", &tokens[2]),
        ("subsystem", &tokens[3]),
        ("phase", &tokens[4]),
        ("session", &tokens[5]),
        ("params", params),
    ]
}

fn usage(program: &str) {
    eprintln!("Usage of {}:\n  -redis HOST:PORT|/SOCKET", program);
}

fn parse_args() -> String {
    let mut argv = args();
    let program = argv.next().unwrap_or_default();
    let mut addr = String::new();

    while let Some(arg) = argv.next() {
        let flag = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'));
        match flag {
            Some("h") | Some("help") => {
                usage(&program);
                exit(0);
            }
            Some("redis") => match argv.next() {
                Some(v) => addr = v,
                None => {
                    eprintln!("flag needs an argument: -redis");
                    usage(&program);
                    exit(2);
                }
            },
            Some(f) if f.starts_with("redis=") => addr = f["redis=".len()..].to_string(),
            _ => {
                eprintln!("flag provided but not defined: {}", arg);
                usage(&program);
                exit(2);
            }
        }
    }

    addr
}

fn main() {
    let addr = match Addr::parse(&parse_args()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Bad -redis: {}", e);
            exit(2);
        }
    };

    hardening(&addr);
    let mut rds = Redis::new(addr);

    log(
        Level::Info,
        "For the terms of use, the source code and the authors see the projects this program is assembled from",
        &[("projects", &["https://github.com/Al2Klimov/opensmtpd-filter-qdgrey"])],
    );

    let mut ignore_lvl = Level::Debug;
    let mut senders_by_session = HashMap::<String, String>::new();
    let mut std_in = stdin().lock();
    let mut std_out = stdout().lock();
    let mut buf = Vec::<u8>::new();

    macro_rules! out {
        ($($arg:tt)*) => {{
            let _ = writeln!(std_out, $($arg)*);
            let _ = std_out.flush();
        }};
    }

    loop {
        buf.clear();
        match std_in.read_until(b'\n', &mut buf) {
            Ok(0) => {
                log(Level::Info, "End of stdin, terminating", &[]);
                return;
            }
            Ok(_) => {}
            Err(e) => {
                log(Level::Error, "Couldn't read stdin", &[("error", &e.to_string())]);
                exit(1);
            }
        }

        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        let line = String::from_utf8_lossy(&buf).into_owned();

        if line == "config|ready" {
            out!("register|report|smtp-in|tx-mail");
            out!("register|report|smtp-in|link-disconnect");
            out!("register|filter|smtp-in|rcpt-to");
            out!("register|ready");
            log(Level::Info, "Completed handshake", &[]);

            ignore_lvl = Level::Warn;
            continue;
        }

        let tokens: Vec<&str> = line.split('|').collect();

        match tokens[0] {
            "filter" if tokens.len() >= 7 => {
                let params = &tokens[7.min(tokens.len())..];
                let lf = tokens2fields(&tokens, &params);
                let mut allow_lvl = Level::Warn;
                let mut extra: Option<String> = None;

                if tokens[3] == "smtp-in" && tokens[4] == "rcpt-to" {
                    if let Some(sender) = senders_by_session.remove(tokens[5]) {
                        log(Level::Trace, "GC-ed mail sender", &lf);

                        if tokens.len() < 8 {
                            log(Level::Warn, "Recipient missing", &lf);
                        } else {
                            let prefix = key::key_prefix(&sender, tokens[7]);

                            let mut res = rds.run(&format!("{}grey", prefix), &format!("{}white", prefix));
                            if res.is_err() {
                                // Connection may be stale, retry once on a fresh one.
                                res = rds.run(&format!("{}grey", prefix), &format!("{}white", prefix));
                            }

                            match res {
                                Ok(i) => {
                                    match i {
                                        0 => log(Level::Info, "Greylisted", &lf),
                                        1 => log(Level::Info, "Still greylisted", &lf),
                                        _ => allow_lvl = Level::Info,
                                    }

                                    if i == 0 || i == 1 {
                                        out!("filter-result|{}|{}|reject|450 Greylisted", tokens[5], tokens[6]);
                                        continue;
                                    }
                                }
                                Err(e) => extra = Some(e),
                            }
                        }
                    } else {
                        log(Level::Warn, "Sender missing", &lf);
                    }
                }

                match &extra {
                    Some(e) => {
                        let mut f = lf.clone();
                        f.push(("error", e));
                        log(allow_lvl, "Allowing filter input", &f);
                    }
                    None => log(allow_lvl, "Allowing filter input", &lf),
                }

                out!("filter-result|{}|{}|proceed", tokens[5], tokens[6]);
                continue;
            }
            "report" if tokens.len() >= 6 && tokens[3] == "smtp-in" => match tokens[4] {
                "tx-mail" if tokens.len() >= 9 => {
                    let params = &tokens[6..];
                    let f = tokens2fields(&tokens, &params);

                    if tokens[7] == "ok" {
                        senders_by_session.insert(tokens[5].to_string(), tokens[8].to_string());
                        log(Level::Trace, "Noted mail sender", &f);
                    } else {
                        senders_by_session.remove(tokens[5]);
                        log(Level::Trace, "GC-ed mail sender", &f);
                    }

                    continue;
                }
                "link-disconnect" => {
                    let params = &tokens[6..];
                    let f = tokens2fields(&tokens, &params);

                    senders_by_session.remove(tokens[5]);
                    log(Level::Trace, "GC-ed mail sender", &f);
                    continue;
                }
                _ => {}
            },
            _ => {}
        }

        log(ignore_lvl, "Ignoring input", &[("input", &line)]);
    }
}
