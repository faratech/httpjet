use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

pub fn write_accepting_worker(tag: &str, ignore_sigterm: bool) -> PathBuf {
    let path = std::env::temp_dir().join(format!("hj-{tag}-worker-{}.py", std::process::id()));
    let signal_setup = if ignore_sigterm {
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\nsignal.signal(signal.SIGUSR1, signal.SIG_IGN)"
    } else {
        ""
    };
    let source = format!(
        r#"#!/usr/bin/python3
import signal
import socket
import struct
import os

{signal_setup}
# The supervisor's pre_exec already made this a session leader; like lsphp,
# ignore setsid's EPERM.
try:
    os.setsid()
except PermissionError:
    pass
listener = socket.socket(fileno=0)
# lsphp flags its little-endian packets with its LSAPI_ENDIAN, which is BIG on aarch64.
FLAG = bytes([{flag}])

while True:
    stream, _ = listener.accept()
    try:
        pid = os.getpid()
        stream.sendall(b"LS\x06" + FLAG + struct.pack("=I", 16) + b"\x00PID" + struct.pack("=i", pid))
        header = b""
        while len(header) < 8:
            chunk = stream.recv(8 - len(header))
            if not chunk:
                break
            header += chunk
        if len(header) == 8:
            total = struct.unpack("=I", header[4:8])[0]
            remaining = total - 8
            while remaining:
                chunk = stream.recv(remaining)
                if not chunk:
                    break
                remaining -= len(chunk)
            body = str(pid).encode()
            response_header = struct.pack("=ii", 0, 200)
            stream.sendall(b"LS\x03" + FLAG + struct.pack("=I", 8 + len(response_header)) + response_header)
            stream.sendall(b"LS\x04" + FLAG + struct.pack("=I", 8 + len(body)) + body)
            stream.sendall(b"LS\x05" + FLAG + struct.pack("=I", 8))
    finally:
        stream.close()
"#,
        flag = hj_lsapi::proto::HOST_LSAPI_ENDIAN,
    );
    std::fs::write(&path, source).unwrap();
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&path, perms).unwrap();
    path
}

#[allow(dead_code)]
pub fn php_config(command: PathBuf) -> hj_core::config::PhpConfig {
    hj_core::config::PhpConfig {
        handler_id: "lsphp".into(),
        command,
        suffixes: vec!["php".into()],
        env: vec![],
        max_conns: 2,
        init_timeout: std::time::Duration::from_secs(5),
        retry_timeout: std::time::Duration::from_secs(0),
        pc_keep_alive_timeout: std::time::Duration::from_secs(0),
        backlog: 1024,
        run_on_startup: 1,
        mem_soft_limit: None,
        mem_hard_limit: None,
        detached_mode: false,
        max_process_time: None,
        cpu_limit_secs: None,
        proc_soft_limit: None,
        proc_hard_limit: None,
        max_idle_time: None,
        min_restart_interval: std::time::Duration::from_secs(10),
        max_restart_backoff: std::time::Duration::from_secs(30),
    }
}
