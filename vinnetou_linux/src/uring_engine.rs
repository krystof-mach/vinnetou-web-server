//! Linux `io_uring` per-core accept/recv/writev static HTTP/1.1 fast-path engine.
//!
//! Only this module within `vinnetou_linux` uses `unsafe` FFI pointers required by kernel
//! `io_uring` SQE submission (`opcode::Accept`, `opcode::Recv`, `opcode::Read`, `opcode::Writev`).
//! Non-fast-path connections (HTTP body, reverse proxy, TLS, WebSockets, range/stream misses)
//! hand off seamlessly with their buffered prefix bytes to the local Tokio fallback runtime.

#![allow(unsafe_code)]

use std::net::SocketAddr;
use vinnetou_core::{Result, VinnetouError};

#[cfg(target_os = "linux")]
pub struct UringFallbackConn {
    pub stream: std::net::TcpStream,
    pub prefix: Vec<u8>,
    pub peer: SocketAddr,
    pub listener_port: u16,
}

#[cfg(not(target_os = "linux"))]
pub struct UringFallbackConn {
    pub peer: SocketAddr,
    pub listener_port: u16,
}

/// Probes whether the running Linux kernel and container seccomp profile permit `io_uring`
/// (`Accept`, `Recv`, `Read`, `Writev`) on this host.
pub fn probe_io_uring() -> bool {
    #[cfg(all(target_os = "linux", feature = "uring"))]
    {
        use io_uring::{opcode, IoUring, Probe};
        let Ok(ring) = IoUring::new(64) else {
            return false;
        };
        let mut probe = Probe::new();
        if ring.submitter().register_probe(&mut probe).is_err() {
            return false;
        }
        probe.is_supported(opcode::Accept::CODE)
            && probe.is_supported(opcode::Recv::CODE)
            && probe.is_supported(opcode::Read::CODE)
            && probe.is_supported(opcode::Writev::CODE)
    }
    #[cfg(not(all(target_os = "linux", feature = "uring")))]
    {
        false
    }
}

/// Runs a synchronous per-core `io_uring` accept/recv/writev loop until `wake_rx` triggers shutdown.
#[cfg(all(target_os = "linux", feature = "uring"))]
pub fn run_uring_worker(
    worker_id: usize,
    server: std::sync::Arc<vinnetou_http::VinnetouServer>,
    std_listeners: Vec<(std::net::TcpListener, u16)>,
    wake_fd: std::os::fd::OwnedFd,
    shutdown_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    fallback_tx: tokio::sync::mpsc::UnboundedSender<UringFallbackConn>,
) -> Result<()> {
    use bytes::Bytes;
    use io_uring::{opcode, squeue, types, IoUring};
    use slab::Slab;
    use std::io::Write as _;
    use std::net::IpAddr;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::Ordering;
    use vinnetou_http::{RawHttp1FastOutcome, VinnetouServer};

    const TAG_MASK_KIND: u64 = 0b11 << 62;
    const TAG_ACCEPT: u64 = 1 << 62;
    const TAG_RECV: u64 = 2 << 62;
    const TAG_WRITE: u64 = 3 << 62;
    const TAG_WAKE: u64 = u64::MAX;
    const READ_BUF_CAP: usize = 16_384;

    struct ListenerSlot {
        _listener: std::net::TcpListener,
        raw_fd: i32,
        port: u16,
        addr: Box<libc::sockaddr_storage>,
        addr_len: Box<libc::socklen_t>,
    }

    struct ConnSlot {
        fd: Option<OwnedFd>,
        raw_fd: i32,
        peer: SocketAddr,
        listener_port: u16,
        read_buf: Box<[u8; READ_BUF_CAP]>,
        read_used: usize,
        head_prefix: Bytes,
        tail_buf: Box<Vec<u8>>,
        body: Bytes,
        write_offset: usize,
        total_write_len: usize,
        iovecs: Box<[libc::iovec; 3]>,
        keep_alive_after_write: bool,
        in_flight_recv: bool,
        in_flight_write: bool,
    }

    impl ConnSlot {
        fn new(fd: OwnedFd, peer: SocketAddr, listener_port: u16) -> Self {
            let raw_fd = fd.as_raw_fd();
            Self {
                fd: Some(fd),
                raw_fd,
                peer,
                listener_port,
                read_buf: Box::new([0u8; READ_BUF_CAP]),
                read_used: 0,
                head_prefix: Bytes::new(),
                tail_buf: Box::new(Vec::with_capacity(256)),
                body: Bytes::new(),
                write_offset: 0,
                total_write_len: 0,
                iovecs: Box::new([
                    libc::iovec {
                        iov_base: std::ptr::null_mut(),
                        iov_len: 0,
                    },
                    libc::iovec {
                        iov_base: std::ptr::null_mut(),
                        iov_len: 0,
                    },
                    libc::iovec {
                        iov_base: std::ptr::null_mut(),
                        iov_len: 0,
                    },
                ]),
                keep_alive_after_write: false,
                in_flight_recv: false,
                in_flight_write: false,
            }
        }
    }

    #[inline]
    fn push_sqe(ring: &mut IoUring, sqe: squeue::Entry) {
        // SAFETY: All callers pass heap-pinned buffers owned by `ListenerSlot`, `ConnSlot`, or `wake_buf`
        // which outlive `ring` (enforced by explicit `drop(ring)` prior to dropping slots).
        if unsafe { ring.submission().push(&sqe) }.is_err() {
            let _ = ring.submit();
            let _ = unsafe { ring.submission().push(&sqe) };
        }
    }

    fn queue_accept(ring: &mut IoUring, idx: usize, slot: &mut ListenerSlot) {
        // SAFETY: `addr` and `addr_len` are `Box`-allocated so relocation of `ListenerSlot` inside
        // `Vec` does not change their target memory address. They live until after `drop(ring)`.
        *slot.addr_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let sqe = opcode::Accept::new(
            types::Fd(slot.raw_fd),
            (&mut *slot.addr as *mut libc::sockaddr_storage).cast::<libc::sockaddr>(),
            &mut *slot.addr_len as *mut libc::socklen_t,
        )
        .build()
        .user_data(TAG_ACCEPT | (idx as u64));
        push_sqe(ring, sqe);
    }

    fn queue_recv(ring: &mut IoUring, key: usize, conn: &mut ConnSlot) {
        if conn.in_flight_recv || conn.read_used >= READ_BUF_CAP {
            return;
        }
        conn.in_flight_recv = true;
        let remaining = READ_BUF_CAP - conn.read_used;
        // SAFETY: `conn.read_buf` is a heap-pinned `Box<[u8; READ_BUF_CAP]>`. `in_flight_recv` prevents
        // any overlapping mutation until the CQE completes and `drop(ring)` precedes `drop(conns)`.
        let ptr = unsafe { conn.read_buf.as_mut_ptr().add(conn.read_used) };
        let sqe = opcode::Recv::new(types::Fd(conn.raw_fd), ptr, remaining as u32)
            .build()
            .user_data(TAG_RECV | (key as u64));
        push_sqe(ring, sqe);
    }

    fn queue_write_progress(ring: &mut IoUring, key: usize, conn: &mut ConnSlot) -> bool {
        let s0 = conn.head_prefix.as_ref();
        let s1 = conn.tail_buf.as_slice();
        let s2 = conn.body.as_ref();
        let parts = [s0, s1, s2];

        let mut offset = conn.write_offset;
        let mut iov_count = 0usize;
        for part in parts {
            if offset >= part.len() {
                offset -= part.len();
                continue;
            }
            let slice = &part[offset..];
            offset = 0;
            if !slice.is_empty() {
                conn.iovecs[iov_count] = libc::iovec {
                    iov_base: slice.as_ptr() as *mut libc::c_void,
                    iov_len: slice.len(),
                };
                iov_count += 1;
            }
        }
        if iov_count == 0 {
            return false;
        }

        conn.in_flight_write = true;
        // SAFETY: `conn.iovecs` and the three immutable buffers (`head_prefix`, `tail_buf`, `body`)
        // are heap-backed and stay untouched until the `TAG_WRITE` CQE is reaped (or `ring` dropped).
        let sqe = opcode::Writev::new(
            types::Fd(conn.raw_fd),
            conn.iovecs.as_ptr(),
            iov_count as u32,
        )
        .build()
        .user_data(TAG_WRITE | (key as u64));
        push_sqe(ring, sqe);
        true
    }

    #[inline]
    fn parse_peer_sockaddr(storage: &libc::sockaddr_storage, len: libc::socklen_t) -> SocketAddr {
        let fallback = SocketAddr::from(([127, 0, 0, 1], 0));
        if (storage.ss_family as libc::c_int) == libc::AF_INET
            && (len as usize) >= std::mem::size_of::<libc::sockaddr_in>()
        {
            // SAFETY: `ss_family == AF_INET` and `len >= sizeof(sockaddr_in)` verified above.
            let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            let ip = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            return SocketAddr::new(IpAddr::V4(ip), port);
        }
        if (storage.ss_family as libc::c_int) == libc::AF_INET6
            && (len as usize) >= std::mem::size_of::<libc::sockaddr_in6>()
        {
            // SAFETY: `ss_family == AF_INET6` and `len >= sizeof(sockaddr_in6)` verified above.
            let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            return SocketAddr::new(IpAddr::V6(ip), port);
        }
        fallback
    }

    fn process_buffered_request(
        ring: &mut IoUring,
        key: usize,
        conns: &mut Slab<ConnSlot>,
        server: &VinnetouServer,
        fallback_tx: &tokio::sync::mpsc::UnboundedSender<UringFallbackConn>,
    ) {
        let Some(conn) = conns.get_mut(key) else {
            return;
        };
        if conn.in_flight_write {
            return;
        }
        if conn.read_used == 0 {
            queue_recv(ring, key, conn);
            return;
        }

        let buf = &conn.read_buf[..conn.read_used];
        let mut parsed_hdrs = [httparse::EMPTY_HEADER; 48];
        let mut req = httparse::Request::new(&mut parsed_hdrs);
        let hdr_len = match req.parse(buf) {
            Ok(httparse::Status::Complete(n)) => n,
            Ok(httparse::Status::Partial) => {
                if conn.read_used >= READ_BUF_CAP {
                    conns.remove(key);
                } else {
                    queue_recv(ring, key, conn);
                }
                return;
            }
            Err(_) => {
                conns.remove(key);
                return;
            }
        };

        let method = req.method.unwrap_or("GET");
        let raw_uri = req.path.unwrap_or("/");
        let version = req.version.unwrap_or(1);

        let mut hdr_pairs: [(&str, &str); 48] = [("", ""); 48];
        let mut hdr_count = 0usize;
        let mut has_body = false;
        let mut conn_hdr: Option<&str> = None;

        for h in req.headers.iter() {
            let val = std::str::from_utf8(h.value).unwrap_or("");
            if h.name.eq_ignore_ascii_case("connection") {
                conn_hdr = Some(val);
            } else if h.name.eq_ignore_ascii_case("content-length") {
                if val.trim().parse::<u64>().unwrap_or(0) > 0 {
                    has_body = true;
                }
            } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                has_body = true;
            }
            if hdr_count < 48 {
                hdr_pairs[hdr_count] = (h.name, val);
                hdr_count += 1;
            }
        }

        let keep_alive = if version == 1 {
            !conn_hdr.is_some_and(|v| v.to_ascii_lowercase().contains("close"))
        } else {
            conn_hdr.is_some_and(|v| v.to_ascii_lowercase().contains("keep-alive"))
        };

        let outcome = server.try_handle_raw_http1_fast(
            method,
            raw_uri,
            &hdr_pairs[..hdr_count],
            has_body,
            keep_alive,
            conn.peer.ip(),
            conn.listener_port,
        );

        match outcome {
            RawHttp1FastOutcome::Response {
                head_prefix,
                body,
                req_id_seq,
                client_req_id,
                rate_hdrs,
                keep_alive: final_keep_alive,
            } => {
                if conn.read_used > hdr_len {
                    let rem = conn.read_used - hdr_len;
                    conn.read_buf.copy_within(hdr_len..conn.read_used, 0);
                    conn.read_used = rem;
                } else {
                    conn.read_used = 0;
                }

                conn.tail_buf.clear();
                let _ = conn.tail_buf.extend_from_slice(b"\r\nx-request-id: ");
                if let Some(ref cid) = client_req_id {
                    conn.tail_buf.extend_from_slice(cid.as_bytes());
                } else {
                    let _ = write!(&mut *conn.tail_buf, "vnt-{req_id_seq:016x}");
                }
                if let Some((limit, rem, reset)) = rate_hdrs {
                    let _ = write!(
                        &mut *conn.tail_buf,
                        "\r\nx-ratelimit-limit: {limit}\r\nx-ratelimit-remaining: {rem}\r\nx-ratelimit-reset: {reset}"
                    );
                }
                conn.tail_buf.extend_from_slice(b"\r\n\r\n");

                conn.total_write_len = head_prefix.len() + conn.tail_buf.len() + body.len();
                conn.write_offset = 0;
                conn.head_prefix = head_prefix;
                conn.body = body;
                conn.keep_alive_after_write = final_keep_alive;

                if !queue_write_progress(ring, key, conn) {
                    conns.remove(key);
                }
            }
            RawHttp1FastOutcome::Fallback => {
                let mut slot = conns.remove(key);
                if let Some(owned_fd) = slot.fd.take() {
                    let prefix = slot.read_buf[..slot.read_used].to_vec();
                    let std_stream = std::net::TcpStream::from(owned_fd);
                    let _ = std_stream.set_nonblocking(true);
                    let _ = fallback_tx.send(UringFallbackConn {
                        stream: std_stream,
                        prefix,
                        peer: slot.peer,
                        listener_port: slot.listener_port,
                    });
                }
            }
        }
    }

    let mut ring = IoUring::new(4096)
        .map_err(|e| VinnetouError::Io(std::io::Error::other(format!("io_uring init: {e}"))))?;

    let mut listeners: Vec<ListenerSlot> = std_listeners
        .into_iter()
        .map(|(l, port)| {
            let raw_fd = l.as_raw_fd();
            ListenerSlot {
                _listener: l,
                raw_fd,
                port,
                // SAFETY: `libc::sockaddr_storage` is a plain C POD struct valid when zero-initialized.
                addr: Box::new(unsafe { std::mem::zeroed::<libc::sockaddr_storage>() }),
                addr_len: Box::new(std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t),
            }
        })
        .collect();

    let mut conns: Slab<ConnSlot> = Slab::with_capacity(4096);
    let mut wake_buf: Box<[u8; 8]> = Box::new([0u8; 8]);
    let wake_raw_fd = wake_fd.as_raw_fd();

    // Arm wake eventfd + initial accepts.
    {
        // SAFETY: `wake_buf` is a heap-pinned `[u8; 8]` live until after `drop(ring)`.
        let wake_sqe = opcode::Read::new(types::Fd(wake_raw_fd), wake_buf.as_mut_ptr(), 8)
            .build()
            .user_data(TAG_WAKE);
        push_sqe(&mut ring, wake_sqe);
    }
    for (idx, slot) in listeners.iter_mut().enumerate() {
        queue_accept(&mut ring, idx, slot);
    }

    tracing::debug!(worker_id, listeners = listeners.len(), "io_uring worker loop active");

    while !shutdown_flag.load(Ordering::Acquire) {
        if let Err(err) = ring.submit_and_wait(1) {
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }

        // Collect CQE results first so we don't hold a borrow on `ring` while submitting follow-up SQEs.
        let mut completions: Vec<(u64, i32)> = Vec::with_capacity(256);
        {
            let cq = ring.completion();
            for cqe in cq {
                completions.push((cqe.user_data(), cqe.result()));
            }
        }

        for (user_data, res) in completions {
            if user_data == TAG_WAKE {
                if shutdown_flag.load(Ordering::Acquire) {
                    break;
                }
                // SAFETY: Re-arm `wake_buf` read for future reload/shutdown signals.
                let wake_sqe =
                    opcode::Read::new(types::Fd(wake_raw_fd), wake_buf.as_mut_ptr(), 8)
                        .build()
                        .user_data(TAG_WAKE);
                push_sqe(&mut ring, wake_sqe);
                continue;
            }

            let kind = user_data & TAG_MASK_KIND;
            let idx = (user_data & !TAG_MASK_KIND) as usize;

            if kind == TAG_ACCEPT {
                let Some(slot) = listeners.get_mut(idx) else {
                    continue;
                };
                if res >= 0 {
                    // SAFETY: Kernel returned a newly accepted socket fd via `Accept`.
                    let owned_fd = unsafe { OwnedFd::from_raw_fd(res) };
                    let peer = parse_peer_sockaddr(&slot.addr, *slot.addr_len);
                    let port = slot.port;
                    // Re-arm accept promptly before configuring the client connection.
                    queue_accept(&mut ring, idx, slot);

                    // Best-effort TCP_NODELAY & nonblocking on accepted fd.
                    let sock_ref = socket2::SockRef::from(&owned_fd);
                    let _ = sock_ref.set_tcp_nodelay(true);
                    let _ = sock_ref.set_nonblocking(true);

                    let entry = conns.vacant_entry();
                    let key = entry.key();
                    let conn = entry.insert(ConnSlot::new(owned_fd, peer, port));
                    queue_recv(&mut ring, key, conn);
                } else {
                    queue_accept(&mut ring, idx, slot);
                }
            } else if kind == TAG_RECV {
                let Some(conn) = conns.get_mut(idx) else {
                    continue;
                };
                conn.in_flight_recv = false;
                if res <= 0 {
                    conns.remove(idx);
                    continue;
                }
                conn.read_used += res as usize;
                process_buffered_request(&mut ring, idx, &mut conns, &server, &fallback_tx);
            } else if kind == TAG_WRITE {
                let Some(conn) = conns.get_mut(idx) else {
                    continue;
                };
                conn.in_flight_write = false;
                if res <= 0 {
                    conns.remove(idx);
                    continue;
                }
                conn.write_offset += res as usize;
                if conn.write_offset < conn.total_write_len {
                    if !queue_write_progress(&mut ring, idx, conn) {
                        conns.remove(idx);
                    }
                } else if conn.keep_alive_after_write {
                    conn.head_prefix = Bytes::new();
                    conn.body = Bytes::new();
                    conn.tail_buf.clear();
                    conn.write_offset = 0;
                    conn.total_write_len = 0;
                    if conn.read_used > 0 {
                        process_buffered_request(
                            &mut ring,
                            idx,
                            &mut conns,
                            &server,
                            &fallback_tx,
                        );
                    } else {
                        queue_recv(&mut ring, idx, conn);
                    }
                } else {
                    conns.remove(idx);
                }
            }
        }
    }

    // Drop kernel ring BEFORE freeing `conns`, `listeners`, and `wake_buf`.
    drop(ring);
    drop(conns);
    drop(listeners);
    drop(wake_buf);
    drop(wake_fd);
    Ok(())
}

#[cfg(not(all(target_os = "linux", feature = "uring")))]
pub fn run_uring_worker() -> Result<()> {
    Err(VinnetouError::Io(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "io_uring engine is only supported on Linux builds with the `uring` feature",
    )))
}
