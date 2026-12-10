//! A guest connection the host cannot or may not make is answered with
//! an ICMP unreachable or an RST instead of silence.
//!
//! The tap is faked with a unix datagram pair. Each test runs in its own
//! network namespace, whose routes decide how the host connect fails.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use presto_pasta::{Config, FlowDst, FlowFilter, Presto, proto, tap};
use rustix::thread::{UnshareFlags, unshare_unsafe};

const L3: usize = tap::VNET_HDR_LEN + proto::ETH_LEN;
const SYN_SEQ: u32 = 0x1234_5678;

// ICMP / ICMPv6 destination unreachable codes.
const NO_ROUTE: (u8, u8) = (0, 0);
const HOST_UNREACHABLE: (u8, u8) = (1, 3);
const PROHIBITED: (u8, u8) = (13, 1);

const UNROUTED_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const UNROUTED_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
const UNREACHABLE_V4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const UNREACHABLE_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1);
const PROHIBITED_V4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const PROHIBITED_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 1);
/// On a bridge without ports, so neighbor discovery fails. (A dummy
/// interface is NOARP and would let the connect time out instead.)
const ON_LINK_V4: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 77);
const ON_LINK_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 9, 0, 0, 0, 0, 0x77);

const NETNS_SETUP: &[&str] = &[
    "link set lo up",
    "route add unreachable 198.51.100.0/24",
    "-6 route add unreachable 2001:db8:1::/48",
    "route add prohibit 203.0.113.0/24",
    "-6 route add prohibit 2001:db8:2::/48",
    "link add br0 type bridge",
    "addr add 10.9.9.1/24 dev br0",
    "-6 addr add 2001:db8:9::1/64 dev br0 nodad",
    "link set br0 up",
];

const IN_NETNS: &str = "PRESTO_IN_NETNS";

/// Re-execute `test` as root in a fresh user and network namespace and
/// run `body` there; skipped where user namespaces are unavailable.
/// Not `common::run_in_userns`: the Nix sandbox has no `unshare`, which
/// is what makes the tap tests skip there.
fn in_netns(test: &str, body: fn()) {
    if std::env::var_os(IN_NETNS).is_some() {
        for args in NETNS_SETUP {
            let status = Command::new("ip").args(args.split_whitespace()).status();
            assert!(status.expect("run ip").success(), "ip {args} failed");
        }
        body();
        return;
    }
    // SAFETY: getuid and getgid cannot fail.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let (uid_map, gid_map) = (format!("0 {uid} 1"), format!("0 {gid} 1"));
    let mut cmd = Command::new(std::env::current_exe().expect("test binary"));
    cmd.args(["--exact", test, "--nocapture"])
        .env(IN_NETNS, "1");
    // SAFETY: the closure only makes system calls, on data prepared
    // before the fork.
    unsafe {
        cmd.pre_exec(move || {
            unshare_unsafe(UnshareFlags::NEWUSER | UnshareFlags::NEWNET)?;
            std::fs::write("/proc/self/setgroups", "deny")?;
            std::fs::write("/proc/self/uid_map", &uid_map)?;
            std::fs::write("/proc/self/gid_map", &gid_map)
        });
    }
    let out = match cmd.output() {
        Ok(out) => out,
        Err(e) => {
            eprintln!("skipping: user namespaces unavailable: {e}");
            return;
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    // "1 passed" catches a `test` that does not name the caller.
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed"),
        "{test} failed in its namespace: {}\n{stdout}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr),
    );
}

#[derive(Debug, PartialEq)]
enum Answer {
    /// The ICMP code.
    Unreachable(u8),
    Rst,
}

fn unreachable(dst: SocketAddr, (code4, code6): (u8, u8)) -> Answer {
    Answer::Unreachable(if dst.is_ipv4() { code4 } else { code6 })
}

struct Datapath {
    guest: UnixDatagram,
    cfg: Config,
    _stop: std::io::PipeWriter,
}

impl Datapath {
    /// Allows every flow: the refused-port cases target loopback.
    fn start() -> Self {
        Self::new(Some(Arc::new(|_: &FlowDst| true)))
    }

    fn new(allow_flow: Option<FlowFilter>) -> Self {
        let cfg = Config {
            allow_flow,
            ..Config::default()
        };
        let (guest, tap_end) = UnixDatagram::pair().expect("socketpair");
        // Covers neighbor discovery giving up after about 3 s.
        guest
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        let mut presto = Presto::new(cfg.clone(), OwnedFd::from(tap_end));
        let (stop_r, stop_w) = std::io::pipe().expect("pipe");
        presto.stop_on(OwnedFd::from(stop_r));
        std::thread::spawn(move || presto.run());
        Self {
            guest,
            cfg,
            _stop: stop_w,
        }
    }

    /// A guest frame from `sport` to `dst`: a TCP SYN, or a UDP datagram
    /// carrying `udp_payload`.
    fn frame(&self, dst: SocketAddr, sport: u16, udp_payload: Option<&[u8]>) -> Vec<u8> {
        let (ip_proto, l4_len) = match udp_payload {
            Some(p) => (proto::IPPROTO_UDP, proto::UDP_HDR_LEN + p.len()),
            None => (proto::IPPROTO_TCP, proto::TCP_HDR_LEN),
        };
        let len = u16::try_from(l4_len).expect("length");
        let mut f = vec![0u8; L3 + proto::IPV6_HDR_LEN + l4_len];
        let (ethertype, l4, pseudo) = match dst.ip() {
            IpAddr::V4(d) => {
                let src = self.cfg.guest4;
                proto::Ipv4Hdr::write(&mut f[L3..], src, d, ip_proto, len);
                let pseudo = proto::pseudo_v4(src, d, ip_proto, len);
                (proto::ETHERTYPE_IPV4, L3 + proto::IPV4_HDR_LEN, pseudo)
            }
            IpAddr::V6(d) => {
                let src = self.cfg.guest6;
                proto::Ipv6Hdr::write(&mut f[L3..], src, d, ip_proto, len);
                let pseudo = proto::pseudo_v6(src, d, ip_proto, len);
                (proto::ETHERTYPE_IPV6, L3 + proto::IPV6_HDR_LEN, pseudo)
            }
        };
        proto::EthHdr {
            dst: self.cfg.gateway_mac,
            src: [2, 0, 0, 0, 0, 1],
            ethertype,
        }
        .write(&mut f[tap::VNET_HDR_LEN..]);
        f.truncate(l4 + l4_len);
        let l4 = &mut f[l4..];
        if let Some(payload) = udp_payload {
            l4[proto::UDP_HDR_LEN..].copy_from_slice(payload);
            proto::UdpHdr::write(l4, sport, dst.port(), pseudo, false);
        } else {
            let ports = (sport, dst.port());
            proto::TcpHdr::write(
                l4,
                ports,
                SYN_SEQ,
                0,
                proto::TCP_SYN,
                65535,
                &[],
                pseudo,
                false,
            );
        }
        f
    }

    /// The datapath's next frame to the guest, which must answer `sent`
    /// in a way the guest kernel would match to its socket.
    fn answer(&self, sent: &[u8]) -> Answer {
        let mut buf = [0u8; 2048];
        let n = self.guest.recv(&mut buf).expect("no answer");
        let (sent, got) = (&sent[L3..], &buf[L3..n]);
        let v4 = sent[0] >> 4 == 4;
        // Offsets of the protocol and address fields, and header length.
        let (proto_at, addrs, ip_len) = if v4 {
            (9, 12..20, proto::IPV4_HDR_LEN)
        } else {
            (6, 8..40, proto::IPV6_HDR_LEN)
        };
        let half = addrs.len() / 2;
        let (src, dst) = got[addrs.clone()].split_at(half);
        assert_eq!([dst, src].concat(), sent[addrs.clone()], "addresses");
        let (l4, sent_l4) = (&got[ip_len..], &sent[ip_len..]);

        if got[proto_at] == proto::IPPROTO_TCP {
            let tcp = proto::TcpHdr::parse(l4).expect("TCP header");
            assert_eq!(tcp.src_port.to_be_bytes(), sent_l4[2..4], "port");
            assert_eq!(tcp.dst_port.to_be_bytes(), sent_l4[..2], "port");
            assert_ne!(tcp.flags & proto::TCP_RST, 0, "flags {:#x}", tcp.flags);
            assert_eq!(tcp.ack, SYN_SEQ + 1);
            return Answer::Rst;
        }
        let (icmp_type, pseudo) = if v4 {
            (proto::ICMP_DEST_UNREACH, 0)
        } else {
            let ip = proto::Ipv6Hdr::parse(got).expect("IPv6 header");
            let pseudo = proto::pseudo_v6(ip.src, ip.dst, proto::IPPROTO_ICMPV6, ip.payload_len);
            (proto::ICMPV6_DEST_UNREACH, pseudo)
        };
        assert_eq!(l4[0], icmp_type, "ICMP type");
        assert_eq!(proto::checksum(l4, pseudo), 0, "ICMP checksum");
        let quoted = &l4[proto::ICMP_HDR_LEN..];
        assert_eq!(quoted[proto_at], sent[proto_at], "quoted protocol");
        assert_eq!(quoted[addrs.clone()], sent[addrs], "quoted addresses");
        // Ports, and for TCP the sequence number.
        let l4_match = if sent[proto_at] == proto::IPPROTO_TCP {
            8
        } else {
            4
        };
        assert_eq!(
            quoted[ip_len..ip_len + l4_match],
            sent_l4[..l4_match],
            "quoted L4 header"
        );
        Answer::Unreachable(l4[1])
    }

    fn syn(&self, dst: SocketAddr, sport: u16) -> Answer {
        let syn = self.frame(dst, sport, None);
        self.guest.send(&syn).expect("send");
        self.answer(&syn)
    }

    fn datagram(&self, dst: SocketAddr, sport: u16) -> Answer {
        let datagram = self.frame(dst, sport, Some(b"ping"));
        self.guest.send(&datagram).expect("send");
        self.answer(&datagram)
    }

    /// Nothing is pending for the guest: its next frame answers a SYN
    /// sent now.
    fn assert_quiet(&self, sport: u16) {
        let dst = SocketAddr::new(UNROUTED_V4.into(), 443);
        assert_eq!(self.syn(dst, sport), unreachable(dst, NO_ROUTE));
    }
}

fn closed_port(ip: impl Into<IpAddr>) -> SocketAddr {
    TcpListener::bind((ip.into(), 0))
        .and_then(|l| l.local_addr())
        .expect("ephemeral port")
}

fn disable_ipv6() {
    for conf in ["all", "default", "lo"] {
        std::fs::write(format!("/proc/sys/net/ipv6/conf/{conf}/disable_ipv6"), "1")
            .expect("disable IPv6");
    }
}

/// How the host connect to each address fails.
const ROUTING_ERRORS: [(IpAddr, (u8, u8)); 6] = [
    (IpAddr::V4(UNROUTED_V4), NO_ROUTE),
    (IpAddr::V6(UNROUTED_V6), NO_ROUTE),
    (IpAddr::V4(UNREACHABLE_V4), HOST_UNREACHABLE),
    (IpAddr::V6(UNREACHABLE_V6), HOST_UNREACHABLE),
    (IpAddr::V4(PROHIBITED_V4), PROHIBITED),
    (IpAddr::V6(PROHIBITED_V6), PROHIBITED),
];

#[test]
fn tcp_connect_error() {
    in_netns("tcp_connect_error", || {
        let dp = Datapath::start();
        let mut sport = 40000..;
        let mut syn = |dst| dp.syn(dst, sport.next().expect("port"));

        for (ip, codes) in ROUTING_ERRORS {
            let dst = SocketAddr::new(ip, 443);
            assert_eq!(syn(dst), unreachable(dst, codes), "{dst}");
        }
        // Neighbor discovery fails after the connect has started.
        for ip in [IpAddr::from(ON_LINK_V4), ON_LINK_V6.into()] {
            let dst = SocketAddr::new(ip, 443);
            assert_eq!(syn(dst), unreachable(dst, HOST_UNREACHABLE), "{dst}");
        }
        // ECONNREFUSED, and EINVAL (link-local without a scope), which
        // no ICMP code describes.
        for dst in [
            closed_port(Ipv4Addr::LOCALHOST),
            closed_port(Ipv6Addr::LOCALHOST),
            SocketAddr::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1).into(), 443),
        ] {
            assert_eq!(syn(dst), Answer::Rst, "{dst}");
        }
    });
}

#[test]
fn udp_connect_error() {
    in_netns("udp_connect_error", || {
        let dp = Datapath::start();
        for (sport, (ip, codes)) in (40000..).zip(ROUTING_ERRORS) {
            let dst = SocketAddr::new(ip, 53);
            assert_eq!(dp.datagram(dst, sport), unreachable(dst, codes), "{dst}");
        }

        // A GSO frame of four segments gets one answer.
        let dst = SocketAddr::new(PROHIBITED_V4.into(), 53);
        let mut gso = dp.frame(dst, 40100, Some(b"ping"));
        let vnet = tap::VnetHdr {
            gso_type: tap::VIRTIO_NET_HDR_GSO_UDP_L4,
            gso_size: 1,
            ..tap::VnetHdr::default()
        };
        gso[..tap::VNET_HDR_LEN].copy_from_slice(&vnet.to_bytes());
        dp.guest.send(&gso).expect("send");
        assert_eq!(dp.answer(&gso), unreachable(dst, PROHIBITED));
        dp.assert_quiet(40101);
    });
}

/// An IPv6 connect then fails with EADDRNOTAVAIL.
#[test]
fn host_without_ipv6() {
    in_netns("host_without_ipv6", || {
        disable_ipv6();
        let dp = Datapath::start();
        let dst = SocketAddr::new(UNROUTED_V6.into(), 443);
        assert_eq!(dp.syn(dst, 40000), Answer::Rst);
        assert_eq!(dp.datagram(dst, 40001), unreachable(dst, NO_ROUTE));
    });
}

#[test]
fn flow_refused_by_policy() {
    let dp = Datapath::new(Some(Arc::new(|_: &FlowDst| false)));
    for (sport, ip) in (40000..)
        .step_by(2)
        .zip([IpAddr::from(UNROUTED_V4), UNROUTED_V6.into()])
    {
        let dst = SocketAddr::new(ip, 443);
        assert_eq!(dp.syn(dst, sport), unreachable(dst, PROHIBITED));
        assert_eq!(dp.datagram(dst, sport + 1), unreachable(dst, PROHIBITED));
    }
}

/// A host `connect()` to `0.0.0.0` or `::` reaches loopback, so these are
/// refused under the default policy and under one that allows everything.
#[test]
fn unspecified_destination_does_not_reach_host_loopback() {
    let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listen on 127.0.0.1");
    let v6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).expect("listen on ::1");
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind 127.0.0.1");
    let port = |l: &TcpListener| l.local_addr().expect("listener").port();
    let syns = [
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, port(&v4))),
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, port(&v6))),
        SocketAddr::from((Ipv4Addr::UNSPECIFIED.to_ipv6_mapped(), port(&v4))),
    ];
    let udp_port = udp.local_addr().expect("socket").port();
    let datagram = SocketAddr::from((Ipv4Addr::UNSPECIFIED, udp_port));

    for dp in [Datapath::new(None), Datapath::start()] {
        for (sport, dst) in (40000..).zip(syns) {
            assert_eq!(dp.syn(dst, sport), unreachable(dst, PROHIBITED), "{dst}");
        }
        let answer = dp.datagram(datagram, 40003);
        assert_eq!(answer, unreachable(datagram, PROHIBITED));
    }
    for listener in [&v4, &v6] {
        listener.set_nonblocking(true).expect("nonblocking");
        let accepted = listener.accept();
        assert!(accepted.is_err(), "accepted {accepted:?}");
    }
    udp.set_nonblocking(true).expect("nonblocking");
    let got = udp.recv_from(&mut [0u8; 16]);
    assert!(got.is_err(), "127.0.0.1 got a datagram: {got:?}");
}

/// RFC 1122 3.2.2 and 4.2.3.10.
#[test]
fn multicast_and_broadcast_get_no_answer() {
    in_netns("multicast_and_broadcast_get_no_answer", || {
        let dp = Datapath::start();
        let multicast = Ipv4Addr::new(224, 0, 0, 1);
        for (sport, ip) in (40000..).step_by(2).zip([
            IpAddr::from(multicast),
            Ipv4Addr::BROADCAST.into(),
            Ipv6Addr::new(0xff0e, 0, 0, 0, 0, 0, 0, 1).into(),
            multicast.to_ipv6_mapped().into(),
        ]) {
            let dst = SocketAddr::new(ip, 443);
            for udp in [None, Some(&b"ping"[..])] {
                dp.guest.send(&dp.frame(dst, sport, udp)).expect("send");
            }
            dp.assert_quiet(sport + 1);
        }
    });
}
