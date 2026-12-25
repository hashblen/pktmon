//! Finds which real-time stream settings let large packets through.
//!
//! A NIC with receive coalescing merges what it received into frames well past
//! the MTU, which the stream drops whole when they don't fit its buffer. This runs
//! one capture per setting and reports what came through and what was dropped.
//!
//! On a machine with WSL, a download from a listener in the VM gives such frames:
//!
//! ```text
//! wsl -e python3 -c "<listener on 23998 that sends forever>"
//! bufprobe --seconds 3 --tcp-sink <WSL IP>:23998 --download 10:8936 10:9000
//! ```
//!
//! Run as administrator:
//!
//! ```text
//! bufprobe [--seconds N] [--ports P1,P2] [--uso] [--tcp-sink HOST:PORT] [--download] [--legacy] MULT:TRUNC[:lift]...
//! bufprobe --seconds 60 --ports 23301,23302 10:9000 10:16000 10:65535 40:9000
//! ```
//!
//! Without `--uso`, generate the traffic during each capture, by logging into the
//! game. With `--uso`, the probe sends its own large UDP sends, split by the stack
//! into 1200-byte datagrams (UDP segmentation offload), to 192.0.2.1, an address
//! reserved for documentation that nothing answers on. Whether those show up as
//! one large packet depends on where the capture point sits in the stack.
//!
//! With `--tcp-sink`, the probe captures TCP on that port and streams data to a
//! listener there. Large send offload (LSO) hands the adapter TCP frames of up to
//! 64KB, so a listener behind an LSO-capable adapter, like a WSL VM's, gives
//! oversized packets on any machine. With `--download` too, the probe reads from
//! the listener instead, for whatever the other side's offloads hand over.

use std::{
    net::UdpSocket,
    os::windows::io::AsRawSocket,
    time::{Duration, Instant},
};

use pktmon::{
    Capture, RealTimeOptions,
    filter::{PktMonFilter, TransportProtocol},
};
use windows::Win32::Networking::WinSock::{IPPROTO_UDP, SOCKET, setsockopt};

/// `UDP_SEND_MSG_SIZE` from ws2ipdef.h.
const UDP_SEND_MSG_SIZE: i32 = 2;
const SEGMENT: usize = 1200;

struct Args {
    seconds: u64,
    ports: Vec<u16>,
    uso: bool,
    tcp_sink: Option<(String, u16)>,
    download: bool,
    legacy: bool,
    configs: Vec<RealTimeOptions>,
}

fn parse_args() -> Args {
    let mut args = Args {
        seconds: 10,
        ports: vec![23301, 23302],
        uso: false,
        tcp_sink: None,
        download: false,
        legacy: false,
        configs: Vec::new(),
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--seconds" => args.seconds = it.next().unwrap().parse().unwrap(),
            "--ports" => {
                args.ports = it
                    .next()
                    .unwrap()
                    .split(',')
                    .map(|p| p.parse().unwrap())
                    .collect()
            }
            "--uso" => args.uso = true,
            "--download" => args.download = true,
            "--legacy" => args.legacy = true,
            "--tcp-sink" => {
                let sink = it.next().unwrap();
                let (host, port) = sink.rsplit_once(':').expect("--tcp-sink is HOST:PORT");
                args.tcp_sink = Some((host.to_string(), port.parse().unwrap()));
            }
            config => {
                // MULT:TRUNC, or MULT:TRUNC:lift to lift PktMonApi.dll's limits.
                let mut parts = config.split(':');
                let (Some(mult), Some(trunc)) = (parts.next(), parts.next()) else {
                    panic!("settings are MULT:TRUNC[:lift], e.g. 10:9000 or 10:65534:lift");
                };
                args.configs.push(RealTimeOptions {
                    buffer_size_multiplier: mult.parse().unwrap(),
                    truncation_size: trunc.parse().unwrap(),
                    lift_size_limits: parts.next() == Some("lift"),
                });
            }
        }
    }
    if args.configs.is_empty() {
        // The default, then the old default, one past the limit.
        args.configs = vec![
            RealTimeOptions::default(),
            RealTimeOptions { truncation_size: 9000, ..Default::default() },
            RealTimeOptions {
                truncation_size: pktmon::PATCHED_MAX_TRUNCATION_SIZE,
                lift_size_limits: true,
                ..Default::default()
            },
        ];
    }
    args
}

/// Send `segments` datagrams of [`SEGMENT`] bytes as one send, for the stack to split.
fn send_uso(port: u16, segments: usize) -> std::io::Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    let size = (SEGMENT as u32).to_ne_bytes();
    let result = unsafe {
        setsockopt(
            SOCKET(socket.as_raw_socket() as usize),
            IPPROTO_UDP.0,
            UDP_SEND_MSG_SIZE,
            Some(&size),
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    socket.send_to(&vec![0x5a; SEGMENT * segments], ("192.0.2.1", port))?;
    Ok(())
}

/// Stream data to a TCP listener until the deadline, in writes large enough for LSO.
fn send_tcp(host: &str, port: u16, until: Instant, download: bool) -> std::io::Result<u64> {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect((host, port))?;
    let mut chunk = vec![0x5a; 256 * 1024];
    let mut moved = 0;
    while Instant::now() < until {
        if download {
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            moved += n as u64;
        } else {
            stream.write_all(&chunk)?;
            moved += chunk.len() as u64;
        }
    }
    Ok(moved)
}

fn probe(args: &Args, options: RealTimeOptions) {
    if args.legacy {
        println!("\n=== legacy backend");
    } else {
        println!(
            "\n=== multiplier {} truncation {}{}",
            options.buffer_size_multiplier,
            options.truncation_size,
            if options.lift_size_limits { " (limits lifted)" } else { "" }
        );
    }

    let capture = if args.legacy {
        Capture::legacy()
    } else {
        Capture::with_options(options)
    };
    let mut capture = match capture {
        Ok(capture) => capture,
        Err(e) => {
            println!("could not create the capture: {e}");
            return;
        }
    };
    let filters: Vec<(TransportProtocol, u16)> = match &args.tcp_sink {
        Some((_, port)) => vec![(TransportProtocol::TCP, *port)],
        None => args.ports.iter().map(|&p| (TransportProtocol::UDP, p)).collect(),
    };
    for (protocol, port) in filters {
        capture
            .add_filter(PktMonFilter {
                name: format!("{protocol:?} {port}"),
                transport_protocol: Some(protocol),
                port: port.into(),
                ..PktMonFilter::default()
            })
            .unwrap();
    }
    if let Err(e) = capture.start() {
        println!("could not start the capture: {e}");
        return;
    }

    let deadline = Instant::now() + Duration::from_secs(args.seconds);
    let sender = args.tcp_sink.clone().map(|(host, port)| {
        // Stop sending a little early, so what is in flight still gets captured.
        let until = deadline - Duration::from_millis(500);
        let download = args.download;
        std::thread::spawn(move || send_tcp(&host, port, until, download))
    });

    if args.tcp_sink.is_some() {
        println!("streaming TCP for {}s", args.seconds);
    } else if args.uso {
        // Give the stream a moment to come up.
        std::thread::sleep(Duration::from_millis(500));
        for segments in [1, 7, 8, 16, 40] {
            if let Err(e) = send_uso(args.ports[0], segments) {
                println!("USO send of {segments} segments failed: {e}");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    } else {
        println!("capturing for {}s, generate the traffic now", args.seconds);
    }

    let (mut packets, mut largest, mut over_mtu) = (0usize, 0usize, 0usize);
    let mut lengths = std::collections::BTreeMap::<usize, usize>::new();
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        if let Ok(packet) = capture.next_packet_timeout(left.min(Duration::from_millis(250))) {
            let len = packet.payload.to_vec().len();
            packets += 1;
            largest = largest.max(len);
            if len > 1514 {
                over_mtu += 1;
                *lengths.entry(len).or_default() += 1;
            }
        }
    }
    let stats = capture.stats();
    capture.stop().unwrap();
    if let Some(sender) = sender {
        match sender.join().unwrap() {
            Ok(moved) => println!("moved {} MB", moved / 1_000_000),
            Err(e) => println!("TCP send failed: {e}"),
        }
    }

    println!("packets: {packets}, largest: {largest}, over 1514 bytes: {over_mtu}");
    println!("over 1514 bytes by length: {lengths:?}");
    println!("{stats:#?}");
    capture.unload().unwrap();
}

fn main() {
    colog::default_builder()
        .filter_level(if std::env::var_os("BUFPROBE_DEBUG").is_some() { log::LevelFilter::Debug } else { log::LevelFilter::Info })
        .init();
    let mut args = parse_args();
    if args.legacy {
        // The settings are the real-time stream's, so one run is enough.
        args.configs.truncate(1);
    }
    for &options in &args.configs {
        probe(&args, options);
    }
}
