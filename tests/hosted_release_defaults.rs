// Link the normal library exactly as a downstream crate does. The in-crate
// unit tests intentionally use smaller configuration fixtures.
#![cfg(feature = "std")]

use smoltcp::{config::ASSEMBLER_MAX_SEGMENT_COUNT, storage::Assembler};

#[test]
fn hosted_receive_reassembly_keeps_wan_ranges_without_build_overrides() {
    if option_env!("SMOLTCP_ASSEMBLER_MAX_SEGMENT_COUNT").is_some()
        || cfg!(any(
            feature = "assembler-max-segment-count-1",
            feature = "assembler-max-segment-count-2",
            feature = "assembler-max-segment-count-3",
            feature = "assembler-max-segment-count-4",
            feature = "assembler-max-segment-count-8",
            feature = "assembler-max-segment-count-16",
            feature = "assembler-max-segment-count-32",
        ))
    {
        return; // Explicit overrides remain supported for downstream projects.
    }
    assert_eq!(ASSEMBLER_MAX_SEGMENT_COUNT, 8192);

    let mut assembler = Assembler::new();
    for i in 0..ASSEMBLER_MAX_SEGMENT_COUNT {
        assembler.add(2 * i + 1, 1).unwrap();
    }
    assert_eq!(assembler.iter_data().count(), ASSEMBLER_MAX_SEGMENT_COUNT);
    assert!(assembler.add(2 * ASSEMBLER_MAX_SEGMENT_COUNT + 1, 1).is_err());
}

#[cfg(feature = "socket-tcp")]
#[test]
fn hosted_tcp_receive_and_transmit_defaults_are_asymmetric() {
    use smoltcp::socket::tcp::{HostedBufferConfig, Socket, SocketBuffer};

    let defaults = HostedBufferConfig::default();
    assert_eq!(defaults.controlled_send_span(), 256 * 1024 * 1024);
    let s = Socket::new_hosted(defaults);
    assert_eq!(s.recv_capacity(), 256 * 1024 * 1024);
    assert_eq!(s.send_capacity(), 128 * 1024 * 1024);

    let config = HostedBufferConfig::new(2 * 1024 * 1024, 1024 * 1024).unwrap();
    let s = Socket::new_hosted(config);
    assert_eq!((s.recv_capacity(), s.send_capacity()), (2_097_152, 1_048_576));

    assert!(HostedBufferConfig::new(0, 4).is_err());
    assert!(HostedBufferConfig::new(4, 0).is_err());
    assert!(HostedBufferConfig::new((1 << 30) + 1, 4).is_err());
    assert!(HostedBufferConfig::new(4, 1 << 30).is_err());
    let max = HostedBufferConfig::MAX_CONTROLLED_SEND_SPAN;
    assert_eq!(HostedBufferConfig::new(4, max).unwrap().controlled_send_span(), max);

    let mut rx = [0; 256];
    let mut tx = [0; 128];
    let s = Socket::new(SocketBuffer::new(&mut rx[..]), SocketBuffer::new(&mut tx[..]));
    assert_eq!((s.recv_capacity(), s.send_capacity()), (256, 128));
}
