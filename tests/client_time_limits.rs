//! What the time limits of the production transport cover, against real
//! sockets: the limit of a stream is on silence, the limit of a request is on
//! the whole exchange.

#![cfg(feature = "client")]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::thread;
use std::time::{Duration, Instant};

use cardanowall::client::{
    ClientTransport, RequestBody, ReqwestClientTransport, StreamOpenOptions, StreamingTransport,
};
use cardanowall::verifier::fetch::{HttpMethod, OutboundError};

/// The address of a server that answers one request with `pieces` pieces of
/// one byte, one every `every`, and then keeps the connection open.
fn trickle(pieces: usize, every: Duration) -> String {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
    let url = format!("http://{}/", listener.local_addr().expect("an address"));
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("a connection");
        let _ = stream.read(&mut [0u8; 4096]);
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
        for _ in 0..pieces {
            thread::sleep(every);
            if stream.write_all(b".").is_err() {
                return;
            }
        }
        // Reading ends when the client is gone.
        let _ = stream.read(&mut [0u8; 1]);
    });
    url
}

#[test]
fn a_stream_with_steady_traffic_outlives_its_silence_limit_and_a_silent_one_does_not() {
    const PIECES: usize = 25;
    let limit = Duration::from_millis(700);
    let url = trickle(PIECES, Duration::from_millis(40));
    let opened = Instant::now();
    let mut stream = ReqwestClientTransport::new()
        .open_stream(
            &url,
            &[],
            &StreamOpenOptions {
                idle_timeout: limit,
            },
        )
        .expect("a stream");
    let mut received = [0u8; PIECES];
    stream
        .body
        .read_exact(&mut received)
        .expect("every piece arrives");
    assert!(opened.elapsed() > limit);

    // Nothing more is sent, and the connection stays open.
    let quiet_since = Instant::now();
    assert!(stream.body.read(&mut [0u8; 1]).is_err());
    let waited = quiet_since.elapsed();
    // Ended by the limit, and not by a connection that broke.
    assert!(waited >= limit - Duration::from_millis(100), "{waited:?}");
    assert!(waited < Duration::from_secs(5), "{waited:?}");
}

#[test]
fn a_request_ends_at_its_limit_although_its_answer_keeps_trickling_in() {
    let url = trickle(1000, Duration::from_millis(20));
    let sent = Instant::now();
    let outcome = ReqwestClientTransport::new().send(
        &url,
        HttpMethod::Get,
        &[],
        &RequestBody::None,
        Duration::from_millis(300),
    );
    let waited = sent.elapsed();
    assert!(matches!(outcome, Err(OutboundError::Timeout { .. })));
    assert!(waited >= Duration::from_millis(250), "{waited:?}");
    assert!(waited < Duration::from_secs(5), "{waited:?}");
}
