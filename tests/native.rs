#![cfg(not(target_arch = "wasm32"))]
//! Two connections of the native backend on one machine: through
//! descriptions, through none (one dialing the other's port), and through a
//! TURN server alone.

mod turn;

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use deacy::{ChannelId, ChannelOptions, Configuration, Event, IceServer, Options, PeerConnection, SdpType, State};

const LOSSY: ChannelOptions = ChannelOptions {
    stream: 0,
    ordered: false,
    max_retransmits: Some(0),
};
const RELIABLE: ChannelOptions = ChannelOptions {
    stream: 1,
    ordered: true,
    max_retransmits: None,
};

/// A connection, its two channels, and what it said.
struct Side {
    pc: PeerConnection,
    channels: [ChannelId; 2],
    open: Vec<ChannelId>,
    got: Vec<(ChannelId, Vec<u8>)>,
    states: Vec<State>,
}

impl Side {
    fn new(config: Configuration) -> Side {
        let mut pc = PeerConnection::new(config).unwrap();
        let channels = [
            pc.create_channel("lossy", LOSSY).unwrap(),
            pc.create_channel("reliable", RELIABLE).unwrap(),
        ];
        Side {
            pc,
            channels,
            open: Vec::new(),
            got: Vec::new(),
            states: Vec::new(),
        }
    }

    /// Take what it said, its descriptions and candidates to `other`.
    fn pump(&mut self, other: &mut Side, type_: SdpType) {
        while let Some(event) = self.pc.poll() {
            match event {
                Event::Description(sdp) => {
                    other.pc.set_remote_description(type_, &sdp).unwrap();
                    if type_ == SdpType::Offer {
                        other.pc.set_local_description(SdpType::Answer).unwrap();
                    }
                }
                Event::Candidate(line) => other.pc.add_remote_candidate(&line).unwrap(),
                Event::State(state) => self.states.push(state),
                Event::Open(channel) => self.open.push(channel),
                Event::Closed(_) => {}
                Event::Message(channel, data) => self.got.push((channel, data)),
            }
        }
    }

    fn up(&self) -> bool {
        self.open.len() == 2
    }
}

/// A browser that takes its own offer back can only take one whose section has
/// the name it gave its own: 0.
#[test]
fn an_offer_names_its_section_as_browsers_do() {
    let mut a = Side::new(Configuration::default());
    a.pc.set_local_description(SdpType::Offer).unwrap();
    let Some(Event::Description(sdp)) = a.pc.poll() else {
        panic!("no description");
    };
    assert!(
        sdp.contains("a=mid:0\r\n") && sdp.contains("a=group:BUNDLE 0\r\n"),
        "{sdp}"
    );
}

/// Run both until `done`, or fail.
fn run(a: &mut Side, b: &mut Side, what: &str, mut done: impl FnMut(&Side, &Side) -> bool) {
    let from = Instant::now();
    loop {
        a.pump(b, SdpType::Offer);
        b.pump(a, SdpType::Answer);
        if done(a, b) {
            return;
        }
        assert!(
            from.elapsed() < Duration::from_secs(20),
            "{what}: {:?} {:?}",
            a.states,
            b.states
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Both up, then a message each way on each channel, then one closes and the
/// other hears.
fn trade(a: &mut Side, b: &mut Side, relayed: bool) {
    run(a, b, "opening", |a, b| a.up() && b.up());
    for i in 0..2 {
        a.pc.send(a.channels[i], &[b'a', i as u8]).unwrap();
        b.pc.send(b.channels[i], &[b'b', i as u8]).unwrap();
    }
    run(a, b, "trading", |a, b| a.got.len() == 2 && b.got.len() == 2);
    assert_eq!((a.pc.relayed(), b.pc.relayed()), (Some(relayed), Some(relayed)));
    for i in 0..2 {
        assert!(a.got.contains(&(a.channels[i], vec![b'b', i as u8])));
        assert!(b.got.contains(&(b.channels[i], vec![b'a', i as u8])));
    }
    let closed = Instant::now();
    a.pc.close();
    run(a, b, "closing", |a, b| {
        a.states.last() == Some(&State::Closed) && !matches!(b.states.last(), Some(State::Connected))
    });
    // (Told, not found out by silence.)
    assert!(closed.elapsed() < Duration::from_secs(2));
}

#[test]
fn two_connections_trade_messages() {
    let (mut a, mut b) = (Side::new(Configuration::default()), Side::new(Configuration::default()));
    a.pc.set_local_description(SdpType::Offer).unwrap();
    trade(&mut a, &mut b, false);
}

#[test]
fn an_offer_takes_the_place_of_this_sides_own() {
    let (mut a, mut b) = (Side::new(Configuration::default()), Side::new(Configuration::default()));
    a.pc.set_local_description(SdpType::Offer).unwrap();
    b.pc.set_local_description(SdpType::Offer).unwrap();
    // (Its own offer goes nowhere.)
    assert!(matches!(b.pc.poll(), Some(Event::Description(_))));
    trade(&mut a, &mut b, false);
}

#[tokio::test]
async fn events_are_waited_for_until_the_end() {
    let (mut a, mut b) = (Side::new(Configuration::default()), Side::new(Configuration::default()));
    a.pc.set_local_description(SdpType::Offer).unwrap();
    let (mut open, mut closing) = (0, false);
    loop {
        tokio::select! {
            event = a.pc.event(), if !closing => match event.unwrap() {
                Event::Description(sdp) => {
                    b.pc.set_remote_description(SdpType::Offer, &sdp).unwrap();
                    b.pc.set_local_description(SdpType::Answer).unwrap();
                }
                Event::Candidate(line) => b.pc.add_remote_candidate(&line).unwrap(),
                Event::Open(_) => open += 1,
                _ => {}
            },
            event = b.pc.event() => match event {
                Some(Event::Description(sdp)) => a.pc.set_remote_description(SdpType::Answer, &sdp).unwrap(),
                Some(Event::Candidate(line)) => a.pc.add_remote_candidate(&line).unwrap(),
                Some(Event::Open(_)) => open += 1,
                Some(Event::Closed(_)) => open -= 1,
                Some(_) => {}
                None => break,
            },
            _ = tokio::time::sleep(Duration::from_secs(20)) => panic!("{open} open"),
        }
        if open == 4 && !closing {
            closing = true;
            a.pc.close();
        }
    }
    // (The other side's two, closed.)
    assert_eq!(open, 2);
    assert_eq!(b.pc.event().await, None);
}

#[test]
fn a_reliable_channel_keeps_its_order() {
    let (mut a, mut b) = (Side::new(Configuration::default()), Side::new(Configuration::default()));
    a.pc.set_local_description(SdpType::Offer).unwrap();
    run(&mut a, &mut b, "opening", |a, b| a.up() && b.up());
    // (Many times what the channel's buffer holds.)
    let messages: Vec<Vec<u8>> = (0..500u32).map(|i| i.to_le_bytes().repeat(1000)).collect();
    for message in &messages {
        a.pc.send(a.channels[1], message).unwrap();
    }
    run(&mut a, &mut b, "sending", |_, b| b.got.len() == messages.len());
    assert!(b.got.iter().map(|(_, data)| data).eq(&messages));
}

#[test]
fn what_was_sent_before_closing_arrives() {
    let (mut a, mut b) = (Side::new(Configuration::default()), Side::new(Configuration::default()));
    a.pc.set_local_description(SdpType::Offer).unwrap();
    run(&mut a, &mut b, "opening", |a, b| a.up() && b.up());
    // (More than the channel's buffer holds.)
    for i in 0..40u8 {
        a.pc.send(a.channels[1], &[i; 10_000]).unwrap();
    }
    a.pc.close();
    run(&mut a, &mut b, "closing", |_, b| {
        b.states.last() == Some(&State::Closed)
    });
    assert_eq!(b.got.len(), 40);
}

#[test]
fn a_direct_start_needs_no_descriptions() {
    let port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let config = |port: u16, name: &str| Configuration {
        native: Options {
            bind: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
            ice_credentials: Some((name.to_string(), "a password both sides know".replace(' ', ""))),
            skip_fingerprint_check: true,
            ..Options::default()
        },
        ..Configuration::default()
    };
    let (mut a, mut b) = (Side::new(config(0, "dialer")), Side::new(config(port, "host")));
    let password = "apasswordbothsidesknow";
    b.pc.start_direct("dialer", password, false).unwrap();
    a.pc.start_direct("host", password, true).unwrap();
    a.pc.add_remote_candidate(&format!("candidate:1 1 UDP 2122317823 127.0.0.1 {port} typ host"))
        .unwrap();
    trade(&mut a, &mut b, false);
}

#[test]
fn a_connection_goes_through_a_turn_server_alone() {
    let server = turn::TurnServer::start("user", "password");
    let config = || Configuration {
        ice_servers: vec![IceServer {
            urls: vec![server.url()],
            username: "user".into(),
            credential: "password".into(),
        }],
        relay_only: true,
        ..Configuration::default()
    };
    let (mut a, mut b) = (Side::new(config()), Side::new(config()));
    a.pc.set_local_description(SdpType::Offer).unwrap();
    trade(&mut a, &mut b, true);
    assert!(server.relayed() > 0);
}
