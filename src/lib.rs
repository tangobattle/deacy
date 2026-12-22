//! WebRTC data channels between two peers, one API everywhere. Natively a
//! connection is [str0m](https://docs.rs/str0m)'s (ICE, DTLS and SCTP in
//! pure Rust, sans I/O), with the sockets, timers, candidates and TURN
//! relays this crate's, on a thread of its own; on wasm32 it is the
//! browser's own `RTCPeerConnection`.
//!
//! A [`PeerConnection`] is told things by calls, and says what happened as
//! [`Event`]s taken in turn: with [`PeerConnection::poll`], which never waits,
//! so a game's frame loop can drive it, or with [`PeerConnection::event`] in a
//! task of any runtime's.
//!
//! How two peers meet is the caller's: this crate makes descriptions and
//! candidates and takes the other side's, and carrying them across (a
//! signaling server, say) is up to the program. Natively two peers can also
//! meet with no exchange at all, one dialing the other's address
//! (`PeerConnection::start_direct`).
//!
//! ```no_run
//! # fn main() -> Result<(), deacy::Error> {
//! # fn say(_: &str) {}
//! use deacy::{ChannelOptions, Configuration, Event, PeerConnection, SdpType};
//!
//! let mut pc = PeerConnection::new(Configuration::default())?;
//! // Both sides make the same channels, by their stream numbers.
//! let moves = pc.create_channel("moves", ChannelOptions { stream: 0, ordered: false, max_retransmits: Some(0) })?;
//! pc.set_local_description(SdpType::Offer)?;
//! loop {
//!     while let Some(event) = pc.poll() {
//!         match event {
//!             Event::Description(sdp) => say(&sdp),
//!             Event::Candidate(line) => say(&line),
//!             Event::Open(channel) if channel == moves => pc.send(moves, b"hello")?,
//!             Event::Message(_, data) => println!("{data:?}"),
//!             _ => {}
//!         }
//!     }
//!     // (And the other side's answer and candidates, as they come:
//!     // `set_remote_description`, `add_remote_candidate`.)
//! }
//! # }
//! ```

#![forbid(unsafe_code)]

mod events;
#[cfg(not(target_arch = "wasm32"))]
mod native;
#[cfg(target_arch = "wasm32")]
mod web;

#[cfg(not(target_arch = "wasm32"))]
pub use native::{Options, PeerConnection, reaches};
#[cfg(target_arch = "wasm32")]
pub use web::{PeerConnection, reaches};

use std::fmt;

impl PeerConnection {
    /// The next thing the connection has to say, waited for; `None` once it
    /// has said [`State::Closed`], after which there is nothing.
    pub async fn event(&mut self) -> Option<Event> {
        std::future::poll_fn(|cx| self.poll_event(cx)).await
    }
}

/// One of a connection's data channels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChannelId(usize);

/// What a connection has to say, in turn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// This side's description, made
    /// ([`PeerConnection::set_local_description`]), for the other side:
    /// before its candidates.
    Description(String),
    /// One of this side's candidates (`candidate:...`), for the other side,
    /// as each is found.
    Candidate(String),
    State(State),
    Open(ChannelId),
    Closed(ChannelId),
    /// A message that came on a channel. (Its bytes are all there is of it:
    /// no text or binary type.)
    Message(ChannelId, Vec<u8>),
}

/// A connection's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Checking candidate pairs.
    Connecting,
    /// ICE and DTLS through.
    Connected,
    /// The pair in use stopped answering (it may come back).
    Disconnected,
    /// The connection broke, or found no way through. (One that was never up
    /// may still come up, on a candidate it is told later.)
    Failed,
    /// Closed, by this side or the other.
    Closed,
}

/// A description's kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdpType {
    Offer,
    Answer,
}

/// A STUN or TURN server, as the browser's `RTCIceServer` has it: its URLs,
/// `stun:HOST[:PORT]`, `turn:HOST[:PORT][?transport=udp|tcp]` or
/// `turns:HOST[:PORT][?transport=tcp]`, and a TURN server's credentials.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IceServer {
    pub urls: Vec<String>,
    pub username: String,
    pub credential: String,
}

impl IceServer {
    /// A server without credentials (STUN).
    pub fn new(url: &str) -> IceServer {
        IceServer {
            urls: vec![url.to_string()],
            ..IceServer::default()
        }
    }
}

/// How a connection is made.
#[derive(Clone, Debug, Default)]
pub struct Configuration {
    /// The STUN and TURN servers. The browser takes every URL; natively a
    /// connection relays over UDP only (`turn:` without `transport=tcp`, on
    /// up to two TURN servers), and the others are left out.
    pub ice_servers: Vec<IceServer>,
    /// Offer the relayed candidates alone.
    pub relay_only: bool,
    /// What only a native connection takes.
    #[cfg(not(target_arch = "wasm32"))]
    pub native: Options,
}

/// A data channel, negotiated out of band: stream `stream` on both sides,
/// which each make it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelOptions {
    pub stream: u16,
    pub ordered: bool,
    /// How often a message is sent again before it is given up (`None`:
    /// until it gets through).
    pub max_retransmits: Option<u16>,
}

/// What went wrong, in English, for a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(String);

impl Error {
    pub(crate) fn new(what: impl Into<String>) -> Error {
        Error(what.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}
