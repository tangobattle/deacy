//! A connection's state, the calls on it, and the task that drives it
//! (the module's docs).
//!
//! str0m's rules: every change to it (a datagram, a timeout, a send, a
//! description, a candidate) is followed by taking all its output, up to its
//! next timeout, before the next change ([`Inner::drain`]); and it knows the
//! time only as it is told, so a call tells it first ([`Inner::tick`]): a
//! handshake begun a while ago by its clock would be over as it begins.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::channel::{ChannelConfig, ChannelId as Str0mChannel, Reliability};
use str0m::config::Fingerprint;
use str0m::net::{Protocol, Receive};
use str0m::{
    Candidate, CandidateKind, Event as Str0mEvent, IceConnectionState, IceCreds, Input, Output, Rtc, RtcConfig,
};

use super::gather::{Came, Found, Io, Sock};
use crate::events::Events;
use crate::{ChannelId, ChannelOptions, Configuration, Error, Event, SdpType, State};

/// Nothing due: the far future.
const NEVER: Duration = Duration::from_secs(3600);

/// The longest an ICE check waits before it is sent again (and how often a
/// pair in use is checked).
const CHECK: Duration = Duration::from_millis(500);

/// How long a connection that was up may be silent before it is given up
/// (RFC 7675's consent; a browser's too).
const SILENCE: Duration = Duration::from_secs(30);

/// How long a closed connection has to send what its reliable channels were
/// given.
const LINGER: Duration = Duration::from_secs(2);

/// A data channel: str0m's id once str0m has it (with this side's
/// description).
struct Channel {
    config: ChannelConfig,
    id: Option<Str0mChannel>,
    open: bool,
    /// A reliable channel's messages that str0m's buffer has no room for yet.
    waiting: VecDeque<Vec<u8>>,
}

enum Negotiation {
    /// No description yet.
    Idle,
    /// This side offered; the other side's answer is awaited. (With str0m's
    /// name for the offer's one section: see [`name_section`].)
    Offered(SdpPendingOffer, String),
    /// The other side offered; this side's answer is to be made.
    Offer(SdpOffer),
    /// Both descriptions in.
    Done,
}

struct Inner {
    rtc: Rtc,
    /// What str0m's connection is made with, its ICE credentials among it.
    config: RtcConfig,
    /// This side's candidates in it.
    local: Vec<Candidate>,
    io: Io,
    channels: Vec<Channel>,
    negotiation: Negotiation,
    /// The other side's description is in str0m: its candidates go there
    /// at once (and before it, wait in `early`).
    remote: bool,
    early: Vec<Candidate>,
    /// This side's description is said: its candidates may be (and before
    /// it, wait in `unsaid`).
    described: bool,
    unsaid: Vec<String>,
    events: Events,
    /// Names for the task to resolve.
    resolve: Vec<(usize, String, u16)>,
    /// str0m's next timeout.
    next: Instant,
    /// Until when the task is waiting: a sooner deadline wakes it.
    waiting_until: Option<Instant>,
    state: Option<State>,
    /// A direct host nobody has dialed: DTLS is yet to start.
    undialed: bool,
    /// The connection came up, and when the other side was last heard.
    heard: Option<Instant>,
    /// The other side's relayed candidates.
    relays: Vec<SocketAddr>,
    /// The addresses the connection goes between.
    path: Option<(SocketAddr, SocketAddr)>,
    closed: bool,
    /// Until when a closed connection may take to send what it has.
    lingers: Option<Instant>,
    /// str0m said an error: nothing more is asked of it.
    dead: bool,
}

pub(super) struct Shared {
    inner: Mutex<Inner>,
    wake: tokio::sync::Notify,
}

impl Shared {
    /// A connection on `config`, its task on `runtime`.
    pub(super) fn new(config: Configuration, runtime: &tokio::runtime::Handle) -> Result<Arc<Shared>, Error> {
        let _context = runtime.enter();
        let (io, found) = Io::new(&config)?;
        let now = Instant::now();
        let mut builder = Rtc::builder()
            .set_crypto_provider(Arc::new(super::crypto::provider()))
            .set_fingerprint_verification(!config.native.skip_fingerprint_check)
            .set_local_ice_credentials(match config.native.ice_credentials {
                Some((ufrag, pass)) => IceCreds { ufrag, pass },
                None => IceCreds::new(),
            });
        // ICE checks every half second at most (str0m's default backs off to
        // 3 s), for `checks_for` (9 checks at least, str0m's default).
        builder.set_max_stun_rto(CHECK);
        builder.set_max_stun_retransmits(((config.native.checks_for.as_millis() / CHECK.as_millis()) as usize).max(9));
        let socks = io.socks.clone();
        let mut inner = Inner {
            rtc: builder.clone().build(now),
            config: builder,
            local: Vec::new(),
            io,
            channels: Vec::new(),
            negotiation: Negotiation::Idle,
            remote: false,
            early: Vec::new(),
            described: false,
            unsaid: Vec::new(),
            events: Events::default(),
            resolve: Vec::new(),
            next: now,
            waiting_until: None,
            state: None,
            undialed: false,
            heard: None,
            relays: Vec::new(),
            path: None,
            closed: false,
            lingers: None,
            dead: false,
        };
        inner.drain();
        inner.found(found);
        let shared = Arc::new(Shared {
            inner: Mutex::new(inner),
            wake: tokio::sync::Notify::new(),
        });
        runtime.spawn(drive(shared.clone(), socks));
        Ok(shared)
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// After a call's change: wake the task if it has names to resolve, a
    /// sooner deadline, or the connection closed.
    fn changed(&self, inner: MutexGuard<'_, Inner>) {
        let wake =
            !inner.resolve.is_empty() || inner.closed || inner.waiting_until.is_some_and(|w| inner.deadline() < w);
        drop(inner);
        if wake {
            self.wake.notify_one();
        }
    }

    pub(super) fn poll(&self) -> Option<Event> {
        self.lock().events.pop()
    }

    pub(super) fn poll_event(&self, cx: &mut Context<'_>) -> Poll<Option<Event>> {
        self.lock().events.poll(cx)
    }

    pub(super) fn relayed(&self) -> Option<bool> {
        let s = self.lock();
        s.path.map(|(from, to)| s.io.relays(from) || s.relays.contains(&to))
    }

    pub(super) fn create_channel(&self, label: &str, options: ChannelOptions) -> Result<ChannelId, Error> {
        let mut s = self.lock();
        if s.described || !matches!(s.negotiation, Negotiation::Idle | Negotiation::Offer(_)) {
            return Err(Error::new("a channel is made before this side's description"));
        }
        let reliability = match options.max_retransmits {
            Some(retransmits) => Reliability::MaxRetransmits { retransmits },
            None => Reliability::Reliable,
        };
        let config = ChannelConfig {
            label: label.to_string(),
            ordered: options.ordered,
            reliability,
            negotiated: Some(options.stream),
            protocol: String::new(),
        };
        s.channels.push(Channel {
            config,
            id: None,
            open: false,
            waiting: VecDeque::new(),
        });
        Ok(ChannelId(s.channels.len() - 1))
    }

    pub(super) fn set_local_description(&self, type_: SdpType) -> Result<(), Error> {
        let mut s = self.lock();
        if s.closed {
            return Err(Error::new("the connection is closed"));
        }
        s.tick();
        let sdp = match type_ {
            SdpType::Offer => s.offer()?,
            SdpType::Answer => s.answer()?,
        };
        s.drain();
        s.events.push(Event::Description(strip_candidates(&sdp)));
        // (Not again for the answer that takes this side's offer's place.)
        if std::mem::replace(&mut s.described, true) {
            self.changed(s);
            return Ok(());
        }
        for line in std::mem::take(&mut s.unsaid) {
            s.events.push(Event::Candidate(line));
        }
        let mut found = Vec::new();
        s.resolve = s.io.start(Instant::now(), &mut found);
        s.found(found);
        self.changed(s);
        Ok(())
    }

    pub(super) fn set_remote_description(&self, type_: SdpType, sdp: &str) -> Result<(), Error> {
        let mut s = self.lock();
        if s.closed {
            return Err(Error::new("the connection is closed"));
        }
        s.tick();
        match type_ {
            SdpType::Offer => {
                if !matches!(s.negotiation, Negotiation::Idle | Negotiation::Offered(..)) {
                    return Err(Error::new("an offer comes first"));
                }
                let offer = SdpOffer::from_sdp_string(sdp).map_err(|e| Error::new(format!("the offer: {e}")))?;
                if matches!(s.negotiation, Negotiation::Offered(..)) {
                    s.take_back_offer();
                }
                // (Taken when the answer is made.)
                s.negotiation = Negotiation::Offer(offer);
            }
            SdpType::Answer => {
                let Negotiation::Offered(pending, section) = std::mem::replace(&mut s.negotiation, Negotiation::Done)
                else {
                    return Err(Error::new("an answer needs this side's offer"));
                };
                let answer = SdpAnswer::from_sdp_string(&name_section(sdp, &section))
                    .map_err(|e| Error::new(format!("the answer: {e}")))?;
                s.rtc
                    .sdp_api()
                    .accept_answer(pending, answer)
                    .map_err(|e| Error::new(format!("can't take the answer: {e}")))?;
                s.drain();
                s.remote_in();
            }
        }
        self.changed(s);
        Ok(())
    }

    /// Start without descriptions (direct connect): the other side's ICE
    /// credentials known; this side ICE's controlling side, the DTLS client
    /// and the SCTP client if `dialing`. (The other side's certificate is
    /// unknown: its check is off, and str0m is given a stand-in.)
    pub(super) fn start_direct(&self, ufrag: &str, pwd: &str, dialing: bool) -> Result<(), Error> {
        let mut s = self.lock();
        if s.closed || !matches!(s.negotiation, Negotiation::Idle) {
            return Err(Error::new("a direct start comes first"));
        }
        s.tick();
        s.start_direct(ufrag, pwd, dialing)?;
        self.changed(s);
        Ok(())
    }

    pub(super) fn add_remote_candidate(&self, line: &str) -> Result<(), Error> {
        let line = line.trim();
        // (The end of the other side's candidates: nothing to do.)
        if line.is_empty() {
            return Ok(());
        }
        let candidate = match Candidate::from_sdp_string(line.strip_prefix("a=").unwrap_or(line)) {
            Ok(c) => c,
            // (One str0m can't read is one it couldn't reach.)
            Err(e) => {
                log::info!("a candidate left out ({e}): {line}");
                return Ok(());
            }
        };
        let mut s = self.lock();
        if s.remote {
            s.tick();
            s.add_remote(candidate);
        } else {
            s.early.push(candidate);
        }
        self.changed(s);
        Ok(())
    }

    pub(super) fn send(&self, channel: ChannelId, data: &[u8]) -> Result<(), Error> {
        let mut s = self.lock();
        s.tick();
        let c = &s.channels[channel.0];
        let Some(id) = c.id.filter(|_| c.open && !s.closed && !s.dead) else {
            return Err(Error::new("the channel isn't open"));
        };
        let reliable = matches!(c.config.reliability, Reliability::Reliable);
        let written = if !c.waiting.is_empty() {
            Ok(false)
        } else {
            match s.rtc.channel(id) {
                Some(mut c) => c.write(true, data),
                None => return Err(Error::new("the channel isn't open")),
            }
        };
        if reliable && matches!(written, Ok(false)) {
            s.channels[channel.0].waiting.push_back(data.to_vec());
        }
        s.drain();
        self.changed(s);
        match written {
            Ok(_) => Ok(()),
            Err(e) => Err(Error::new(format!("can't send: {e}"))),
        }
    }

    pub(super) fn close(&self) {
        let mut s = self.lock();
        if s.closed {
            return;
        }
        s.closed = true;
        if s.state == Some(State::Connected) && s.unsent() {
            s.lingers = Some(Instant::now() + LINGER);
        } else {
            s.end();
        }
        s.close_channels();
        s.set_state(State::Closed);
        self.changed(s);
    }
}

impl Inner {
    /// Whether a reliable channel has something the other side hasn't said it
    /// has.
    fn unsent(&mut self) -> bool {
        self.channels.iter().any(|c| {
            matches!(c.config.reliability, Reliability::Reliable)
                && (!c.waiting.is_empty()
                    || c.id
                        .and_then(|id| self.rtc.channel(id))
                        .is_some_and(|mut c| c.buffered_amount() > 0))
        })
    }

    /// Tell the other side that it is over. (str0m's `disconnect` would only
    /// go quiet: the other side would have to miss this one.)
    fn end(&mut self) {
        self.lingers = None;
        if self.dead {
            return;
        }
        if let Err(e) = self.rtc.close() {
            log::debug!("closing: {e}");
        }
        self.drain();
    }

    /// Whether a closed connection still has something to do.
    fn lingering(&mut self) -> bool {
        let Some(until) = self.lingers else { return false };
        if !self.dead && Instant::now() < until && self.unsent() {
            return true;
        }
        self.end();
        false
    }

    /// [`Shared::start_direct`].
    fn start_direct(&mut self, ufrag: &str, pwd: &str, dialing: bool) -> Result<(), Error> {
        let mut api = self.rtc.direct_api();
        api.set_ice_controlling(dialing);
        api.set_remote_ice_credentials(IceCreds {
            ufrag: ufrag.to_string(),
            pass: pwd.to_string(),
        });
        api.set_remote_fingerprint(Fingerprint {
            hash_func: "sha-256".into(),
            bytes: vec![0; 32],
        });
        for i in 0..self.channels.len() {
            let id = self
                .rtc
                .direct_api()
                .create_data_channel(self.channels[i].config.clone());
            self.channels[i].id = Some(id);
            self.drain();
        }
        // (The handshake has so long from its start: the host's starts when
        // it is dialed.)
        self.undialed = !dialing;
        if dialing {
            self.start_dtls(true)?;
        }
        self.negotiation = Negotiation::Done;
        // (No candidate of this side's is said to anyone.)
        self.described = true;
        self.unsaid.clear();
        self.remote_in();
        Ok(())
    }

    fn start_dtls(&mut self, dialing: bool) -> Result<(), Error> {
        let mut api = self.rtc.direct_api();
        api.start_dtls(dialing)
            .map_err(|e| Error::new(format!("can't start DTLS: {e}")))?;
        api.start_sctp(dialing);
        self.drain();
        Ok(())
    }

    /// This side's offer, its channels in it.
    fn offer(&mut self) -> Result<String, Error> {
        if !matches!(self.negotiation, Negotiation::Idle) {
            return Err(Error::new("an offer is made first"));
        }
        let configs: Vec<ChannelConfig> = self.channels.iter().map(|c| c.config.clone()).collect();
        let mut api = self.rtc.sdp_api();
        let ids: Vec<Str0mChannel> = configs.into_iter().map(|c| api.add_channel_with_config(c)).collect();
        let Some((offer, pending)) = api.apply() else {
            return Err(Error::new("nothing to offer: no channel"));
        };
        for (c, id) in self.channels.iter_mut().zip(ids) {
            c.id = Some(id);
        }
        let sdp = offer.to_sdp_string();
        let section = section(&sdp).unwrap_or_default().to_owned();
        self.negotiation = Negotiation::Offered(pending, section);
        Ok(name_section(&sdp, "0"))
    }

    /// This side's offer is taken back. str0m would keep the offer's channels
    /// (and their streams with them): one like it, that offered nothing, takes
    /// its place.
    fn take_back_offer(&mut self) {
        self.rtc = self.config.clone().build(Instant::now());
        self.drain();
        for channel in &mut self.channels {
            channel.id = None;
        }
        for candidate in self.local.clone() {
            self.rtc.add_local_candidate(candidate);
            self.drain();
        }
    }

    /// This side's answer to the other's offer, its channels made.
    fn answer(&mut self) -> Result<String, Error> {
        let Negotiation::Offer(offer) = std::mem::replace(&mut self.negotiation, Negotiation::Done) else {
            return Err(Error::new("an answer needs the other side's offer"));
        };
        let answer = self
            .rtc
            .sdp_api()
            .accept_offer(offer)
            .map_err(|e| Error::new(format!("can't take the offer: {e}")))?;
        self.drain();
        for i in 0..self.channels.len() {
            let id = self
                .rtc
                .direct_api()
                .create_data_channel(self.channels[i].config.clone());
            self.channels[i].id = Some(id);
            self.drain();
        }
        self.remote_in();
        Ok(answer.to_sdp_string())
    }

    /// The other side's description is in str0m: the candidates that
    /// waited for it go there.
    fn remote_in(&mut self) {
        self.remote = true;
        self.set_state(State::Connecting);
        for c in std::mem::take(&mut self.early) {
            self.add_remote(c);
        }
    }

    fn add_remote(&mut self, candidate: Candidate) {
        let ip = candidate.addr().ip();
        if candidate.kind() == CandidateKind::Relayed {
            self.relays.push(candidate.addr());
        }
        self.rtc.add_remote_candidate(candidate);
        self.drain();
        let mut found = Vec::new();
        self.io.permit(ip, Instant::now(), &mut found);
        self.found(found);
    }

    /// Candidates found: each into str0m, and said (once this side's
    /// description is) if it is one to say.
    fn found(&mut self, found: Vec<Found>) {
        for f in found {
            if self.dead {
                return;
            }
            let (candidate, say) = match f {
                Found::Said(c) => (c, true),
                Found::Unsaid(c) => (c, false),
            };
            let Some(line) = self
                .rtc
                .add_local_candidate(candidate.clone())
                .map(|c| c.to_sdp_string())
            else {
                continue;
            };
            self.local.push(candidate);
            self.drain();
            match (say, self.described) {
                (false, _) => {}
                (true, true) => self.events.push(Event::Candidate(line)),
                (true, false) => self.unsaid.push(line),
            }
        }
    }

    /// Take str0m's output up to its next timeout: datagrams sent, events
    /// queued.
    fn drain(&mut self) {
        let mut found = Vec::new();
        while !self.dead {
            match self.rtc.poll_output() {
                Ok(Output::Timeout(t)) => {
                    self.next = t;
                    break;
                }
                Ok(Output::Transmit(t)) => {
                    // (DTLS, RFC 7983: the pair in use, not one checked.)
                    if matches!(t.contents.first(), Some(20..=63)) {
                        self.path = Some((t.source, t.destination));
                    }
                    if t.proto == Protocol::Udp {
                        self.io
                            .send(t.source, t.destination, &t.contents, Instant::now(), &mut found);
                    }
                }
                Ok(Output::Event(e)) => self.event(e),
                Err(e) => {
                    log::warn!("the connection broke: {e}");
                    self.fail();
                }
            }
        }
        if !found.is_empty() {
            self.found(found);
        }
    }

    fn event(&mut self, event: Str0mEvent) {
        // (Nobody listens.)
        if self.closed {
            return;
        }
        match event {
            // (There is nothing to check before the other side's description:
            // `remote_in`.)
            Str0mEvent::IceConnectionStateChange(IceConnectionState::Checking) if self.remote => {
                self.set_state(State::Connecting)
            }
            Str0mEvent::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                self.set_state(if self.heard.is_some() {
                    State::Disconnected
                } else {
                    State::Failed
                })
            }
            // (Back from Disconnected.)
            Str0mEvent::IceConnectionStateChange(IceConnectionState::Connected | IceConnectionState::Completed)
                if self.state == Some(State::Disconnected) =>
            {
                self.set_state(State::Connected)
            }
            Str0mEvent::Connected => {
                self.heard = Some(Instant::now());
                self.set_state(State::Connected);
            }
            Str0mEvent::ChannelOpen(id, _) => {
                if let Some(i) = self.channel(id)
                    && !std::mem::replace(&mut self.channels[i].open, true)
                {
                    self.events.push(Event::Open(ChannelId(i)));
                }
            }
            Str0mEvent::ChannelData(d) => {
                if let Some(i) = self.channel(d.id) {
                    self.events.push(Event::Message(ChannelId(i), d.data));
                }
            }
            Str0mEvent::ChannelClose(id) => {
                if let Some(i) = self.channel(id)
                    && std::mem::take(&mut self.channels[i].open)
                {
                    self.events.push(Event::Closed(ChannelId(i)));
                }
            }
            Str0mEvent::Closed => {
                self.close_channels();
                self.set_state(State::Closed);
            }
            _ => {}
        }
    }

    fn channel(&self, id: Str0mChannel) -> Option<usize> {
        self.channels.iter().position(|c| c.id == Some(id))
    }

    fn close_channels(&mut self) {
        for i in 0..self.channels.len() {
            if std::mem::take(&mut self.channels[i].open) {
                self.events.push(Event::Closed(ChannelId(i)));
            }
        }
    }

    fn fail(&mut self) {
        self.dead = true;
        self.close_channels();
        self.set_state(State::Failed);
    }

    fn set_state(&mut self, state: State) {
        // (Nothing comes after the end.)
        if self.state != Some(state) && self.state != Some(State::Closed) {
            self.state = Some(state);
            self.events.push(Event::State(state));
        }
    }

    /// When the task is next due: str0m's timeout or a server's.
    fn deadline(&self) -> Instant {
        let next = if self.dead { Instant::now() + NEVER } else { self.next };
        [self.io.next(), self.lingers]
            .into_iter()
            .flatten()
            .fold(next, Instant::min)
    }

    /// Every datagram that came on socket `i`.
    fn read(&mut self, i: usize, sock: &Sock, buf: &mut [u8]) {
        sock.recv_all(buf, |from, to, data| self.came(i, from, to, data));
    }

    fn came(&mut self, sock: usize, from: SocketAddr, to: SocketAddr, data: &[u8]) {
        let now = Instant::now();
        let mut found = Vec::new();
        match self.io.came(sock, from, to, data, now, &mut found) {
            Came::Taken => {}
            Came::Relayed { peer, relayed, data } => self.input(now, peer, relayed, &data),
            Came::Direct => self.input(now, from, to, data),
        }
        self.found(found);
    }

    fn input(&mut self, now: Instant, source: SocketAddr, destination: SocketAddr, data: &[u8]) {
        if self.dead {
            return;
        }
        // (What is neither STUN, DTLS nor RTP isn't str0m's.)
        let Ok(contents) = data.try_into() else { return };
        let input = Input::Receive(
            now,
            Receive {
                proto: Protocol::Udp,
                source,
                destination,
                contents,
            },
        );
        if self.undialed && self.rtc.accepts(&input) {
            self.undialed = false;
            self.tick();
            if let Err(e) = self.start_dtls(false) {
                log::warn!("{e}");
                return self.fail();
            }
        }
        if let Err(e) = self.rtc.handle_input(input) {
            log::debug!("a datagram from {source} not taken: {e}");
        } else if let Some(heard) = &mut self.heard {
            *heard = now;
        }
        self.drain();
    }

    /// Tell str0m the time, and take what it has due by it.
    fn tick(&mut self) {
        if self.dead {
            return;
        }
        if let Err(e) = self.rtc.handle_input(Input::Timeout(Instant::now())) {
            log::warn!("the connection's timeout: {e}");
        }
        self.drain();
    }

    /// What is due at `now`.
    fn due(&mut self, now: Instant) {
        if now >= self.next {
            self.tick();
        }
        let mut found = Vec::new();
        self.io.due(now, &mut found);
        self.found(found);
        // (str0m is due more often than this, its checks being sent.)
        if !self.dead && self.heard.is_some_and(|heard| now >= heard + SILENCE) {
            log::info!("nothing from the other side in {SILENCE:?}");
            self.fail();
        }
        self.send_waiting();
    }

    /// Give str0m what waited for room in its buffer.
    fn send_waiting(&mut self) {
        for i in 0..self.channels.len() {
            while !self.dead
                && let Some(id) = self.channels[i].id
                && let Some(message) = self.channels[i].waiting.front()
                && let Some(mut channel) = self.rtc.channel(id)
            {
                let written = channel.write(true, message);
                self.drain();
                match written {
                    Ok(false) => break,
                    Ok(true) => {}
                    Err(e) => log::warn!("can't send: {e}"),
                }
                self.channels[i].waiting.pop_front();
            }
        }
    }

    fn resolved(&mut self, index: usize, addrs: &[SocketAddr]) {
        let found = self.io.resolved(index, addrs, Instant::now());
        self.found(found);
    }
}

/// The name (`mid`) of `sdp`'s one section, the data channels'.
fn section(sdp: &str) -> Option<&str> {
    sdp.lines().find_map(|line| line.strip_prefix("a=mid:"))
}

/// `sdp` with its one section called `name`. str0m makes a name up for each
/// offer; browsers count from 0, and one that takes its own offer back for
/// this side's can't start SCTP in a section of another name (Chrome: "Failed
/// to start SCTP transport").
fn name_section(sdp: &str, name: &str) -> String {
    let mut out = String::with_capacity(sdp.len());
    for line in sdp.lines() {
        match line {
            _ if line.starts_with("a=mid:") => out.push_str(&format!("a=mid:{name}")),
            _ if line.starts_with("a=group:BUNDLE ") => out.push_str(&format!("a=group:BUNDLE {name}")),
            _ => out.push_str(line),
        }
        out.push_str("\r\n");
    }
    out
}

/// `sdp` without its candidates: they are said one by one.
fn strip_candidates(sdp: &str) -> String {
    let mut out = String::with_capacity(sdp.len());
    for line in sdp.split("\r\n").flat_map(|l| l.split('\n')) {
        if line.is_empty() || line.starts_with("a=candidate") || line.starts_with("a=end-of-candidates") {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out
}

/// Socket `i` readable (never, if there is none).
async fn readable(socks: &[Arc<Sock>], i: usize) {
    match socks.get(i) {
        Some(s) => {
            let _ = s.socket.readable().await;
        }
        None => std::future::pending().await,
    }
}

/// The connection's task: wait for something to do, do it; until the
/// connection is closed, then let its sockets go.
async fn drive(shared: Arc<Shared>, socks: Vec<Arc<Sock>>) {
    let (resolved_tx, mut resolved) = tokio::sync::mpsc::unbounded_channel::<(usize, Vec<SocketAddr>)>();
    let mut buf = vec![0u8; 65536];
    loop {
        let wait = {
            let mut s = shared.lock();
            if s.closed && !s.lingering() {
                break;
            }
            for (i, host, port) in std::mem::take(&mut s.resolve) {
                let tx = resolved_tx.clone();
                tokio::spawn(async move {
                    let addrs = match tokio::net::lookup_host((host.as_str(), port)).await {
                        Ok(a) => a.collect(),
                        Err(e) => {
                            log::warn!("can't resolve {host}: {e}");
                            Vec::new()
                        }
                    };
                    let _ = tx.send((i, addrs));
                });
            }
            let deadline = s.deadline();
            s.waiting_until = Some(deadline);
            deadline.saturating_duration_since(Instant::now())
        };
        let mut names = None;
        tokio::select! {
            biased;
            _ = shared.wake.notified() => {}
            Some(r) = resolved.recv() => names = Some(r),
            _ = readable(&socks, 0) => {}
            _ = readable(&socks, 1) => {}
            _ = tokio::time::sleep(wait) => {}
        }
        let mut s = shared.lock();
        s.waiting_until = None;
        if let Some((i, addrs)) = names {
            s.resolved(i, &addrs);
        }
        for (i, sock) in socks.iter().enumerate() {
            s.read(i, sock, &mut buf);
        }
        s.due(Instant::now());
    }
    // (The sockets close here: the port is free again.)
    shared.lock().io.socks.clear();
    drop(socks);
}
