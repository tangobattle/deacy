# deacy

WebRTC data channels between two peers, with one API everywhere.

| Where | The connection |
|---|---|
| Windows, macOS, Linux, Android, iOS | [str0m](https://github.com/algesten/str0m): ICE, DTLS and SCTP in pure Rust |
| A browser | its own `RTCPeerConnection` |

There is no C to build. Natively the sockets, the timers, the candidates and
the TURN relays (over UDP) are this crate's, on a thread of its own.

A connection is told things by calls, and says what happened as events taken
in turn: nothing waits and nothing calls back, so a game's frame loop can
drive it. How two peers find each other is the program's: `deacy` makes the
descriptions and candidates, and the program carries them across. Natively,
one peer can also dial the other's address with no exchange at all.

Data channels are all it does. They are negotiated out of band: each side
makes the same ones, by stream number.

Shared by [Tango](https://github.com/tangobattle/tango) and
[Nettai](https://github.com/nettaisen/nettai), where it comes from.

## Tests

```sh
cargo test                                    # two connections on this machine
cargo test --target wasm32-unknown-unknown    # and two in a browser (needs wasm-bindgen-test-runner and CHROMEDRIVER)
```
