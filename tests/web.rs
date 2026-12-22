#![cfg(target_arch = "wasm32")]
//! The browser's backend, in a browser: two connections in one page, their
//! descriptions and candidates handed across, open and trade messages.

use deacy::{ChannelOptions, Configuration, Event, PeerConnection, SdpType};
use wasm_bindgen::JsCast;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

/// Wait `ms` milliseconds (the browser's event loop runs meanwhile).
async fn sleep(ms: i32) {
    let promise = js_sys::Promise::new(&mut |resolve, _| {
        let window: web_sys::Window = js_sys::global().unchecked_into();
        window
            .set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms)
            .unwrap();
    });
    wasm_bindgen_futures::JsFuture::from(promise).await.unwrap();
}

#[wasm_bindgen_test]
async fn two_connections_in_a_page_trade_messages() {
    trade(false).await;
}

#[wasm_bindgen_test]
async fn an_offer_takes_the_place_of_this_sides_own() {
    trade(true).await;
}

/// The first offers (and the second as well, its offer going nowhere, if
/// `both`), each says its number to the other, and one closes.
async fn trade(both: bool) {
    let options = ChannelOptions {
        stream: 0,
        ordered: false,
        max_retransmits: Some(0),
    };
    let mut pcs = [0, 1].map(|_| PeerConnection::new(Configuration::default()).unwrap());
    let channels = pcs.each_mut().map(|pc| pc.create_channel("test", options).unwrap());
    if both {
        pcs[1].set_local_description(SdpType::Offer).unwrap();
        while !matches!(pcs[1].event().await, Some(Event::Description(_))) {}
    }
    pcs[0].set_local_description(SdpType::Offer).unwrap();
    let mut got: [Option<Vec<u8>>; 2] = Default::default();
    for _ in 0..1000 {
        for me in 0..2 {
            let other = 1 - me;
            while let Some(event) = pcs[me].poll() {
                match event {
                    Event::Description(sdp) if me == 0 => {
                        pcs[other].set_remote_description(SdpType::Offer, &sdp).unwrap();
                        pcs[other].set_local_description(SdpType::Answer).unwrap();
                    }
                    Event::Description(sdp) => pcs[other].set_remote_description(SdpType::Answer, &sdp).unwrap(),
                    Event::Candidate(line) => pcs[other].add_remote_candidate(&line).unwrap(),
                    Event::Open(channel) => pcs[me].send(channel, &[me as u8]).unwrap(),
                    Event::Message(channel, data) => {
                        assert_eq!(channel, channels[me]);
                        got[me] = Some(data);
                    }
                    Event::State(_) | Event::Closed(_) => {}
                }
            }
        }
        if got == [Some(vec![1]), Some(vec![0])] {
            pcs[0].close();
            for pc in &mut pcs {
                while !matches!(pc.event().await.unwrap(), Event::Closed(_)) {}
            }
            while pcs[0].event().await.is_some() {}
            return;
        }
        sleep(10).await;
    }
    panic!("no messages: {got:?}");
}
