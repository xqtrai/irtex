//! Random bytes as a log file chunk: every format parser, W3C header changes and joined
//! multi-line records. Any panic is a bug: one crafted request must never stop a scan.
#![no_main]
use irtex::{event::Strings, load};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let strings = Strings::new();
    let events = load::parse_for_fuzz(data, &strings);
    for e in &events {
        let _ = strings.get(e.url);
    }
});
