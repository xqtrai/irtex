//! Random bytes parsed as log lines, then run through every shipped rule (rules/ of this repo):
//! URL decoding, regex sets, conditions and the answer classes.
#![no_main]
use irtex::{engine::Engine, event::Strings, load, rules};
use libfuzzer_sys::fuzz_target;
use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;

fn engine() -> &'static Engine {
    static E: OnceLock<Engine> = OnceLock::new();
    E.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../rules");
        let set = rules::load_rules(&root, &HashMap::new());
        assert!(set.rules.len() > 500, "rules not found under {}", root.display());
        Engine::new(set)
    })
}

fuzz_target!(init: { engine(); }, |data: &[u8]| {
    let e = engine();
    let strings = Strings::new();
    let events = load::parse_for_fuzz(data, &strings);
    if !events.is_empty() {
        let _ = e.detect(&events, &strings);
    }
});
