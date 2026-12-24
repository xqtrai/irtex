//! Random bytes as one chunk of a log, read the way the rules-only scan reads it (the rules run on
//! the chunk as it is read, and only what they need is kept) and the way the full scan does. The
//! first byte sets the timeline level. Any difference is a bug: the rules matched, the keyword
//! marks, the requests kept and their texts, the counts over every request (see
//! `load::rules_only_check_for_fuzz`).
#![no_main]
use irtex::{engine::Engine, load, rules, rules::Level};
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
    let Some((&b, chunk)) = data.split_first() else { return };
    let level = [Level::Info, Level::Low, Level::Medium, Level::High, Level::Critical][b as usize % 5];
    load::rules_only_check_for_fuzz(chunk, engine(), level);
});
