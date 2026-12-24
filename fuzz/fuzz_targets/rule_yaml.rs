//! Random text as a rule file: YAML parsing, Sigma fields and modifiers, conditions, regexes.
//! Rules come from third parties, so a bad file must be skipped, never crash IRTEX.
#![no_main]
use irtex::rules;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(txt) = std::str::from_utf8(data) {
        let _ = rules::compile_for_fuzz(txt);
    }
});
