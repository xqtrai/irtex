//! Random bytes as a log file: zip archives (their directory, entries that only a local header
//! names, several copies of one name, zips inside zips), compressed logs and plain ones, cut into
//! chunks at line breaks. The first byte sets the chunk size, so the cuts are tested on small
//! inputs. Any panic is a bug: a damaged or crafted archive must never stop a scan. Each chunk
//! must end at a line break with its line number running on, and the chunks of a plain file must
//! hold all of it once, in order.
#![no_main]
use irtex::input;
use libfuzzer_sys::fuzz_target;

/// Not a zip archive or a compressed file (the magic bytes `input` looks for).
fn plain(d: &[u8]) -> bool {
    let magic: [&[u8]; 5] = [b"PK\x03\x04", &[0x1f, 0x8b], b"BZh", &[0xfd, b'7', b'z', b'X', b'Z', 0], &[0x28, 0xb5, 0x2f, 0xfd]];
    !magic.iter().any(|m| d.starts_with(m))
}

fuzz_target!(|data: &[u8]| {
    let Some((&b, file)) = data.split_first() else { return };
    let chunk = 8 + 4 * b as usize;
    let plain = plain(file);
    let (mut line, mut all) = (1u32, Vec::new());
    let res = input::read_for_fuzz(file, chunk, |c| {
        assert!(c.data.ends_with(b"\n"), "a chunk that does not end at a line break");
        assert_eq!(c.first_line, line, "line numbers do not run on");
        line = line.saturating_add(c.data.iter().filter(|&&x| x == b'\n').count() as u32);
        if plain {
            all.extend_from_slice(&c.data);
        }
    });
    if plain && res.is_ok() {
        let mut want = file.to_vec();
        if !want.is_empty() && !want.ends_with(b"\n") {
            want.push(b'\n');
        }
        assert!(all == want, "the chunks do not hold the file once, in order");
    }
});
