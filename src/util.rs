//! Small helpers: time conversion, URL decoding, formatting.

/// Days since 1970-01-01 for a civil date (proleptic Gregorian).
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[inline]
fn num(b: &[u8]) -> Option<i64> {
    if b.is_empty() {
        return None;
    }
    let mut v: i64 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (c - b'0') as i64;
    }
    Some(v)
}

/// Parses a UTC offset such as +0100, -05:00, Z. Returns seconds east of UTC.
fn offset(b: &[u8]) -> Option<i64> {
    let b = trim(b);
    if b.is_empty() || b == b"Z" || b == b"z" || b.eq_ignore_ascii_case(b"UTC") || b.eq_ignore_ascii_case(b"GMT") {
        return Some(0);
    }
    let sign = match b[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let rest: Vec<u8> = b[1..].iter().copied().filter(|c| *c != b':').collect();
    if rest.len() != 4 {
        return None;
    }
    let h = num(&rest[0..2])?;
    let m = num(&rest[2..4])?;
    Some(sign * (h * 3600 + m * 60))
}

fn trim(b: &[u8]) -> &[u8] {
    let mut s = 0;
    let mut e = b.len();
    while s < e && (b[s] == b' ' || b[s] == b'\t') {
        s += 1;
    }
    while e > s && (b[e - 1] == b' ' || b[e - 1] == b'\t') {
        e -= 1;
    }
    &b[s..e]
}

pub fn month_num(m: &[u8]) -> Option<i64> {
    if m.len() < 3 {
        return None;
    }
    let l = [m[0].to_ascii_lowercase(), m[1].to_ascii_lowercase(), m[2].to_ascii_lowercase()];
    Some(match &l {
        b"jan" => 1,
        b"feb" => 2,
        b"mar" => 3,
        b"apr" => 4,
        b"may" => 5,
        b"jun" => 6,
        b"jul" => 7,
        b"aug" => 8,
        b"sep" => 9,
        b"oct" => 10,
        b"nov" => 11,
        b"dec" => 12,
        _ => return None,
    })
}

/// Seconds since the epoch, UTC, from date and time parts and an offset in seconds east of UTC.
#[inline]
pub fn epoch(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64, off: i64) -> i64 {
    days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s - off
}

/// ISO 8601 "2026-12-07T10:11:12.123+01:00", "2026-12-07 10:11:12Z", or without a zone (taken as UTC).
pub fn parse_iso(b: &[u8]) -> Option<i64> {
    let b = trim(b);
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ' && b[10] != b't') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let y = num(&b[0..4])?;
    let mo = num(&b[5..7])?;
    let d = num(&b[8..10])?;
    let h = num(&b[11..13])?;
    let mi = num(&b[14..16])?;
    let s = num(&b[17..19])?;
    let mut rest = &b[19..];
    if !rest.is_empty() && (rest[0] == b'.' || rest[0] == b',') {
        let mut i = 1;
        while i < rest.len() && rest[i].is_ascii_digit() {
            i += 1;
        }
        rest = &rest[i..];
    }
    let off = offset(rest).unwrap_or(0);
    Some(epoch(y, mo, d, h, mi, s, off))
}

/// Apache/Nginx "07/Dec/2026:10:11:12 +0100" (also with milliseconds, HAProxy style, and no zone = UTC).
pub fn parse_clf(b: &[u8]) -> Option<i64> {
    let b = trim(b);
    if b.len() < 20 || b[2] != b'/' && b[1] != b'/' {
        return None;
    }
    let (d, rest) = if b[1] == b'/' { (num(&b[0..1])?, &b[2..]) } else { (num(&b[0..2])?, &b[3..]) };
    if rest.len() < 17 || rest[3] != b'/' || rest[8] != b':' {
        return None;
    }
    let mo = month_num(&rest[0..3])?;
    let y = num(&rest[4..8])?;
    let h = num(&rest[9..11])?;
    let mi = num(&rest[12..14])?;
    let s = num(&rest[15..17])?;
    let mut tail = &rest[17..];
    if !tail.is_empty() && (tail[0] == b'.' || tail[0] == b',') {
        let mut i = 1;
        while i < tail.len() && tail[i].is_ascii_digit() {
            i += 1;
        }
        tail = &tail[i..];
    }
    let off = offset(tail).unwrap_or(0);
    Some(epoch(y, mo, d, h, mi, s, off))
}

/// Epoch seconds, milliseconds, microseconds or nanoseconds, as an integer or a float.
pub fn parse_epoch(b: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(trim(b)).ok()?;
    let v: f64 = s.parse().ok()?;
    if v < 1e8 {
        return None;
    }
    let secs = if v > 1e17 {
        v / 1e9
    } else if v > 1e14 {
        v / 1e6
    } else if v > 1e11 {
        v / 1e3
    } else {
        v
    };
    Some(secs as i64)
}

/// A time in a strftime format (formats.yaml `time_format`), as seconds since 1970. The time is
/// taken as UTC unless the format has a zone (%z).
pub fn parse_with_format(v: &str, f: &str) -> Option<i64> {
    let tm = jiff::fmt::strtime::parse(f, v).ok()?;
    if let Some(ts) = tm.to_timestamp().ok() {
        return Some(ts.as_second());
    }
    let dt = tm.to_datetime().ok()?;
    Some(days_from_civil(dt.year() as i64, dt.month() as i64, dt.day() as i64) * 86400 + dt.hour() as i64 * 3600 + dt.minute() as i64 * 60 + dt.second() as i64)
}

/// Any timestamp form we know.
pub fn parse_any_time(b: &[u8]) -> Option<i64> {
    parse_iso(b).or_else(|| parse_clf(b)).or_else(|| parse_epoch(b))
}

/// Seconds since 1970 (UTC), now.
pub fn now() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Formats a UTC time with %Y %m %d %e %b %H %M %S (and %%); other characters are copied.
pub fn fmt_time(t: i64, f: &str) -> String {
    let (y, mo, d) = civil_from_days(t.div_euclid(86400));
    let rem = t.rem_euclid(86400);
    let mut o = String::with_capacity(f.len() + 8);
    let mut it = f.chars();
    while let Some(c) = it.next() {
        if c != '%' {
            o.push(c);
            continue;
        }
        match it.next() {
            Some('Y') => o.push_str(&format!("{y:04}")),
            Some('m') => o.push_str(&format!("{mo:02}")),
            Some('d') => o.push_str(&format!("{d:02}")),
            Some('e') => o.push_str(&format!("{d:>2}")),
            Some('b') => o.push_str(MONTHS[(mo - 1).clamp(0, 11) as usize]),
            Some('H') => o.push_str(&format!("{:02}", rem / 3600)),
            Some('M') => o.push_str(&format!("{:02}", rem % 3600 / 60)),
            Some('S') => o.push_str(&format!("{:02}", rem % 60)),
            Some(x) => {
                o.push('%');
                o.push(x);
            }
            None => o.push('%'),
        }
    }
    o
}

pub fn fmt_ts(t: i64) -> String {
    let days = t.div_euclid(86400);
    let rem = t.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, m, d, rem / 3600, rem % 3600 / 60, rem % 60)
}

pub fn fmt_hour(t: i64) -> String {
    let s = fmt_ts(t);
    format!("{}:00", &s[..13])
}

pub fn fmt_day(t: i64) -> String {
    fmt_ts(t)[..10].to_string()
}

pub fn fmt_dur(secs: i64) -> String {
    let d = secs / 86400;
    let r = secs % 86400;
    if d > 0 {
        format!("{}d {:02}:{:02}:{:02}", d, r / 3600, r % 3600 / 60, r % 60)
    } else {
        format!("{:02}:{:02}:{:02}", r / 3600, r % 3600 / 60, r % 60)
    }
}

pub fn human_bytes(b: i64) -> String {
    let b = b as f64;
    if b >= 1e9 {
        format!("{:.1} GB", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.1} MB", b / 1e6)
    } else if b >= 1e3 {
        format!("{:.1} KB", b / 1e3)
    } else {
        format!("{} B", b as i64)
    }
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// One round of percent-decoding (also %uXXXX). `plus` turns + into a space.
pub fn pct_decode_once(s: &str, plus: bool) -> String {
    let b = s.as_bytes();
    if !b.iter().any(|&c| c == b'%' || (plus && c == b'+')) {
        return s.to_string();
    }
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'%' {
            if i + 2 < b.len() {
                if let (Some(h), Some(l)) = (hexval(b[i + 1]), hexval(b[i + 2])) {
                    out.push(h * 16 + l);
                    i += 3;
                    continue;
                }
            }
            if i + 5 < b.len() && (b[i + 1] == b'u' || b[i + 1] == b'U') {
                let hs = &b[i + 2..i + 6];
                if hs.iter().all(|c| hexval(*c).is_some()) {
                    let v = hs.iter().fold(0u32, |a, c| a * 16 + hexval(*c).unwrap() as u32);
                    if let Some(ch) = char::from_u32(v) {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        i += 6;
                        continue;
                    }
                }
            }
            out.push(c);
            i += 1;
        } else if plus && c == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(c);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decodes until stable (at most 3 rounds), so double encoding is seen too. The query part
/// also gets + as a space.
pub fn url_decode_full(u: &str) -> String {
    let (p, q) = match u.find('?') {
        Some(i) => (&u[..i], Some(&u[i + 1..])),
        None => (u, None),
    };
    let mut path = p.to_string();
    for _ in 0..3 {
        let n = pct_decode_once(&path, false);
        if n == path {
            break;
        }
        path = n;
    }
    match q {
        None => path,
        Some(q) => {
            let mut qq = q.to_string();
            for _ in 0..3 {
                let n = pct_decode_once(&qq, true);
                if n == qq {
                    break;
                }
                qq = n;
            }
            format!("{}?{}", path, qq)
        }
    }
}

/// Characters a forged log line could use against whoever reads the report: C0 and C1 control
/// characters (terminal escape sequences, line breaks) and the invisible characters that change
/// the order or look of text (bidirectional overrides and isolates, zero-width characters).
#[inline]
pub fn unsafe_char(ch: char) -> bool {
    let c = ch as u32;
    c < 0x20 || (0x7f..=0x9f).contains(&c) || c == 0x061c || (0x200b..=0x200f).contains(&c) || (0x202a..=0x202e).contains(&c) || (0x2060..=0x2069).contains(&c) || c == 0xfeff
}

/// Escapes the characters `unsafe_char` names: \xNN for control characters, \u{NNNN} for the
/// others, so a cell stays on one line and reads the same in a terminal, an editor and a browser.
pub fn printable(s: &str) -> String {
    // every unsafe character is below 0x20, or encoded with a lead byte of 0x7f, 0xc2, 0xd8, 0xe2 or 0xef
    if !s.bytes().any(|c| c < 0x20 || c == 0x7f || c == 0xc2 || c == 0xd8 || c == 0xe2 || c == 0xef) || !s.chars().any(unsafe_char) {
        return s.to_string();
    }
    let mut o = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        let c = ch as u32;
        if !unsafe_char(ch) {
            o.push(ch);
        } else if c <= 0xff {
            o.push_str(&format!("\\x{:02x}", c));
        } else {
            o.push_str(&format!("\\u{{{:04x}}}", c));
        }
    }
    o
}

pub fn plural(n: usize, w: &str) -> String {
    if n == 1 {
        format!("1 {}", w)
    } else {
        format!("{} {}s", n, w)
    }
}

pub fn median(v: &mut [i64]) -> i64 {
    if v.is_empty() {
        return 0;
    }
    v.sort_unstable();
    v[(v.len() - 1) / 2]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn time_format_and_parse() {
        assert_eq!(fmt_time(1796638272, "%d/%b/%Y:%H:%M:%S +0000"), "07/Dec/2026:10:11:12 +0000");
        assert_eq!(fmt_time(1796638272, "%b %e %H:%M:%S"), "Dec  7 10:11:12");
        assert_eq!(fmt_time(1796638272, "%Y%m%d-%H%M%S"), "20261207-101112");
        assert_eq!(parse_with_format("07.12.2026 10:11:12", "%d.%m.%Y %H:%M:%S"), Some(1796638272));
        assert_eq!(parse_with_format("12/07/2026 10:11:12 AM", "%m/%d/%Y %I:%M:%S %p"), Some(1796638272));
        assert_eq!(parse_with_format("2026-12-07 11:11:12+0100", "%Y-%m-%d %H:%M:%S%z"), Some(1796638272));
        assert_eq!(parse_with_format("2026-12-07 10:11:12.345", "%Y-%m-%d %H:%M:%S%.f"), Some(1796638272));
        assert_eq!(parse_with_format("1796638272", "%s"), Some(1796638272));
        assert_eq!(parse_with_format("garbage", "%Y-%m-%d %H:%M:%S"), None);
    }
    #[test]
    fn printable_escapes_terminal_and_direction_characters() {
        assert_eq!(printable("/a b/é?x=ü"), "/a b/é?x=ü");
        assert_eq!(printable("a\x1b[2Jb"), "a\\x1b[2Jb");
        assert_eq!(printable("a\u{9b}31mb"), "a\\x9b31mb");
        assert_eq!(printable("evil\u{202e}gpj.exe"), "evil\\u{202e}gpj.exe");
        assert_eq!(printable("x\u{200b}y\u{2066}z\u{feff}"), "x\\u{200b}y\\u{2066}z\\u{feff}");
        assert_eq!(printable("l1\nl2\r"), "l1\\x0al2\\x0d");
        // characters that share a lead byte with an unsafe one are kept
        assert_eq!(printable("£ – ‘q’ € ﬁ"), "£ – ‘q’ € ﬁ");
    }
    #[test]
    fn times() {
        assert_eq!(parse_clf(b"07/Dec/2026:10:00:00 +0100"), parse_iso(b"2026-12-07T09:00:00Z"));
        assert_eq!(fmt_ts(parse_iso(b"2026-12-07 10:11:12.5+02:00").unwrap()), "2026-12-07 08:11:12");
        assert_eq!(fmt_ts(parse_epoch(b"1796637072").unwrap()), "2026-12-07 09:51:12");
    }
    #[test]
    fn decode() {
        assert_eq!(url_decode_full("/a%252e%252e/b?x=%27+or+1%3D1"), "/a../b?x=' or 1=1");
        assert_eq!(pct_decode_once("%u0041%", false), "A%");
    }
}

/// Reads a text file written by any editor or shell: UTF-8 with or without BOM, or UTF-16 with BOM
/// (what Windows PowerShell 5.1 writes for `>` and Out-File).
pub fn read_text(p: &std::path::Path) -> std::io::Result<String> {
    let b = std::fs::read(p)?;
    let utf16 = |rest: &[u8], le: bool| {
        let u: Vec<u16> = rest.chunks_exact(2).map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) }).collect();
        String::from_utf16_lossy(&u)
    };
    Ok(match b.as_slice() {
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        [0xFF, 0xFE, rest @ ..] => utf16(rest, true),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, false),
        _ => String::from_utf8(b).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?,
    })
}

#[cfg(test)]
mod text_tests {
    #[test]
    fn read_text_encodings() {
        let d = std::env::temp_dir().join(format!("irtex-rt-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let w = |n: &str, b: Vec<u8>| { let p = d.join(n); std::fs::write(&p, b).unwrap(); super::read_text(&p).unwrap() };
        assert_eq!(w("a", b"1.2.3.4\n".to_vec()), "1.2.3.4\n");
        assert_eq!(w("b", [&[0xEF, 0xBB, 0xBF][..], b"{\"x\":1}"].concat()), "{\"x\":1}");
        let mut le = vec![0xFF, 0xFE];
        for u in "[\"1.2.3.4\"]\r\n".encode_utf16() { le.extend(u.to_le_bytes()); }
        assert_eq!(w("c", le), "[\"1.2.3.4\"]\r\n");
        std::fs::remove_dir_all(&d).ok();
    }
}

/// Percent-encodes everything but unreserved characters and a few that logs keep as they are.
pub fn pct_encode(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/:;,()".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}
