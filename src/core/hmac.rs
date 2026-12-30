use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;
type HmacSha1 = Hmac<Sha1>;

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let res = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256_bytes(data))
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let res = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    hex_encode(&hmac_sha256(key, data))
}

pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut mac = HmacSha1::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let res = mac.finalize().into_bytes();
    let mut out = [0u8; 20];
    out.copy_from_slice(&res);
    out
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// RFC 3986 percent-encoding (used by Aliyun ACS3 canonical query string).
pub fn percent_encode_rfc3986(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Convert unix timestamp (seconds) to UTC (year, month, day, hour, minute, second).
/// Uses Howard Hinnant's civil-from-days algorithm with zero external date crate dependencies.
pub fn unix_to_utc(ts: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (ts / 86400) as i64;
    let rem = (ts % 86400) as u32;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32, hour, minute, second)
}

pub fn format_utc_date(ts: u64) -> String {
    let (y, m, d, _, _, _) = unix_to_utc(ts);
    format!("{:04}-{:02}-{:02}", y, m, d)
}

pub fn format_utc_iso8601(ts: u64) -> String {
    let (y, m, d, h, min, s) = unix_to_utc(ts);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, h, min, s)
}

/// Parses a timezone string into `(offset_seconds, display_label)`.
/// Supports `UTC` / `Z`, `±HH:MM`, `±HHMM`, `UTC±H`, `UTC±HH:MM`,
/// and common fixed-offset names (`Asia/Shanghai`, `Asia/Hong_Kong`, `Asia/Taipei`,
/// `Asia/Singapore`, `Asia/Tokyo`, `CST`).
pub fn parse_timezone_offset(tz: &str) -> Result<(i64, String), String> {
    let raw = tz.trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("utc") || raw.eq_ignore_ascii_case("z") {
        return Ok((0, "UTC".to_string()));
    }
    match raw.to_ascii_lowercase().as_str() {
        "asia/shanghai" | "asia/chongqing" | "asia/hong_kong" | "asia/taipei"
        | "asia/singapore" | "cst" => return Ok((8 * 3600, "+08:00".to_string())),
        "asia/tokyo" | "asia/seoul" | "jst" => return Ok((9 * 3600, "+09:00".to_string())),
        _ => {}
    }

    let s = raw
        .strip_prefix("UTC")
        .or_else(|| raw.strip_prefix("utc"))
        .or_else(|| raw.strip_prefix("GMT"))
        .or_else(|| raw.strip_prefix("gmt"))
        .unwrap_or(raw);

    let (sign, rest) = if let Some(r) = s.strip_prefix('+') {
        (1i64, r)
    } else if let Some(r) = s.strip_prefix('-') {
        (-1i64, r)
    } else {
        return Err(format!(
            "unsupported timezone '{}'; use UTC, Asia/Shanghai, +08:00, or UTC+8",
            tz
        ));
    };

    let (hours, mins) = if let Some((h, m)) = rest.split_once(':') {
        let hv: i64 = h
            .parse()
            .map_err(|_| format!("invalid timezone hour in '{}'", tz))?;
        let mv: i64 = m
            .parse()
            .map_err(|_| format!("invalid timezone minute in '{}'", tz))?;
        (hv, mv)
    } else if rest.len() == 4 && rest.chars().all(|c| c.is_ascii_digit()) {
        let hv: i64 = rest[..2]
            .parse()
            .map_err(|_| format!("invalid timezone hour in '{}'", tz))?;
        let mv: i64 = rest[2..]
            .parse()
            .map_err(|_| format!("invalid timezone minute in '{}'", tz))?;
        (hv, mv)
    } else {
        let hv: i64 = rest
            .parse()
            .map_err(|_| format!("invalid timezone offset '{}'", tz))?;
        (hv, 0)
    };

    if !(0..=14).contains(&hours) || !(0..60).contains(&mins) {
        return Err(format!("timezone offset out of range: '{}'", tz));
    }
    let total = sign * (hours * 3600 + mins * 60);
    let label = if total == 0 {
        "UTC".to_string()
    } else {
        let sign_ch = if sign > 0 { '+' } else { '-' };
        format!("{}{:02}:{:02}", sign_ch, hours, mins)
    };
    Ok((total, label))
}

pub fn format_timestamp_with_tz(ts: u64, tz: &str) -> String {
    let (offset, label) = parse_timezone_offset(tz).unwrap_or((0, "UTC".to_string()));
    let adjusted = (ts as i128 + offset as i128).max(0) as u64;
    let (y, m, d, h, min, s) = unix_to_utc(adjusted);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} {}",
        y, m, d, h, min, s, label
    )
}
