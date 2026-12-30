use crate::error::LrdError;
use std::time::{SystemTime, UNIX_EPOCH};

/// Return the current system UTC Unix timestamp in seconds.
pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Parse an RFC 3339 timestamp (e.g. `2026-12-23T14:30:00Z` or `+02:00` or fractional seconds)
/// into UTC Unix epoch seconds without external date-time crate dependencies.
pub fn parse_rfc3339_utc(input: &str) -> Result<i64, LrdError> {
    let s = input.trim();
    // Byte-offset slicing below requires ASCII; valid RFC 3339 is always ASCII.
    if s.len() < 20 || !s.is_ascii() {
        return Err(LrdError::InvalidTimestamp(input.to_string()));
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b'T' && bytes[10] != b't' && bytes[10] != b' ')
    {
        return Err(LrdError::InvalidTimestamp(input.to_string()));
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return Err(LrdError::InvalidTimestamp(input.to_string()));
    }

    let year = parse_i32(&s[0..4], input)?;
    let month = parse_u32(&s[5..7], input)?;
    let day = parse_u32(&s[8..10], input)?;
    let hour = parse_u32(&s[11..13], input)?;
    let minute = parse_u32(&s[14..16], input)?;
    let second = parse_u32(&s[17..19], input)?;

    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
        return Err(LrdError::InvalidTimestamp(input.to_string()));
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return Err(LrdError::InvalidTimestamp(input.to_string()));
    }

    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        if frac_len == 0 {
            return Err(LrdError::InvalidTimestamp(input.to_string()));
        }
        rest = &after_dot[frac_len..];
    }

    let offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) {
        let rb = rest.as_bytes();
        if rb[3] != b':' {
            return Err(LrdError::InvalidTimestamp(input.to_string()));
        }
        let oh = parse_u32(&rest[1..3], input)?;
        let om = parse_u32(&rest[4..6], input)?;
        if oh > 23 || om > 59 {
            return Err(LrdError::InvalidTimestamp(input.to_string()));
        }
        let mag = (oh as i64) * 3600 + (om as i64) * 60;
        if rb[0] == b'+' {
            mag
        } else {
            -mag
        }
    } else {
        return Err(LrdError::InvalidTimestamp(input.to_string()));
    };

    let days = days_from_civil(year, month, day);
    let clamped_sec = second.min(59) as i64;
    let utc =
        days * 86_400 + (hour as i64) * 3600 + (minute as i64) * 60 + clamped_sec - offset_secs;
    Ok(utc)
}

/// Format UTC Unix epoch seconds as an RFC 3339 `YYYY-MM-DDTHH:MM:SSZ` string.
pub fn format_rfc3339_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let sod = unix_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn parse_i32(slice: &str, full: &str) -> Result<i32, LrdError> {
    if !slice.bytes().all(|b| b.is_ascii_digit()) {
        return Err(LrdError::InvalidTimestamp(full.to_string()));
    }
    slice
        .parse::<i32>()
        .map_err(|_| LrdError::InvalidTimestamp(full.to_string()))
}

fn parse_u32(slice: &str, full: &str) -> Result<u32, LrdError> {
    if !slice.bytes().all(|b| b.is_ascii_digit()) {
        return Err(LrdError::InvalidTimestamp(full.to_string()));
    }
    slice
        .parse::<u32>()
        .map_err(|_| LrdError::InvalidTimestamp(full.to_string()))
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Inverse of `days_from_civil`.
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year as i32, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_rfc3339() {
        let ts = parse_rfc3339_utc("2026-12-23T15:04:05Z").unwrap();
        assert_eq!(format_rfc3339_utc(ts), "2026-12-23T15:04:05Z");

        let ts_frac = parse_rfc3339_utc("2024-02-29T23:59:59.987Z").unwrap();
        assert_eq!(format_rfc3339_utc(ts_frac), "2024-02-29T23:59:59Z");

        let ts_off = parse_rfc3339_utc("2026-12-23T17:04:05+02:00").unwrap();
        assert_eq!(ts_off, ts);
    }

    #[test]
    fn rejects_invalid_dates() {
        assert!(parse_rfc3339_utc("2025-02-29T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc("not-a-timestamp").is_err());
        assert!(parse_rfc3339_utc("2026-13-01T00:00:00Z").is_err());
    }

    #[test]
    fn non_ascii_timestamps_error_instead_of_panicking() {
        for bad in [
            "2026-12-23T14:30:0\u{e9}Z",
            "2026-12-23T14:3\u{e9}0Z0",
            "\u{e9}026-12-23T14:30:00Z",
            "2026-12-23T14:30:00\u{e9}",
            "2026-12-23T14:30:00.12\u{e9}",
        ] {
            assert!(parse_rfc3339_utc(bad).is_err(), "must reject {bad:?}");
        }
    }
}
