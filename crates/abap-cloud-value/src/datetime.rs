//! Proleptic Gregorian calendar conversions matching SAP ABAP `TYPE d` (`YYYYMMDD`)
//! integer day-count semantics (`'00010101'` == 1, `'00000000'` == initial/0).

/// Returns `true` if `year` is a Gregorian leap year.
#[must_use]
pub const fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

/// Number of calendar days in `(year, month)` under the proleptic Gregorian calendar.
#[must_use]
pub const fn days_in_month(year: u32, month: u32) -> u32 {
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

/// Returns `true` if `dats` is `'00000000'` (initial) or a valid proleptic Gregorian `YYYYMMDD` date.
#[must_use]
pub fn is_valid_dats(dats: &[u8; 8]) -> bool {
    if dats == b"00000000" {
        return true;
    }
    let (Some(y), Some(m), Some(d)) = (
        parse_u32(&dats[0..4]),
        parse_u32(&dats[4..6]),
        parse_u32(&dats[6..8]),
    ) else {
        return false;
    };
    y >= 1 && (1..=12).contains(&m) && d >= 1 && d <= days_in_month(y, m)
}

/// Returns `true` if `tims` is a valid ABAP `HHMMSS` time (`000000..=235959` or `240000`).
#[must_use]
pub fn is_valid_tims(tims: &[u8; 6]) -> bool {
    let (Some(h), Some(m), Some(s)) = (
        parse_u32(&tims[0..2]),
        parse_u32(&tims[2..4]),
        parse_u32(&tims[4..6]),
    ) else {
        return false;
    };
    (h <= 23 && m <= 59 && s <= 59) || (h == 24 && m == 0 && s == 0)
}

/// Convert `YYYYMMDD` ASCII digits to ABAP integer day number (`'00010101'` == 1, `'00000000'` == 0).
/// Invalid calendar dates (e.g. `'20250229'`, `'20260431'`) return `0`.
#[must_use]
pub fn dats_to_abap_int(dats: &[u8; 8]) -> i64 {
    if dats == b"00000000" {
        return 0;
    }
    let Some(y) = parse_u32(&dats[0..4]) else {
        return 0;
    };
    let Some(m) = parse_u32(&dats[4..6]) else {
        return 0;
    };
    let Some(d) = parse_u32(&dats[6..8]) else {
        return 0;
    };
    let max_d = days_in_month(y, m);
    if y == 0 || max_d == 0 || d == 0 || d > max_d {
        return 0;
    }
    // 0001-01-01 => 1, 0000-00-00 => 0
    civil_to_unix_days(i64::from(y), i64::from(m), i64::from(d)) + 719_163
}

#[must_use]
pub fn abap_int_to_dats(days: i64) -> [u8; 8] {
    if days <= 0 {
        return *b"00000000";
    }
    let z = days - 719_163 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    if !(1..=9999).contains(&y) {
        return *b"00000000";
    }
    let s = format!("{y:04}{m:02}{d:02}");
    let mut out = *b"00000000";
    out.copy_from_slice(s.as_bytes());
    out
}

/// Convert `HHMMSS` to seconds since midnight (`0..=86400`; `'240000'` == `86400`, invalid == `0`).
#[must_use]
pub fn tims_to_seconds(tims: &[u8; 6]) -> i64 {
    if tims == b"000000" {
        return 0;
    }
    let (Some(h), Some(m), Some(s)) = (
        parse_u32(&tims[0..2]),
        parse_u32(&tims[2..4]),
        parse_u32(&tims[4..6]),
    ) else {
        return 0;
    };
    if h == 24 && m == 0 && s == 0 {
        return 86_400;
    }
    if h > 23 || m > 59 || s > 59 {
        return 0;
    }
    i64::from(h) * 3600 + i64::from(m) * 60 + i64::from(s)
}

#[must_use]
pub fn seconds_to_tims(sec: i64) -> [u8; 6] {
    let rem = sec.rem_euclid(86_400);
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    let formatted = format!("{h:02}{m:02}{s:02}");
    let mut out = *b"000000";
    out.copy_from_slice(formatted.as_bytes());
    out
}

fn civil_to_unix_days(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_u32(bytes: &[u8]) -> Option<u32> {
    let mut acc = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + u32::from(b - b'0');
    }
    Some(acc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dats_validates_month_lengths_and_gregorian_leap_years() {
        assert_eq!(dats_to_abap_int(b"00000000"), 0);
        assert_eq!(dats_to_abap_int(b"00010101"), 1);
        assert!(is_valid_dats(b"00000000"));
        assert!(is_valid_dats(b"20240229"));
        assert!(is_valid_dats(b"20000229"));
        assert!(!is_valid_dats(b"19000229"));
        assert!(!is_valid_dats(b"20250229"));
        assert!(!is_valid_dats(b"20260431"));
        assert!(!is_valid_dats(b"20260631"));
        assert!(!is_valid_dats(b"20260931"));
        assert!(!is_valid_dats(b"20261131"));

        // Valid leap dates round-trip; invalid dates return 0
        let feb29_2024 = dats_to_abap_int(b"20240229");
        assert!(feb29_2024 > 0);
        assert_eq!(abap_int_to_dats(feb29_2024), *b"20240229");
        assert_eq!(
            dats_to_abap_int(b"20000229"),
            dats_to_abap_int(b"20000228") + 1
        );
        assert_eq!(dats_to_abap_int(b"19000229"), 0);
        assert_eq!(dats_to_abap_int(b"20250229"), 0);
        assert_eq!(dats_to_abap_int(b"20260431"), 0);
        assert_eq!(dats_to_abap_int(b"20260230"), 0);
        assert_eq!(dats_to_abap_int(b"20261301"), 0);
        assert_eq!(dats_to_abap_int(b"20260100"), 0);
    }

    #[test]
    fn tims_validates_hms_ranges_and_preserves_initial_and_240000() {
        assert_eq!(tims_to_seconds(b"000000"), 0);
        assert_eq!(tims_to_seconds(b"010203"), 3723);
        assert_eq!(tims_to_seconds(b"235959"), 86_399);
        assert_eq!(tims_to_seconds(b"240000"), 86_400);
        assert!(is_valid_tims(b"000000"));
        assert!(is_valid_tims(b"235959"));
        assert!(is_valid_tims(b"240000"));

        // Invalid time values return 0
        assert!(!is_valid_tims(b"240001"));
        assert!(!is_valid_tims(b"250000"));
        assert!(!is_valid_tims(b"126000"));
        assert!(!is_valid_tims(b"120060"));
        assert_eq!(tims_to_seconds(b"240001"), 0);
        assert_eq!(tims_to_seconds(b"250000"), 0);
        assert_eq!(tims_to_seconds(b"126000"), 0);
        assert_eq!(tims_to_seconds(b"120060"), 0);
        assert_eq!(tims_to_seconds(b"12ab00"), 0);
    }
}
