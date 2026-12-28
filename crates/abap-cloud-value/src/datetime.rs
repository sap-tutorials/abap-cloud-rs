//! Proleptic Gregorian calendar conversions matching SAP ABAP `TYPE d` (`YYYYMMDD`)
//! integer day-count semantics (`'00010101'` == 0, `'00000000'` == initial/0).

/// Convert `YYYYMMDD` ASCII digits to ABAP integer day number (`'00010101'` == 1, `'00000000'` == 0).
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
    if y == 0 || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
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

/// Convert `HHMMSS` to seconds since midnight (`0..86400`).
#[must_use]
pub fn tims_to_seconds(tims: &[u8; 6]) -> i64 {
    let h = i64::from(parse_u32(&tims[0..2]).unwrap_or(0));
    let m = i64::from(parse_u32(&tims[2..4]).unwrap_or(0));
    let s = i64::from(parse_u32(&tims[4..6]).unwrap_or(0));
    h * 3600 + m * 60 + s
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
