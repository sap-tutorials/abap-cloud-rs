//! Exact ABAP fixed-point packed decimal (`TYPE p LENGTH len DECIMALS dec`) with
//! commercial half-away-from-zero rounding (`ROUND_HALF_AWAY`).

use std::cmp::Ordering;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ValueError;

/// Fixed-point decimal scaled by `10^decimals`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct PackedDecimal {
    pub raw: i128,
    /// Byte length `1..=16` (`2 * len - 1` max digits).
    pub len: u8,
    /// Decimal places `0..=14`.
    pub decimals: u8,
}

impl PackedDecimal {
    #[must_use]
    pub const fn zero(len: u8, decimals: u8) -> Self {
        Self {
            raw: 0,
            len,
            decimals,
        }
    }

    pub fn from_scaled(raw: i128, len: u8, decimals: u8) -> Result<Self, ValueError> {
        let max_digits = u32::from(len.clamp(1, 16)) * 2 - 1;
        let limit = pow10(max_digits);
        if raw.abs() >= limit {
            return Err(ValueError::ArithmeticOverflow);
        }
        Ok(Self { raw, len, decimals })
    }

    pub fn from_i64(val: i64, len: u8, decimals: u8) -> Result<Self, ValueError> {
        let scale = pow10(u32::from(decimals));
        let raw = i128::from(val)
            .checked_mul(scale)
            .ok_or(ValueError::ArithmeticOverflow)?;
        Self::from_scaled(raw, len, decimals)
    }

    pub fn from_f64(val: f64, len: u8, decimals: u8) -> Result<Self, ValueError> {
        if !val.is_finite() {
            return Err(ValueError::ArithmeticOverflow);
        }
        if val == 0.0 {
            return Ok(Self::zero(len, decimals));
        }
        // Maximum 16-byte packed decimal holds at most 31 digits (< 10^31).
        if val.abs() >= 1e32 {
            return Err(ValueError::ArithmeticOverflow);
        }
        // Use Rust's shortest exact decimal representation of the IEEE-754 f64
        // (Display never uses scientific notation) and parse with exact integer
        // half-away-from-zero rounding to eliminate binary float scaling drift
        // (e.g. `1.005_f64 * 100.0 = 100.49999999999999` rounding to `1.00` instead of `1.01`).
        Self::parse_str(&format!("{val}"), len, decimals)
    }

    pub fn parse_str(s: &str, len: u8, decimals: u8) -> Result<Self, ValueError> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(Self::zero(len, decimals));
        }
        // Support trailing minus (`"123.45-"`) as well as leading sign (`"-123.45"`)
        let (neg, body) = if let Some(rest) = trimmed.strip_prefix('-') {
            (true, rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix('+') {
            (false, rest.trim())
        } else if let Some(rest) = trimmed.strip_suffix('-') {
            (true, rest.trim())
        } else {
            (false, trimmed)
        };

        let (int_part, frac_part) = match body.split_once('.') {
            Some((a, b)) => {
                if b.contains('.') {
                    return Err(ValueError::ConversionNoNumber(s.to_string()));
                }
                (a, b)
            }
            None => (body, ""),
        };
        if int_part.is_empty() && frac_part.is_empty() {
            return Err(ValueError::ConversionNoNumber(s.to_string()));
        }
        if !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(ValueError::ConversionNoNumber(s.to_string()));
        }

        let mut unscaled: i128 = 0;
        for b in int_part.bytes() {
            unscaled = unscaled
                .checked_mul(10)
                .and_then(|v| v.checked_add(i128::from(b - b'0')))
                .ok_or(ValueError::ArithmeticOverflow)?;
        }
        let target_dec = usize::from(decimals);
        let frac_bytes = frac_part.as_bytes();
        for i in 0..target_dec {
            let digit = frac_bytes.get(i).copied().unwrap_or(b'0') - b'0';
            unscaled = unscaled
                .checked_mul(10)
                .and_then(|v| v.checked_add(i128::from(digit)))
                .ok_or(ValueError::ArithmeticOverflow)?;
        }
        // Commercial half-away rounding if input has extra fractional digits
        if let Some(&next_digit) = frac_bytes.get(target_dec)
            && next_digit >= b'5'
        {
            unscaled = unscaled
                .checked_add(1)
                .ok_or(ValueError::ArithmeticOverflow)?;
        }
        let signed = if neg { -unscaled } else { unscaled };
        Self::from_scaled(signed, len, decimals)
    }

    /// Rescale to `(target_len, target_decimals)` using commercial half-away rounding.
    pub fn rescale(self, target_len: u8, target_decimals: u8) -> Result<Self, ValueError> {
        let raw = rescale_i128(self.raw, self.decimals, target_decimals)?;
        Self::from_scaled(raw, target_len, target_decimals)
    }

    pub fn add_common(self, rhs: Self) -> Result<Self, ValueError> {
        let dec = self.decimals.max(rhs.decimals);
        let a = rescale_i128(self.raw, self.decimals, dec)?;
        let b = rescale_i128(rhs.raw, rhs.decimals, dec)?;
        let sum = a.checked_add(b).ok_or(ValueError::ArithmeticOverflow)?;
        Ok(Self {
            raw: sum,
            len: 16,
            decimals: dec,
        })
    }

    pub fn sub_common(self, rhs: Self) -> Result<Self, ValueError> {
        let dec = self.decimals.max(rhs.decimals);
        let a = rescale_i128(self.raw, self.decimals, dec)?;
        let b = rescale_i128(rhs.raw, rhs.decimals, dec)?;
        let diff = a.checked_sub(b).ok_or(ValueError::ArithmeticOverflow)?;
        Ok(Self {
            raw: diff,
            len: 16,
            decimals: dec,
        })
    }

    pub fn mul_common(self, rhs: Self) -> Result<Self, ValueError> {
        let total_dec = self.decimals + rhs.decimals;
        let prod = self
            .raw
            .checked_mul(rhs.raw)
            .ok_or(ValueError::ArithmeticOverflow)?;
        let keep_dec = total_dec.min(14);
        let scaled = rescale_i128(prod, total_dec, keep_dec)?;
        Ok(Self {
            raw: scaled,
            len: 16,
            decimals: keep_dec,
        })
    }

    /// Commercial division preserving `target_decimals` (with half-away rounding).
    pub fn div_to_scale(self, rhs: Self, target_decimals: u8) -> Result<Self, ValueError> {
        if rhs.raw == 0 {
            return Err(ValueError::ZeroDivide);
        }
        // Compute (self.raw * 10^(target_decimals + rhs.decimals - self.decimals)) / rhs.raw
        let shift = i32::from(target_decimals) + i32::from(rhs.decimals) - i32::from(self.decimals);
        let (num, den) = if shift >= 0 {
            let factor = pow10(shift as u32);
            let n = self
                .raw
                .checked_mul(factor)
                .ok_or(ValueError::ArithmeticOverflow)?;
            (n, rhs.raw)
        } else {
            let factor = pow10((-shift) as u32);
            let d = rhs
                .raw
                .checked_mul(factor)
                .ok_or(ValueError::ArithmeticOverflow)?;
            (self.raw, d)
        };
        let quot = div_round_half_away(num, den);
        Ok(Self {
            raw: quot,
            len: 16,
            decimals: target_decimals,
        })
    }

    #[must_use]
    pub fn to_i64_rounded(self) -> i64 {
        let rounded = rescale_i128(self.raw, self.decimals, 0).unwrap_or(0);
        rounded.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
    }

    #[must_use]
    pub fn to_f64(self) -> f64 {
        (self.raw as f64) / (pow10(u32::from(self.decimals)) as f64)
    }
}

impl PartialEq for PackedDecimal {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for PackedDecimal {}

impl PartialOrd for PackedDecimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PackedDecimal {
    fn cmp(&self, other: &Self) -> Ordering {
        let dec = self.decimals.max(other.decimals);
        let a = rescale_i128(self.raw, self.decimals, dec).unwrap_or(self.raw);
        let b = rescale_i128(other.raw, other.decimals, dec).unwrap_or(other.raw);
        a.cmp(&b)
    }
}

impl fmt::Display for PackedDecimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.raw < 0 { "-" } else { "" };
        let abs = self.raw.unsigned_abs();
        if self.decimals == 0 {
            return write!(f, "{sign}{abs}");
        }
        let scale = pow10(u32::from(self.decimals)) as u128;
        let int_part = abs / scale;
        let frac_part = abs % scale;
        let width = usize::from(self.decimals);
        write!(f, "{sign}{int_part}.{frac_part:0width$}")
    }
}

pub fn rescale_i128(raw: i128, from_dec: u8, to_dec: u8) -> Result<i128, ValueError> {
    match to_dec.cmp(&from_dec) {
        Ordering::Equal => Ok(raw),
        Ordering::Greater => {
            let factor = pow10(u32::from(to_dec - from_dec));
            raw.checked_mul(factor)
                .ok_or(ValueError::ArithmeticOverflow)
        }
        Ordering::Less => {
            let divisor = pow10(u32::from(from_dec - to_dec));
            Ok(div_round_half_away(raw, divisor))
        }
    }
}

#[must_use]
pub fn div_round_half_away(num: i128, den: i128) -> i128 {
    let neg = (num < 0) ^ (den < 0);
    let n = num.unsigned_abs();
    let d = den.unsigned_abs();
    let q = n / d;
    let r = n % d;
    // Half-away-from-zero: r * 2 >= d
    let rounded = if r.saturating_mul(2) >= d { q + 1 } else { q };
    if neg {
        -(rounded as i128)
    } else {
        rounded as i128
    }
}

#[must_use]
pub const fn pow10(exp: u32) -> i128 {
    let mut v: i128 = 1;
    let mut i = 0;
    while i < exp {
        v = v.saturating_mul(10);
        i += 1;
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_f64_avoids_binary_scaling_drift_and_rounds_half_away() {
        // 1.005_f64 * 100.0 = 100.49999999999999 in IEEE-754 binary float,
        // but exact decimal formatting yields "1.005" -> commercial rounding "1.01".
        assert_eq!(
            PackedDecimal::from_f64(1.005, 8, 2).unwrap().to_string(),
            "1.01"
        );
        assert_eq!(
            PackedDecimal::from_f64(-1.005, 8, 2).unwrap().to_string(),
            "-1.01"
        );
        assert_eq!(
            PackedDecimal::from_f64(2.675, 8, 2).unwrap().to_string(),
            "2.68"
        );
        assert_eq!(
            PackedDecimal::from_f64(-0.0, 8, 2).unwrap().to_string(),
            "0.00"
        );
        assert_eq!(
            PackedDecimal::from_f64(f64::NAN, 8, 2),
            Err(ValueError::ArithmeticOverflow)
        );
        assert_eq!(
            PackedDecimal::from_f64(f64::INFINITY, 8, 2),
            Err(ValueError::ArithmeticOverflow)
        );
    }
}
