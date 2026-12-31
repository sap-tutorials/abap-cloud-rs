//! Exact IEEE-754-2008 decimal floating-point (`DECFLOAT16` / `DECFLOAT34`) for ABAP Cloud.
//!
//! - `DECFLOAT16` (`Decimal64`): 16 significant decimal digits, exponent range `-383..=384`.
//! - `DECFLOAT34` (`Decimal128`): 34 significant decimal digits, exponent range `-6143..=6144`.
//!
//! Uses a stack-allocated `Copy` representation (`coeff: i128`, `exp: i32`) and an internal
//! exact 256-bit unsigned integer (`U256`) for lossless 34-digit multiplication and division
//! with IEEE-754 half-even (banker's) rounding.

use std::cmp::Ordering;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ValueError;
use crate::decimal::PackedDecimal;

/// Precision & exponent bounds for ABAP decimal floating-point types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DecFloatKind {
    /// IEEE-754 `decimal64`: 16 significant decimal digits, exponent `-383..=384`.
    DecFloat16,
    /// IEEE-754 `decimal128`: 34 significant decimal digits, exponent `-6143..=6144`.
    DecFloat34,
}

impl DecFloatKind {
    #[must_use]
    pub const fn max_digits(self) -> u32 {
        match self {
            Self::DecFloat16 => 16,
            Self::DecFloat34 => 34,
        }
    }

    #[must_use]
    pub const fn emin(self) -> i32 {
        match self {
            Self::DecFloat16 => -383,
            Self::DecFloat34 => -6143,
        }
    }

    #[must_use]
    pub const fn emax(self) -> i32 {
        match self {
            Self::DecFloat16 => 384,
            Self::DecFloat34 => 6144,
        }
    }

    #[must_use]
    pub const fn max_coeff(self) -> u128 {
        match self {
            Self::DecFloat16 => 9_999_999_999_999_999,
            Self::DecFloat34 => 99_999_999_999_999_999_999_999_999_999_999_999u128 / 10,
        }
    }

    /// Widen two kinds for mixed arithmetic (`DecFloat16` + `DecFloat34` -> `DecFloat34`).
    #[must_use]
    pub const fn common(self, other: Self) -> Self {
        match (self, other) {
            (Self::DecFloat34, _) | (_, Self::DecFloat34) => Self::DecFloat34,
            (Self::DecFloat16, Self::DecFloat16) => Self::DecFloat16,
        }
    }
}

/// Exact decimal floating-point value representing `coeff * 10^exp`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct DecFloat {
    /// Signed significand (`|coeff| < 10^kind.max_digits()`).
    pub coeff: i128,
    /// Base-10 exponent (`adjusted_exp = exp + digits(|coeff|) - 1` within `emin..=emax`).
    pub exp: i32,
    pub kind: DecFloatKind,
}

impl DecFloat {
    #[must_use]
    pub const fn zero(kind: DecFloatKind) -> Self {
        Self {
            coeff: 0,
            exp: 0,
            kind,
        }
    }

    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.coeff == 0
    }

    #[must_use]
    pub const fn neg(self) -> Self {
        if self.coeff == 0 {
            return Self::zero(self.kind);
        }
        Self {
            coeff: -self.coeff,
            exp: self.exp,
            kind: self.kind,
        }
    }

    #[must_use]
    pub const fn abs(self) -> Self {
        if self.coeff == 0 {
            return Self::zero(self.kind);
        }
        Self {
            coeff: self.coeff.abs(),
            exp: self.exp,
            kind: self.kind,
        }
    }

    /// Construct a normalized & rounded `DecFloat` from an unsigned magnitude, sign, and exponent.
    pub fn from_parts(
        neg: bool,
        mut mag: u128,
        mut exp: i32,
        kind: DecFloatKind,
    ) -> Result<Self, ValueError> {
        if mag == 0 {
            return Ok(Self::zero(kind));
        }

        // Strip trailing decimal zeros so `0.10 + 0.20` displays cleanly as `0.3`
        // while keeping canonical IEEE-754 value equality.
        while mag > 0 && mag.is_multiple_of(10) {
            mag /= 10;
            exp = exp.checked_add(1).ok_or(ValueError::ArithmeticOverflow)?;
        }

        let max_c = kind.max_coeff();
        if mag > max_c {
            let excess = decimal_digits_u128(mag) - kind.max_digits();
            mag = round_div_pow10_half_even_u128(mag, excess);
            exp = exp
                .checked_add(excess as i32)
                .ok_or(ValueError::ArithmeticOverflow)?;
            if mag > max_c {
                mag = round_div_pow10_half_even_u128(mag, 1);
                exp = exp.checked_add(1).ok_or(ValueError::ArithmeticOverflow)?;
            }
            while mag > 0 && mag.is_multiple_of(10) {
                mag /= 10;
                exp = exp.checked_add(1).ok_or(ValueError::ArithmeticOverflow)?;
            }
        }

        if mag == 0 {
            return Ok(Self::zero(kind));
        }

        let digits = decimal_digits_u128(mag) as i32;
        let adjusted_exp = exp
            .checked_add(digits - 1)
            .ok_or(ValueError::ArithmeticOverflow)?;
        if adjusted_exp > kind.emax() {
            return Err(ValueError::ArithmeticOverflow);
        }
        // Underflow past Etiny flushes to zero
        let etiny = kind.emin() - (kind.max_digits() as i32 - 1);
        if adjusted_exp < etiny {
            return Ok(Self::zero(kind));
        }
        if exp < etiny {
            let shift = (etiny - exp) as u32;
            if shift > digits as u32 {
                return Ok(Self::zero(kind));
            }
            mag = round_div_pow10_half_even_u128(mag, shift);
            exp = etiny;
            if mag == 0 {
                return Ok(Self::zero(kind));
            }
            while mag > 0 && mag.is_multiple_of(10) {
                mag /= 10;
                exp += 1;
            }
        }

        let coeff = if neg { -(mag as i128) } else { mag as i128 };
        Ok(Self { coeff, exp, kind })
    }

    pub fn from_i64(val: i64, kind: DecFloatKind) -> Result<Self, ValueError> {
        Self::from_parts(val < 0, val.unsigned_abs() as u128, 0, kind)
    }

    pub fn from_i128(val: i128, kind: DecFloatKind) -> Result<Self, ValueError> {
        Self::from_parts(val < 0, val.unsigned_abs(), 0, kind)
    }

    pub fn from_f64(val: f64, kind: DecFloatKind) -> Result<Self, ValueError> {
        if !val.is_finite() {
            // ABAP forbids NaN and +/-Infinity in DECFLOAT16/DECFLOAT34 and raises overflow.
            return Err(ValueError::ArithmeticOverflow);
        }
        if val == 0.0 {
            // Normalize both +0.0 and -0.0 to canonical zero.
            return Ok(Self::zero(kind));
        }
        // Shortest round-trip decimal representation of the IEEE binary float
        Self::parse_str(&format!("{val}"), kind)
    }

    pub fn from_packed(p: PackedDecimal, kind: DecFloatKind) -> Result<Self, ValueError> {
        Self::from_parts(
            p.raw < 0,
            p.raw.unsigned_abs(),
            -i32::from(p.decimals),
            kind,
        )
    }

    pub fn rescale_to(self, target: DecFloatKind) -> Result<Self, ValueError> {
        if self.kind == target {
            return Ok(self);
        }
        Self::from_parts(self.coeff < 0, self.coeff.unsigned_abs(), self.exp, target)
    }

    /// Parse a decimal or scientific-notation string into exact `DecFloat` with IEEE-754 half-even rounding.
    pub fn parse_str(s: &str, kind: DecFloatKind) -> Result<Self, ValueError> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(Self::zero(kind));
        }

        // Leading or trailing sign (`"-12.34"`, `"+12.34"`, `"12.34-"`)
        let (neg, body) = if let Some(rest) = trimmed.strip_prefix('-') {
            (true, rest.trim())
        } else if let Some(rest) = trimmed.strip_prefix('+') {
            (false, rest.trim())
        } else if let Some(rest) = trimmed.strip_suffix('-') {
            (true, rest.trim())
        } else {
            (false, trimmed)
        };

        // Reject IEEE-754 special values (NaN / Inf / Infinity) with overflow per ABAP decfloat rules
        if body.eq_ignore_ascii_case("NAN")
            || body.eq_ignore_ascii_case("INF")
            || body.eq_ignore_ascii_case("INFINITY")
        {
            return Err(ValueError::ArithmeticOverflow);
        }

        // Optional exponent part (`E+10`, `e-5`, `E20`)
        let (mantissa, explicit_exp) = match body.find(['e', 'E']) {
            Some(pos) => {
                let exp_str = body[pos + 1..].trim();
                let e = exp_str
                    .parse::<i32>()
                    .map_err(|_| ValueError::ConversionNoNumber(s.to_string()))?;
                (&body[..pos], e)
            }
            None => (body, 0i32),
        };

        let (int_part, frac_part) = match mantissa.split_once('.') {
            Some((a, b)) => {
                if b.contains('.') {
                    return Err(ValueError::ConversionNoNumber(s.to_string()));
                }
                (a, b)
            }
            None => (mantissa, ""),
        };

        if (int_part.is_empty() && frac_part.is_empty())
            || !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(ValueError::ConversionNoNumber(s.to_string()));
        }

        // Collect all significant digits without leading zeros
        let mut all_digits: Vec<u8> = Vec::with_capacity(int_part.len() + frac_part.len());
        let mut frac_count = frac_part.len() as i32;
        for b in int_part.bytes().chain(frac_part.bytes()) {
            let d = b - b'0';
            if !all_digits.is_empty() || d != 0 {
                all_digits.push(d);
            }
        }
        if all_digits.is_empty() {
            return Ok(Self::zero(kind));
        }

        let max_d = kind.max_digits() as usize;
        let mut mag: u128 = 0;
        let mut exp: i32 = explicit_exp
            .checked_sub(frac_count)
            .ok_or(ValueError::ArithmeticOverflow)?;

        if all_digits.len() <= max_d {
            for &d in &all_digits {
                mag = mag * 10 + u128::from(d);
            }
        } else {
            let dropped = all_digits.len() - max_d;
            for &d in &all_digits[..max_d] {
                mag = mag * 10 + u128::from(d);
            }
            let round_digit = all_digits[max_d];
            let sticky = all_digits[max_d + 1..].iter().any(|&d| d != 0);
            let round_up = match round_digit.cmp(&5) {
                Ordering::Greater => true,
                Ordering::Less => false,
                Ordering::Equal => sticky || (mag % 2 == 1),
            };
            if round_up {
                mag += 1;
            }
            exp = exp
                .checked_add(dropped as i32)
                .ok_or(ValueError::ArithmeticOverflow)?;
            frac_count = 0;
            let _ = frac_count;
        }

        Self::from_parts(neg, mag, exp, kind)
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, ValueError> {
        let kind = self.kind.common(rhs.kind);
        if self.coeff == 0 {
            return rhs.rescale_to(kind);
        }
        if rhs.coeff == 0 {
            return self.rescale_to(kind);
        }

        // Order so `hi` has the larger adjusted exponent (magnitude)
        let a_adj = self.exp + decimal_digits_u128(self.coeff.unsigned_abs()) as i32 - 1;
        let b_adj = rhs.exp + decimal_digits_u128(rhs.coeff.unsigned_abs()) as i32 - 1;
        let (hi, lo) = if a_adj >= b_adj {
            (self, rhs)
        } else {
            (rhs, self)
        };

        // If `lo` is far below the precision window of `hi`, adding `lo` cannot affect more than a sticky bit.
        let prec = kind.max_digits() as i32;
        let lo_adj = lo.exp + decimal_digits_u128(lo.coeff.unsigned_abs()) as i32 - 1;
        let hi_adj = hi.exp + decimal_digits_u128(hi.coeff.unsigned_abs()) as i32 - 1;
        if hi_adj - lo_adj > prec + 2 {
            return hi.rescale_to(kind);
        }

        // Align exponents in exact `U256` space!
        let common_exp = hi.exp.min(lo.exp);
        let shift_hi = (hi.exp - common_exp) as u32;
        let shift_lo = (lo.exp - common_exp) as u32;

        // Bound shift so both operands stay well inside U256 (max ~77 decimal digits)
        let total_digits_hi = decimal_digits_u128(hi.coeff.unsigned_abs()) + shift_hi;
        let total_digits_lo = decimal_digits_u128(lo.coeff.unsigned_abs()) + shift_lo;
        let max_tot = total_digits_hi.max(total_digits_lo);
        let trim = max_tot.saturating_sub(72);

        let adj_exp = common_exp + trim as i32;
        let (m_hi, _) = shift_u128_to_u256(hi.coeff.unsigned_abs(), shift_hi, trim);
        let (m_lo, sticky_lo) = shift_u128_to_u256(lo.coeff.unsigned_abs(), shift_lo, trim);

        let hi_neg = hi.coeff < 0;
        let lo_neg = lo.coeff < 0;

        let (res_neg, res_mag) = if hi_neg == lo_neg {
            let mut sum = m_hi.add(m_lo);
            if sticky_lo {
                sum = sum.add(U256::from_u128(1));
            }
            (hi_neg, sum)
        } else {
            match m_hi.cmp(&m_lo) {
                Ordering::Greater => (hi_neg, m_hi.sub(m_lo)),
                Ordering::Less => (lo_neg, m_lo.sub(m_hi)),
                Ordering::Equal => {
                    if sticky_lo {
                        (lo_neg, U256::from_u128(1))
                    } else {
                        return Ok(Self::zero(kind));
                    }
                }
            }
        };

        from_u256_rounded(res_neg, res_mag, adj_exp, kind)
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, ValueError> {
        self.checked_add(rhs.neg())
    }

    pub fn checked_mul(self, rhs: Self) -> Result<Self, ValueError> {
        let kind = self.kind.common(rhs.kind);
        if self.coeff == 0 || rhs.coeff == 0 {
            return Ok(Self::zero(kind));
        }
        let neg = (self.coeff < 0) ^ (rhs.coeff < 0);
        let exp = self
            .exp
            .checked_add(rhs.exp)
            .ok_or(ValueError::ArithmeticOverflow)?;
        let prod = U256::mul_u128(self.coeff.unsigned_abs(), rhs.coeff.unsigned_abs());
        from_u256_rounded(neg, prod, exp, kind)
    }

    pub fn checked_div(self, rhs: Self) -> Result<Self, ValueError> {
        let kind = self.kind.common(rhs.kind);
        if rhs.coeff == 0 {
            return Err(ValueError::ZeroDivide);
        }
        if self.coeff == 0 {
            return Ok(Self::zero(kind));
        }

        let neg = (self.coeff < 0) ^ (rhs.coeff < 0);
        let a = self.coeff.unsigned_abs();
        let b = rhs.coeff.unsigned_abs();
        let a_digits = decimal_digits_u128(a) as i32;
        let b_digits = decimal_digits_u128(b) as i32;

        // Scale numerator by `10^k` so `floor(a * 10^k / b)` has at least `max_digits + 2` digits
        // for exact IEEE-754 half-even rounding!
        let target_digits = kind.max_digits() as i32 + 2;
        let k = (target_digits + b_digits - a_digits).max(0) as u32;
        let mut num = U256::from_u128(a);
        num = num.mul_pow10(k);

        let (mut quot, rem) = num.div_rem_u128(b);
        let mut exp = self
            .exp
            .checked_sub(rhs.exp)
            .and_then(|e| e.checked_sub(k as i32))
            .ok_or(ValueError::ArithmeticOverflow)?;

        // Convert `quot` + non-zero `rem` into exact half-even rounded `DecFloat`
        let q_digits = quot.decimal_digits();
        let max_d = kind.max_digits();
        if q_digits > max_d {
            let drop = q_digits - max_d;
            let (q_hi, q_lo) = quot.div_rem_pow10(drop);
            let half = U256::pow10(drop - 1).mul_u64(5);
            let cmp_half = q_lo.cmp(&half);
            let round_up = match cmp_half {
                Ordering::Greater => true,
                Ordering::Less => false,
                Ordering::Equal => rem != 0 || q_hi.is_odd(),
            };
            quot = if round_up {
                q_hi.add(U256::from_u128(1))
            } else {
                q_hi
            };
            exp = exp
                .checked_add(drop as i32)
                .ok_or(ValueError::ArithmeticOverflow)?;
        }

        from_u256_rounded(neg, quot, exp, kind)
    }

    /// Exact truncation toward zero (`trunc`).
    pub fn trunc(self) -> Self {
        if self.coeff == 0 || self.exp >= 0 {
            return self;
        }
        let drop = (-self.exp) as u32;
        let mag = self.coeff.unsigned_abs();
        let digits = decimal_digits_u128(mag);
        if drop >= digits {
            return Self::zero(self.kind);
        }
        let truncated = mag / pow10_u128(drop);
        Self::from_parts(self.coeff < 0, truncated, 0, self.kind).unwrap_or(Self::zero(self.kind))
    }

    /// Fractional part (`self - self.trunc()`).
    pub fn frac(self) -> Result<Self, ValueError> {
        self.checked_sub(self.trunc())
    }

    /// Floor toward `-inf`.
    pub fn floor(self) -> Result<Self, ValueError> {
        let t = self.trunc();
        if self.coeff < 0 && self != t {
            t.checked_sub(Self::from_i64(1, self.kind)?)
        } else {
            Ok(t)
        }
    }

    /// Ceiling toward `+inf`.
    pub fn ceil(self) -> Result<Self, ValueError> {
        let t = self.trunc();
        if self.coeff > 0 && self != t {
            t.checked_add(Self::from_i64(1, self.kind)?)
        } else {
            Ok(t)
        }
    }

    /// Round to `dec` decimal places (negative `dec` rounds to tens/hundreds).
    /// When `half_even` is `false`, uses commercial half-away-from-zero rounding.
    pub fn round_dec(self, dec: i32, half_even: bool) -> Result<Self, ValueError> {
        if self.coeff == 0 {
            return Ok(Self::zero(self.kind));
        }
        let target_exp = -dec;
        if self.exp >= target_exp {
            return Ok(self);
        }
        let drop = (target_exp - self.exp) as u32;
        let mag = self.coeff.unsigned_abs();
        let digits = decimal_digits_u128(mag);
        if drop > digits {
            return Ok(Self::zero(self.kind));
        }
        let rounded = if half_even {
            round_div_pow10_half_even_u128(mag, drop)
        } else {
            round_div_pow10_half_away_u128(mag, drop)
        };
        Self::from_parts(self.coeff < 0, rounded, target_exp, self.kind)
    }

    pub fn to_packed(self, len: u8, decimals: u8) -> Result<PackedDecimal, ValueError> {
        if self.coeff == 0 {
            return Ok(PackedDecimal::zero(len, decimals));
        }
        let target_exp = -i32::from(decimals);
        let mag = self.coeff.unsigned_abs();
        let scaled = if self.exp >= target_exp {
            let shift = (self.exp - target_exp) as u32;
            if shift > 38 {
                return Err(ValueError::ArithmeticOverflow);
            }
            mag.checked_mul(pow10_u128(shift))
                .ok_or(ValueError::ArithmeticOverflow)?
        } else {
            let drop = (target_exp - self.exp) as u32;
            if drop > 38 {
                0
            } else {
                round_div_pow10_half_away_u128(mag, drop)
            }
        };
        let signed = if self.coeff < 0 {
            -(i128::try_from(scaled).map_err(|_| ValueError::ArithmeticOverflow)?)
        } else {
            i128::try_from(scaled).map_err(|_| ValueError::ArithmeticOverflow)?
        };
        PackedDecimal::from_scaled(signed, len, decimals)
    }

    pub fn to_i64_rounded(self) -> Result<i64, ValueError> {
        let r = self.round_dec(0, false)?;
        if r.coeff == 0 {
            return Ok(0);
        }
        let mag = r.coeff.unsigned_abs();
        let shift = r.exp.max(0) as u32;
        if shift > 20 {
            return Err(ValueError::ArithmeticOverflow);
        }
        let full = mag
            .checked_mul(pow10_u128(shift))
            .ok_or(ValueError::ArithmeticOverflow)?;
        let signed = if r.coeff < 0 {
            -(i128::try_from(full).map_err(|_| ValueError::ArithmeticOverflow)?)
        } else {
            i128::try_from(full).map_err(|_| ValueError::ArithmeticOverflow)?
        };
        i64::try_from(signed).map_err(|_| ValueError::ArithmeticOverflow)
    }

    #[must_use]
    pub fn to_f64(self) -> f64 {
        let f = self.to_string().parse::<f64>().unwrap_or(0.0);
        if f == 0.0 { 0.0 } else { f }
    }

    pub fn checked_to_f64(self) -> Result<f64, ValueError> {
        let f = self
            .to_string()
            .parse::<f64>()
            .map_err(|_| ValueError::ArithmeticOverflow)?;
        if !f.is_finite() {
            return Err(ValueError::ArithmeticOverflow);
        }
        Ok(if f == 0.0 { 0.0 } else { f })
    }
}

impl PartialEq for DecFloat {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for DecFloat {}

impl PartialOrd for DecFloat {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for DecFloat {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.coeff == 0 && other.coeff == 0 {
            return Ordering::Equal;
        }
        let s1 = self.coeff.signum();
        let s2 = other.coeff.signum();
        if s1 != s2 {
            return s1.cmp(&s2);
        }
        // Same non-zero sign: compare adjusted exponent first, then aligned digits
        let m1 = self.coeff.unsigned_abs();
        let m2 = other.coeff.unsigned_abs();
        let adj1 = self.exp + decimal_digits_u128(m1) as i32 - 1;
        let adj2 = other.exp + decimal_digits_u128(m2) as i32 - 1;
        let mag_ord = if adj1 != adj2 {
            adj1.cmp(&adj2)
        } else {
            let min_exp = self.exp.min(other.exp);
            let u1 = U256::from_u128(m1).mul_pow10((self.exp - min_exp) as u32);
            let u2 = U256::from_u128(m2).mul_pow10((other.exp - min_exp) as u32);
            u1.cmp(&u2)
        };
        if s1 < 0 { mag_ord.reverse() } else { mag_ord }
    }
}

impl fmt::Display for DecFloat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.coeff == 0 {
            return f.write_str("0");
        }
        let sign = if self.coeff < 0 { "-" } else { "" };
        let digits = self.coeff.unsigned_abs().to_string();
        let len = digits.len() as i32;
        let adj_exp = self.exp + len - 1;

        // Use scientific notation for very large or very small exponents (matches ABAP decfloat display)
        let max_plain = self.kind.max_digits() as i32;
        if adj_exp >= max_plain || adj_exp < -6 {
            if digits.len() == 1 {
                return write!(f, "{sign}{digits}E{adj_exp:+}");
            }
            return write!(f, "{sign}{}.{}E{adj_exp:+}", &digits[..1], &digits[1..]);
        }

        if self.exp >= 0 {
            write!(f, "{sign}{digits}")?;
            for _ in 0..self.exp {
                f.write_str("0")?;
            }
            Ok(())
        } else {
            let frac_digits = (-self.exp) as usize;
            if digits.len() > frac_digits {
                let split = digits.len() - frac_digits;
                write!(f, "{sign}{}.{}", &digits[..split], &digits[split..])
            } else {
                write!(f, "{sign}0.")?;
                for _ in 0..(frac_digits - digits.len()) {
                    f.write_str("0")?;
                }
                f.write_str(&digits)
            }
        }
    }
}

// ── Exact 256-bit unsigned integer (`U256`) for 34-digit mul/div/add ─────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct U256([u64; 4]); // little-endian limbs

impl U256 {
    const ZERO: Self = Self([0; 4]);

    const fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0, 0])
    }

    const fn is_zero(self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    const fn is_odd(self) -> bool {
        (self.0[0] & 1) == 1
    }

    fn to_u128(self) -> Option<u128> {
        if self.0[2] != 0 || self.0[3] != 0 {
            None
        } else {
            Some(u128::from(self.0[0]) | (u128::from(self.0[1]) << 64))
        }
    }

    fn add(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let s = u128::from(self.0[i]) + u128::from(rhs.0[i]) + carry;
            out[i] = s as u64;
            carry = s >> 64;
        }
        Self(out)
    }

    fn sub(self, rhs: Self) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for i in 0..4 {
            let d = i128::from(self.0[i]) - i128::from(rhs.0[i]) - borrow;
            if d < 0 {
                out[i] = (d + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                out[i] = d as u64;
                borrow = 0;
            }
        }
        Self(out)
    }

    fn mul_u64(self, rhs: u64) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        let r = u128::from(rhs);
        for i in 0..4 {
            let p = u128::from(self.0[i]) * r + carry;
            out[i] = p as u64;
            carry = p >> 64;
        }
        Self(out)
    }

    fn mul_u128(a: u128, b: u128) -> Self {
        let a0 = a as u64;
        let a1 = (a >> 64) as u64;
        let b0 = b as u64;
        let b1 = (b >> 64) as u64;

        let p00 = u128::from(a0) * u128::from(b0);
        let p01 = u128::from(a0) * u128::from(b1);
        let p10 = u128::from(a1) * u128::from(b0);
        let p11 = u128::from(a1) * u128::from(b1);

        let l0 = p00 as u64;
        let mid1 = (p00 >> 64) + u128::from(p01 as u64) + u128::from(p10 as u64);
        let l1 = mid1 as u64;
        let mid2 = (mid1 >> 64) + (p01 >> 64) + (p10 >> 64) + u128::from(p11 as u64);
        let l2 = mid2 as u64;
        let l3 = ((mid2 >> 64) + (p11 >> 64)) as u64;
        Self([l0, l1, l2, l3])
    }

    fn mul_pow10(mut self, mut exp: u32) -> Self {
        while exp >= 19 {
            self = self.mul_u64(10_000_000_000_000_000_000);
            exp -= 19;
        }
        if exp > 0 {
            self = self.mul_u64(pow10_u128(exp) as u64);
        }
        self
    }

    fn pow10(exp: u32) -> Self {
        Self::from_u128(1).mul_pow10(exp)
    }

    fn div_rem_u64(self, d: u64) -> (Self, u64) {
        let mut q = [0u64; 4];
        let mut rem = 0u128;
        let div = u128::from(d);
        for i in (0..4).rev() {
            let cur = (rem << 64) | u128::from(self.0[i]);
            q[i] = (cur / div) as u64;
            rem = cur % div;
        }
        (Self(q), rem as u64)
    }

    fn div_rem_pow10(self, mut exp: u32) -> (Self, Self) {
        let mut q = self;
        let mut rem = Self::ZERO;
        let mut scale = 0u32;
        while exp >= 19 {
            let (nq, r) = q.div_rem_u64(10_000_000_000_000_000_000);
            rem = rem.add(Self::from_u128(u128::from(r)).mul_pow10(scale));
            q = nq;
            scale += 19;
            exp -= 19;
        }
        if exp > 0 {
            let d = pow10_u128(exp) as u64;
            let (nq, r) = q.div_rem_u64(d);
            rem = rem.add(Self::from_u128(u128::from(r)).mul_pow10(scale));
            q = nq;
        }
        (q, rem)
    }

    /// Exact binary long division of `U256` by `u128`.
    fn div_rem_u128(self, divisor: u128) -> (Self, u128) {
        if let Some(small) = self.to_u128() {
            return (Self::from_u128(small / divisor), small % divisor);
        }
        let mut quot = Self::ZERO;
        let mut rem = Self::ZERO;
        let div256 = Self::from_u128(divisor);
        for bit in (0..256).rev() {
            // rem = (rem << 1) | bit_of(self)
            rem = rem.shl1();
            let limb = bit / 64;
            let b = (self.0[limb] >> (bit % 64)) & 1;
            rem.0[0] |= b;
            if rem >= div256 {
                rem = rem.sub(div256);
                quot.0[limb] |= 1u64 << (bit % 64);
            }
        }
        (quot, rem.to_u128().unwrap_or(0))
    }

    fn shl1(self) -> Self {
        Self([
            self.0[0] << 1,
            (self.0[1] << 1) | (self.0[0] >> 63),
            (self.0[2] << 1) | (self.0[1] >> 63),
            (self.0[3] << 1) | (self.0[2] >> 63),
        ])
    }

    fn decimal_digits(self) -> u32 {
        if self.is_zero() {
            return 1;
        }
        let mut cur = self;
        let mut count = 0u32;
        while !cur.is_zero() {
            let (q, _) = cur.div_rem_u64(10_000_000_000_000_000_000);
            if q.is_zero() {
                count += decimal_digits_u128(cur.to_u128().unwrap_or(0));
                break;
            }
            count += 19;
            cur = q;
        }
        count
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            let c = self.0[i].cmp(&other.0[i]);
            if c != Ordering::Equal {
                return c;
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn shift_u128_to_u256(val: u128, left_shift: u32, trim_right: u32) -> (U256, bool) {
    if left_shift >= trim_right {
        (
            U256::from_u128(val).mul_pow10(left_shift - trim_right),
            false,
        )
    } else {
        let drop = trim_right - left_shift;
        let (q, r) = U256::from_u128(val).div_rem_pow10(drop);
        (q, !r.is_zero())
    }
}

fn from_u256_rounded(
    neg: bool,
    mut mag: U256,
    mut exp: i32,
    kind: DecFloatKind,
) -> Result<DecFloat, ValueError> {
    if mag.is_zero() {
        return Ok(DecFloat::zero(kind));
    }
    let digits = mag.decimal_digits();
    let max_d = kind.max_digits();
    if digits > max_d {
        let drop = digits - max_d;
        let (q, r) = mag.div_rem_pow10(drop);
        let half = U256::pow10(drop - 1).mul_u64(5);
        let round_up = match r.cmp(&half) {
            Ordering::Greater => true,
            Ordering::Less => false,
            Ordering::Equal => q.is_odd(),
        };
        mag = if round_up {
            q.add(U256::from_u128(1))
        } else {
            q
        };
        exp = exp
            .checked_add(drop as i32)
            .ok_or(ValueError::ArithmeticOverflow)?;
    }
    let small = mag.to_u128().ok_or(ValueError::ArithmeticOverflow)?;
    DecFloat::from_parts(neg, small, exp, kind)
}

#[inline]
const fn pow10_u128(exp: u32) -> u128 {
    10u128.pow(exp)
}

#[inline]
const fn decimal_digits_u128(mut v: u128) -> u32 {
    if v == 0 {
        return 1;
    }
    let mut n = 0;
    while v > 0 {
        v /= 10;
        n += 1;
    }
    n
}

fn round_div_pow10_half_even_u128(val: u128, drop: u32) -> u128 {
    if drop == 0 {
        return val;
    }
    if drop >= 39 {
        return 0;
    }
    let div = pow10_u128(drop);
    let q = val / div;
    let r = val % div;
    let half = div / 2;
    match r.cmp(&half) {
        Ordering::Greater => q + 1,
        Ordering::Less => q,
        Ordering::Equal => {
            if q % 2 == 1 {
                q + 1
            } else {
                q
            }
        }
    }
}

fn round_div_pow10_half_away_u128(val: u128, drop: u32) -> u128 {
    if drop == 0 {
        return val;
    }
    if drop >= 39 {
        return 0;
    }
    let div = pow10_u128(drop);
    let q = val / div;
    let r = val % div;
    if r >= div / 2 { q + 1 } else { q }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_decimal_addition_avoids_binary_float_drift() {
        let a = DecFloat::parse_str("0.1", DecFloatKind::DecFloat34).unwrap();
        let b = DecFloat::parse_str("0.2", DecFloatKind::DecFloat34).unwrap();
        let c = DecFloat::parse_str("0.3", DecFloatKind::DecFloat34).unwrap();
        let sum = a.checked_add(b).unwrap();
        assert_eq!(sum, c);
        assert_eq!(sum.to_string(), "0.3");
    }

    #[test]
    fn decfloat34_preserves_34_significant_digits_and_half_even_rounding() {
        // 34-digit precision far exceeds IEEE-754 f64 (15-17 digits)
        let big = DecFloat::parse_str(
            "1000000000000000000000000000000000",
            DecFloatKind::DecFloat34,
        )
        .unwrap();
        let one = DecFloat::parse_str("1", DecFloatKind::DecFloat34).unwrap();
        let sum = big.checked_add(one).unwrap();
        assert_eq!(sum.to_string(), "1000000000000000000000000000000001");

        // Half-even (banker's) rounding at 16-digit boundary on DECFLOAT16
        let even_tie = DecFloat::parse_str("12345678901234525", DecFloatKind::DecFloat16).unwrap();
        assert_eq!(even_tie.to_string(), "1.234567890123452E+16");
        let odd_tie = DecFloat::parse_str("12345678901234535", DecFloatKind::DecFloat16).unwrap();
        assert_eq!(odd_tie.to_string(), "1.234567890123454E+16");
    }

    #[test]
    fn decfloat_mul_div_and_exponent_bounds() {
        let one = DecFloat::parse_str("1", DecFloatKind::DecFloat16).unwrap();
        let three = DecFloat::parse_str("3", DecFloatKind::DecFloat16).unwrap();
        assert_eq!(
            one.checked_div(three).unwrap().to_string(),
            "0.3333333333333333"
        );

        let one34 = DecFloat::parse_str("1", DecFloatKind::DecFloat34).unwrap();
        let three34 = DecFloat::parse_str("3", DecFloatKind::DecFloat34).unwrap();
        assert_eq!(
            one34.checked_div(three34).unwrap().to_string(),
            "0.3333333333333333333333333333333333"
        );

        // Large 34-digit multiplication
        let x = DecFloat::parse_str("12345678901234567890", DecFloatKind::DecFloat34).unwrap();
        let y = DecFloat::parse_str("98765432109876543210", DecFloatKind::DecFloat34).unwrap();
        let p = x.checked_mul(y).unwrap();
        assert_eq!(p.to_string(), "1.219326311370217952237463801111264E+39");

        // Exponent overflow
        assert!(DecFloat::parse_str("1E+385", DecFloatKind::DecFloat16).is_err());
        assert!(DecFloat::parse_str("1E+384", DecFloatKind::DecFloat16).is_ok());
        assert!(DecFloat::parse_str("1E+6145", DecFloatKind::DecFloat34).is_err());
        assert!(DecFloat::parse_str("1E+6144", DecFloatKind::DecFloat34).is_ok());
    }

    #[test]
    fn decfloat_normalizes_negative_zero_and_rejects_nan_infinity() {
        let neg_zero_f = DecFloat::from_f64(-0.0, DecFloatKind::DecFloat34).unwrap();
        assert_eq!(neg_zero_f.coeff, 0);
        assert_eq!(neg_zero_f.exp, 0);
        assert_eq!(neg_zero_f.to_string(), "0");

        let neg_zero_s = DecFloat::parse_str("-0.000", DecFloatKind::DecFloat16).unwrap();
        assert_eq!(neg_zero_s.coeff, 0);
        assert_eq!(neg_zero_s.exp, 0);
        assert_eq!(neg_zero_s.neg().to_string(), "0");

        // IEEE NaN & Infinity raise ArithmeticOverflow per ABAP decfloat semantics
        assert_eq!(
            DecFloat::from_f64(f64::NAN, DecFloatKind::DecFloat34),
            Err(ValueError::ArithmeticOverflow)
        );
        assert_eq!(
            DecFloat::from_f64(f64::INFINITY, DecFloatKind::DecFloat16),
            Err(ValueError::ArithmeticOverflow)
        );
        assert_eq!(
            DecFloat::from_f64(f64::NEG_INFINITY, DecFloatKind::DecFloat34),
            Err(ValueError::ArithmeticOverflow)
        );
        assert_eq!(
            DecFloat::parse_str("NaN", DecFloatKind::DecFloat34),
            Err(ValueError::ArithmeticOverflow)
        );
        assert_eq!(
            DecFloat::parse_str("-Infinity", DecFloatKind::DecFloat16),
            Err(ValueError::ArithmeticOverflow)
        );
        assert_eq!(
            DecFloat::parse_str("+Inf", DecFloatKind::DecFloat34),
            Err(ValueError::ArithmeticOverflow)
        );
    }
}
