//! Reads number, date and IP values in conditions. Used by both the solver and the evaluator.

use crate::policy::{Cmp, Cond, Kind, Piece, Res, pieces};
use std::net::IpAddr;

/// Checked while reading the policy, so nothing goes quietly wrong later.
pub fn check(c: &Cond) -> Res<()> {
    let bad = |v: &str| Err(format!("{}: cannot read the value {v}", c.key));
    for v in &c.values {
        let ok = match c.op.kind {
            Kind::Num(_) => v.parse::<f64>().is_ok_and(f64::is_finite),
            Kind::Date(_) => date(v).is_some(),
            Kind::Ip => cidr(v).is_some(),
            Kind::Bool | Kind::Null => {
                v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("false")
            }
            // ARNs are compared field by field, six fields. The docs do not say what shorter patterns do.
            Kind::Arn => {
                let colons = pieces(v, c.vars).iter().filter(|p| **p == Piece::Char(':')).count();
                v == "*" || colons >= 5
            }
            Kind::Str { .. } => true,
        };
        if !ok {
            return bad(v);
        }
    }
    if c.op.kind == Kind::Null && c.values.len() != 1 {
        return Err(format!("{}: a Null condition takes one value", c.key));
    }
    Ok(())
}

pub fn compare(cmp: Cmp, value: f64, bound: f64) -> bool {
    match cmp {
        Cmp::Eq => value == bound,
        Cmp::Lt => value < bound,
        Cmp::Le => value <= bound,
        Cmp::Gt => value > bound,
        Cmp::Ge => value >= bound,
    }
}

/// ISO 8601 (`2026-12-29`, `2026-12-29T01:02:03Z`) or epoch seconds → epoch seconds
pub fn date(s: &str) -> Option<f64> {
    if let Ok(n) = s.parse::<f64>() {
        return n.is_finite().then_some(n);
    }
    let (day, time) = s.split_once('T').unwrap_or((s, "00:00:00Z"));
    let mut d = day.split('-').map(|x| x.parse::<i64>().ok());
    let (y, m, dd) = (d.next()??, d.next()??, d.next()??);
    if d.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&dd) {
        return None;
    }
    let time = time.strip_suffix('Z')?;
    let mut t = time.split(':').map(|x| x.parse::<f64>().ok());
    let (h, mi, sec) = (t.next()??, t.next()??, t.next().unwrap_or(Some(0.0))?);
    if t.next().is_some() {
        return None;
    }
    // Gregorian date → days since 1970-01-01
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + dd - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    Some(days as f64 * 86_400.0 + h * 3600.0 + mi * 60.0 + sec)
}

/// (is it IPv6, first address, last address)
pub fn cidr(s: &str) -> Option<(bool, u128, u128)> {
    let (addr, len) = match s.split_once('/') {
        Some((a, l)) => (a, Some(l.parse::<u32>().ok()?)),
        None => (s, None),
    };
    let (v6, n, width) = match addr.parse::<IpAddr>().ok()? {
        IpAddr::V4(a) => (false, u32::from(a) as u128, 32),
        IpAddr::V6(a) => (true, u128::from(a), 128),
    };
    let host = width - len.unwrap_or(width).min(width);
    if len.is_some_and(|l| l > width) {
        return None;
    }
    let mask = if host == 128 { u128::MAX } else { (1u128 << host) - 1 };
    Some((v6, n & !mask, n | mask))
}

/// Private IPv4 ranges (RFC 1918): first and last address
pub const PRIVATE: [(u128, u128); 3] =
    [(0x0A00_0000, 0x0AFF_FFFF), (0xAC10_0000, 0xAC1F_FFFF), (0xC0A8_0000, 0xC0A8_FFFF)];

pub fn ip_text(v6: bool, n: u128) -> String {
    if v6 {
        std::net::Ipv6Addr::from(n).to_string()
    } else {
        std::net::Ipv4Addr::from(n as u32).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_ranges() {
        assert_eq!(date("1970-01-02"), Some(86_400.0));
        assert_eq!(date("2026-12-29T00:00:00Z"), Some(1_798_502_400.0));
        assert_eq!(date("2024-02-29T12:30:01Z"), Some(1_709_209_801.0));
        assert_eq!(date("today"), None);
        assert_eq!(cidr("10.0.0.7/8"), Some((false, 10 << 24, (11 << 24) - 1)));
        assert_eq!(cidr("::/0"), Some((true, 0, u128::MAX)));
        assert_eq!(cidr("10.0.0.0/33"), None);
    }
}
