//! Reading Apple's records one field at a time, so one bad value costs one field and never a page.
//!
//! A value of the wrong type, or a date nobody can parse, is left in the record's `extra` map under its own key (so it
//! is neither lost nor changed when the record is written back) and the typed field stays `None`. The names of the
//! fields that degraded are reported; their values never are.

use serde_json::{Map, Value};
use time::{Date, Month, OffsetDateTime, Time, UtcOffset};

/// Reads a timestamp the way Apple writes it and the ways a proxy or a later protocol version might.
///
/// Apple's documentation says only "ISO 8601" (see `APPLE-API.md`), and the examples seen in the field look like
/// `2014-08-14T21:31:00Z`. Accepted: RFC 3339 with or without fractional seconds and with `Z` or a `+hh:mm` offset; the
/// same with a space for the `T`, a comma for the decimal point, an offset written `+hhmm` or `+hh`, no seconds, the
/// basic format (`20140814T213100Z`), and a bare date. A time with no offset is UTC.
pub(crate) fn parse_date(input: &str) -> Option<OffsetDateTime> {
    let s = input.trim();
    if s.is_empty() || s.len() > 64 || !s.is_ascii() {
        return None;
    }
    let mut p = Cursor { b: s.as_bytes(), i: 0 };
    let year = p.digits(4)?;
    let extended = p.eat(b'-');
    let month = p.digits(2)?;
    if extended && !p.eat(b'-') {
        return None;
    }
    let day = p.digits(2)?;
    let date = Date::from_calendar_date(i32::try_from(year).ok()?, Month::try_from(u8::try_from(month).ok()?).ok()?, u8::try_from(day).ok()?).ok()?;
    if p.done() {
        return Some(date.midnight().assume_utc());
    }
    if !(p.eat(b'T') || p.eat(b't') || p.eat(b' ')) {
        return None;
    }
    let hour = p.digits(2)?;
    let colon = p.eat(b':');
    let minute = p.digits(2)?;
    let mut second = 0;
    if colon {
        if p.eat(b':') {
            second = p.digits(2)?;
        }
    } else if p.peek_digit() {
        second = p.digits(2)?;
    }
    let mut nano = 0u32;
    if p.eat(b'.') || p.eat(b',') {
        let start = p.i;
        while p.peek_digit() {
            p.i += 1;
        }
        if p.i == start {
            return None;
        }
        let mut frac = s[start..p.i].chars().take(9).collect::<String>();
        while frac.len() < 9 {
            frac.push('0');
        }
        nano = frac.parse().ok()?;
    }
    let time = Time::from_hms_nano(u8::try_from(hour).ok()?, u8::try_from(minute).ok()?, u8::try_from(second).ok()?, nano).ok()?;
    let offset = if p.done() || p.eat(b'Z') || p.eat(b'z') {
        UtcOffset::UTC
    } else {
        let sign = if p.eat(b'+') {
            1i8
        } else if p.eat(b'-') {
            -1
        } else {
            return None;
        };
        let oh = i8::try_from(p.digits(2)?).ok()?;
        let om = if p.eat(b':') || p.peek_digit() { i8::try_from(p.digits(2)?).ok()? } else { 0 };
        if oh > 23 || om > 59 {
            return None;
        }
        UtcOffset::from_hms(sign * oh, sign * om, 0).ok()?
    };
    if !p.done() {
        return None;
    }
    Some(date.with_time(time).assume_offset(offset))
}

struct Cursor<'a> {
    b: &'a [u8],
    i: usize,
}

impl Cursor<'_> {
    fn done(&self) -> bool {
        self.i >= self.b.len()
    }
    fn eat(&mut self, c: u8) -> bool {
        if self.b.get(self.i) == Some(&c) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn peek_digit(&self) -> bool {
        self.b.get(self.i).is_some_and(u8::is_ascii_digit)
    }
    fn digits(&mut self, n: usize) -> Option<u32> {
        let chunk = self.b.get(self.i..self.i + n)?;
        if !chunk.iter().all(u8::is_ascii_digit) {
            return None;
        }
        self.i += n;
        Some(chunk.iter().fold(0, |acc, d| acc * 10 + u32::from(d - b'0')))
    }
}

/// A JSON object being taken apart. What is taken is removed; what is left becomes the record's `extra`.
pub(crate) struct Fields {
    map: Map<String, Value>,
    degraded: Vec<&'static str>,
}

impl Fields {
    pub(crate) fn new(map: Map<String, Value>) -> Self {
        Self { map, degraded: Vec::new() }
    }

    /// Takes `key` when `convert` accepts it. `null` counts as absent. Anything else stays in the map and is reported.
    fn take<T>(&mut self, key: &'static str, convert: impl FnOnce(&Value) -> Option<T>) -> Option<T> {
        match self.map.get(key) {
            None => None,
            Some(Value::Null) => {
                self.map.remove(key);
                None
            }
            Some(v) => match convert(v) {
                Some(t) => {
                    self.map.remove(key);
                    Some(t)
                }
                None => {
                    self.degraded.push(key);
                    None
                }
            },
        }
    }

    /// A string. A number is accepted as its decimal text (an asset tag of `1234` is still `1234`).
    pub(crate) fn string(&mut self, key: &'static str) -> Option<String> {
        self.take(key, |v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
    }

    pub(crate) fn boolean(&mut self, key: &'static str) -> Option<bool> {
        self.take(key, |v| match v {
            Value::Bool(b) => Some(*b),
            Value::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
            Value::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
            _ => None,
        })
    }

    pub(crate) fn uint(&mut self, key: &'static str) -> Option<u64> {
        self.take(key, |v| match v {
            Value::Number(n) => n.as_u64(),
            Value::String(s) => s.trim().parse().ok(),
            _ => None,
        })
    }

    pub(crate) fn date(&mut self, key: &'static str) -> Option<OffsetDateTime> {
        self.take(key, |v| v.as_str().and_then(parse_date))
    }

    /// A string-valued open enum.
    pub(crate) fn text_enum<T: From<String>>(&mut self, key: &'static str) -> Option<T> {
        self.take(key, |v| v.as_str().map(|s| T::from(s.to_owned())))
    }

    /// An array of strings. One element of another type degrades the whole field: half a certificate list is worse than
    /// none.
    pub(crate) fn strings(&mut self, key: &'static str) -> Vec<String> {
        self.take(key, |v| v.as_array()?.iter().map(|e| e.as_str().map(str::to_owned)).collect()).unwrap_or_default()
    }

    /// A nested object, handed over whole.
    pub(crate) fn object(&mut self, key: &'static str) -> Option<Map<String, Value>> {
        self.take(key, |v| v.as_object().cloned())
    }

    /// An array of objects, each handed over whole. An element that is not an object degrades the field.
    pub(crate) fn objects(&mut self, key: &'static str) -> Vec<Map<String, Value>> {
        self.take(key, |v| v.as_array()?.iter().map(|e| e.as_object().cloned()).collect()).unwrap_or_default()
    }

    /// Takes a value whole, whatever its type.
    pub(crate) fn raw(&mut self, key: &'static str) -> Option<Value> {
        self.map.remove(key)
    }

    /// What was not taken, and the names of the fields that were refused.
    pub(crate) fn finish(self) -> (Map<String, Value>, Vec<&'static str>) {
        (self.map, self.degraded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dates_in_every_form_that_matters() {
        let utc = |y, mo, d, h, mi, s| {
            OffsetDateTime::new_utc(Date::from_calendar_date(y, Month::try_from(mo).unwrap(), d).unwrap(), Time::from_hms(h, mi, s).unwrap())
        };
        // Apple's own shape.
        assert_eq!(parse_date("2014-08-14T21:31:00Z"), Some(utc(2014, 8, 14, 21, 31, 0)));
        // RFC 3339 with fractions and offsets.
        assert_eq!(parse_date("2026-01-02T03:04:05.250Z").unwrap().millisecond(), 250);
        assert_eq!(parse_date("2026-01-02T03:04:05.123456789123Z").unwrap().nanosecond(), 123_456_789);
        assert_eq!(parse_date("2026-01-02T05:04:05+02:00"), Some(utc(2026, 1, 2, 3, 4, 5)));
        assert_eq!(parse_date("2026-01-02T05:04:05+0200"), Some(utc(2026, 1, 2, 3, 4, 5)));
        assert_eq!(parse_date("2026-01-01T22:04:05-05"), Some(utc(2026, 1, 2, 3, 4, 5)));
        assert_eq!(parse_date("2026-01-02T03:04:05-05:30"), Some(utc(2026, 1, 2, 8, 34, 5)));
        // No offset is UTC; lowercase and spaces are tolerated; so are no seconds, the basic format and a bare date.
        assert_eq!(parse_date("2026-01-02T03:04:05"), Some(utc(2026, 1, 2, 3, 4, 5)));
        assert_eq!(parse_date("2026-01-02 03:04:05z"), Some(utc(2026, 1, 2, 3, 4, 5)));
        assert_eq!(parse_date("2026-01-02t03:04Z"), Some(utc(2026, 1, 2, 3, 4, 0)));
        assert_eq!(parse_date("20260102T030405Z"), Some(utc(2026, 1, 2, 3, 4, 5)));
        assert_eq!(parse_date("2026-01-02"), Some(utc(2026, 1, 2, 0, 0, 0)));
        assert_eq!(parse_date("  2026-01-02T03:04:05,5Z  ").unwrap().millisecond(), 500);
    }

    #[test]
    fn dates_that_are_not_dates() {
        for bad in ["", "yesterday", "2026-13-01T00:00:00Z", "2026-02-30T00:00:00Z", "2026-01-02T25:00:00Z", "2026-01-02T03:04:05.Z", "2026-01-02T03:04:05+25:00", "2026-01-02T03:04:05Zjunk", "2026-1-2", "1735689600", "2026-01-02T03:04:05\u{a0}Z", "2026-01-02T03:04:60Z"] {
            assert_eq!(parse_date(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_refused_field_stays_in_the_map() {
        let mut f = Fields::new(json!({"a": "x", "b": 5, "c": "nope", "d": null, "e": [1, "2"], "f": "yes", "g": ["a", "b"]}).as_object().unwrap().clone());
        assert_eq!(f.string("a").as_deref(), Some("x"));
        assert_eq!(f.string("b").as_deref(), Some("5"));
        assert_eq!(f.date("c"), None);
        assert_eq!(f.string("d"), None);
        assert_eq!(f.strings("e"), Vec::<String>::new());
        assert_eq!(f.boolean("f"), None);
        assert_eq!(f.strings("g"), ["a", "b"]);
        let (rest, degraded) = f.finish();
        assert_eq!(degraded, ["c", "e", "f"]);
        assert_eq!(Value::Object(rest), json!({"c": "nope", "e": [1, "2"], "f": "yes"}));
    }
}
