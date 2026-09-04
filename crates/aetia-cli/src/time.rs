use aetia_model::Timestamp;

const NANOS_PER_SEC: i64 = 1_000_000_000;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TimeParseError {
    #[error("could not parse {0:?} as RFC 3339 (UTC, ending in Z) or as an integer of nanoseconds since the Unix epoch")]
    Malformed(String),
    #[error("{0:?} is outside the representable range")]
    OutOfRange(String),
}

/// Days since 1970-01-01 for a civil date. Howard Hinnant's algorithm, valid
/// across the proleptic Gregorian calendar.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The inverse of `days_from_civil`.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Split into whole seconds and a non-negative nanosecond remainder, so
/// instants before the epoch format correctly rather than showing a negative
/// fraction.
fn split(ts: Timestamp) -> (i64, i64) {
    let mut secs = ts.0 / NANOS_PER_SEC;
    let mut nanos = ts.0 % NANOS_PER_SEC;
    if nanos < 0 {
        secs -= 1;
        nanos += NANOS_PER_SEC;
    }
    (secs, nanos)
}

pub fn format_rfc3339(ts: Timestamp) -> String {
    let (secs, nanos) = split(ts);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{nanos:09}Z",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

/// `HH:MM:SS.mmm` — the compact form used inside the tree rendering, where the
/// date is already established by the header line.
pub fn format_time_of_day(ts: Timestamp) -> String {
    let (secs, nanos) = split(ts);
    let sod = secs.rem_euclid(86_400);
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60,
        nanos / 1_000_000
    )
}

pub fn parse_time(s: &str) -> Result<Timestamp, TimeParseError> {
    let malformed = || TimeParseError::Malformed(s.to_string());

    if let Ok(nanos) = s.parse::<i64>() {
        return Ok(Timestamp(nanos));
    }

    // Strictly `YYYY-MM-DDTHH:MM:SS[.fraction]Z`. Offsets other than Z are
    // rejected rather than silently treated as UTC.
    let body = s.strip_suffix('Z').ok_or_else(malformed)?;
    let (date, rest) = body.split_once('T').ok_or_else(malformed)?;
    let (clock, frac) = match rest.split_once('.') {
        Some((c, f)) => (c, f),
        None => (rest, ""),
    };

    let mut date_parts = date.split('-');
    let y: i64 = date_parts
        .next()
        .ok_or_else(malformed)?
        .parse()
        .map_err(|_| malformed())?;
    let m: i64 = date_parts
        .next()
        .ok_or_else(malformed)?
        .parse()
        .map_err(|_| malformed())?;
    let d: i64 = date_parts
        .next()
        .ok_or_else(malformed)?
        .parse()
        .map_err(|_| malformed())?;
    if date_parts.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err(malformed());
    }

    let mut clock_parts = clock.split(':');
    let hh: i64 = clock_parts
        .next()
        .ok_or_else(malformed)?
        .parse()
        .map_err(|_| malformed())?;
    let mm: i64 = clock_parts
        .next()
        .ok_or_else(malformed)?
        .parse()
        .map_err(|_| malformed())?;
    let ss: i64 = clock_parts
        .next()
        .ok_or_else(malformed)?
        .parse()
        .map_err(|_| malformed())?;
    if clock_parts.next().is_some() || hh > 23 || mm > 59 || ss > 60 {
        return Err(malformed());
    }

    if !frac.is_empty() && (frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit())) {
        return Err(malformed());
    }
    let mut nanos: i64 = if frac.is_empty() {
        0
    } else {
        frac.parse().map_err(|_| malformed())?
    };
    for _ in frac.len()..9 {
        nanos *= 10;
    }

    let secs = days_from_civil(y, m, d) * 86_400 + hh * 3600 + mm * 60 + ss;
    secs.checked_mul(NANOS_PER_SEC)
        .and_then(|n| n.checked_add(nanos))
        .map(Timestamp)
        .ok_or_else(|| TimeParseError::OutOfRange(s.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aetia_model::Timestamp;

    #[test]
    fn the_epoch_formats_as_the_epoch() {
        assert_eq!(
            format_rfc3339(Timestamp(0)),
            "1970-01-01T00:00:00.000000000Z"
        );
    }

    #[test]
    fn a_known_instant_formats_correctly() {
        // 2018-04-06T11:32:18.442Z, the instant in the spec's worked example.
        let ts = Timestamp(1_523_014_338_442_000_000);
        assert_eq!(format_rfc3339(ts), "2018-04-06T11:32:18.442000000Z");
        assert_eq!(format_time_of_day(ts), "11:32:18.442");
    }

    #[test]
    fn a_leap_day_formats_correctly() {
        // 2020-02-29T12:00:00Z
        let ts = Timestamp(1_582_977_600_000_000_000);
        assert_eq!(format_rfc3339(ts), "2020-02-29T12:00:00.000000000Z");
    }

    #[test]
    fn instants_before_the_epoch_format_correctly() {
        // 1969-12-31T23:59:59Z
        assert_eq!(
            format_rfc3339(Timestamp(-1_000_000_000)),
            "1969-12-31T23:59:59.000000000Z"
        );
    }

    #[test]
    fn a_sub_second_instant_before_the_epoch_formats_correctly() {
        // -500_000_000 ns is not a whole multiple of NANOS_PER_SEC, so this
        // exercises split()'s borrow-a-second branch: 1969-12-31T23:59:59.5Z.
        assert_eq!(
            format_rfc3339(Timestamp(-500_000_000)),
            "1969-12-31T23:59:59.500000000Z"
        );
    }

    #[test]
    fn formatting_round_trips_through_parsing() {
        for raw in [
            0i64,
            1_523_014_338_442_000_000,
            -1_000_000_000,
            -500_000_000,
            1_582_977_600_000_000_000,
        ] {
            let text = format_rfc3339(Timestamp(raw));
            assert_eq!(parse_time(&text).unwrap(), Timestamp(raw), "{text}");
        }
    }

    #[test]
    fn a_bare_integer_parses_as_nanoseconds() {
        assert_eq!(parse_time("4000").unwrap(), Timestamp(4_000));
        assert_eq!(parse_time("-4000").unwrap(), Timestamp(-4_000));
    }

    #[test]
    fn fractional_seconds_are_optional_and_zero_padded() {
        assert_eq!(
            parse_time("2018-04-06T11:32:18Z").unwrap(),
            Timestamp(1_523_014_338_000_000_000)
        );
        assert_eq!(
            parse_time("2018-04-06T11:32:18.5Z").unwrap(),
            Timestamp(1_523_014_338_500_000_000)
        );
    }

    #[test]
    fn malformed_input_is_rejected_rather_than_guessed() {
        for bad in [
            "",
            "not a time",
            "2018-13-01T00:00:00Z",
            "2018-04-06 11:32:18Z",
            "2018-04-06T11:32:18+02:00",
        ] {
            assert!(parse_time(bad).is_err(), "{bad:?} must be rejected");
        }
    }
}
