//! GPUI CE keeps a wall clock for its scheduler and stamps accessibility
//! reports with it. This is all it needs, backed by the maintained `jiff`.

#![forbid(unsafe_code)]

use jiff::Timestamp;
use std::{marker::PhantomData, ops::AddAssign, time::Duration};

#[derive(Clone, Copy, Debug)]
pub struct Utc;
#[derive(Clone, Copy, Debug)]
pub struct Local;
#[derive(Clone, Copy, Debug)]
pub struct FixedOffset;

#[derive(Clone, Copy, Debug)]
pub struct DateTime<Tz>(Timestamp, PhantomData<Tz>);

pub enum SecondsFormat {
    Millis,
}

impl Utc {
    #[must_use]
    pub fn now() -> DateTime<Self> {
        DateTime(Timestamp::now(), PhantomData)
    }
}

impl Local {
    #[must_use]
    pub fn now() -> DateTime<Self> {
        DateTime(Timestamp::now(), PhantomData)
    }
}

impl DateTime<FixedOffset> {
    pub fn parse_from_rfc3339(text: &str) -> Result<Self, jiff::Error> {
        text.parse().map(|at| Self(at, PhantomData))
    }
}

impl<Tz> DateTime<Tz> {
    #[must_use]
    pub fn to_utc(&self) -> DateTime<Utc> {
        DateTime(self.0, PhantomData)
    }

    /// Always UTC, which RFC 3339 readers treat as the same instant.
    #[must_use]
    pub fn to_rfc3339_opts(&self, _: SecondsFormat, _: bool) -> String {
        format!("{:.3}", self.0)
    }
}

impl<Tz> AddAssign<Duration> for DateTime<Tz> {
    fn add_assign(&mut self, time: Duration) {
        self.0 += time;
    }
}

#[cfg(test)]
mod tests {
    use super::{DateTime, SecondsFormat};
    use std::time::Duration;

    #[test]
    fn times_parse_advance_and_print() {
        let mut at = DateTime::parse_from_rfc3339("2025-07-01T23:59:58-00:00")
            .unwrap()
            .to_utc();
        at += Duration::from_millis(2500);
        assert_eq!(
            at.to_rfc3339_opts(SecondsFormat::Millis, false),
            "2025-07-02T00:00:00.500Z"
        );
    }
}
