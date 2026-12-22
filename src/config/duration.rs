use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::de::{self, Deserializer, Visitor};

pub(super) fn serialize_duration<S>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let secs = duration.as_secs();
    let s = format!("{}s", secs);
    serializer.serialize_str(&s)
}

pub(super) fn deserialize_duration<'de, D>(deserializer: D) -> Result<Duration, D::Error>
where
    D: Deserializer<'de>,
{
    struct DurationVisitor;

    impl<'de> Visitor<'de> for DurationVisitor {
        type Value = Duration;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an integer number of seconds or a duration string like 10s")
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(Duration::from_secs(value))
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            if value < 0 {
                return Err(E::custom("duration must be positive"));
            }
            Ok(Duration::from_secs(value as u64))
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            parse_duration(value).map_err(E::custom)
        }

        fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            self.visit_str(&value)
        }
    }

    deserializer.deserialize_any(DurationVisitor)
}

pub fn parse_duration(value: &str) -> Result<Duration> {
    if value.is_empty() {
        bail!("duration is empty");
    }
    if let Ok(seconds) = u64::from_str(value) {
        return Ok(Duration::from_secs(seconds));
    }
    let split = value
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| anyhow!("invalid duration {}", value))?;
    let amount = value[..split]
        .parse::<u64>()
        .with_context(|| format!("invalid duration number {}", value))?;
    let unit = &value[split..];
    let seconds = match unit {
        "s" => Some(amount),
        "m" => amount.checked_mul(60),
        "h" => amount.checked_mul(60 * 60),
        "d" => amount.checked_mul(60 * 60 * 24),
        _ => bail!("invalid duration unit {}", unit),
    }
    .ok_or_else(|| anyhow!("duration overflow: {}", value))?;
    Ok(Duration::from_secs(seconds))
}

// ---------------------------------------------------------------------------
// Option<Duration> serde helpers
// ---------------------------------------------------------------------------

pub(super) fn serialize_optional_duration<S>(
    duration: &Option<Duration>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match duration {
        Some(d) => serialize_duration(d, serializer),
        None => serializer.serialize_none(),
    }
}

pub(super) fn deserialize_optional_duration<'de, D>(
    deserializer: D,
) -> Result<Option<Duration>, D::Error>
where
    D: Deserializer<'de>,
{
    struct OptionDurationInnerVisitor;

    impl<'de> Visitor<'de> for OptionDurationInnerVisitor {
        type Value = Option<Duration>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter
                .write_str("a duration string like 10s, an integer number of seconds, or empty")
        }

        fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(Some(Duration::from_secs(value)))
        }

        fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            if value < 0 {
                return Err(E::custom("duration must be positive"));
            }
            Ok(Some(Duration::from_secs(value as u64)))
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            if value.is_empty() {
                return Ok(None);
            }
            parse_duration(value).map(Some).map_err(E::custom)
        }

        fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            self.visit_str(&value)
        }
    }

    struct OptionDurationVisitor;

    impl<'de> Visitor<'de> for OptionDurationVisitor {
        type Value = Option<Duration>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str(
                "a duration string like 10s, an integer number of seconds, or null/absent",
            )
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(None)
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(None)
        }

        fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: Deserializer<'de>,
        {
            deserializer.deserialize_any(OptionDurationInnerVisitor)
        }
    }

    deserializer.deserialize_option(OptionDurationVisitor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Default, Deserialize, Serialize)]
    #[serde(default)]
    struct OptionalDurationHolder {
        #[serde(
            deserialize_with = "deserialize_optional_duration",
            serialize_with = "serialize_optional_duration"
        )]
        inactivity_timeout: Option<Duration>,
    }

    #[test]
    fn parse_duration_rejects_overflow() {
        assert!(parse_duration("18446744073709551615m").is_err());
        assert!(parse_duration("999999999999999999d").is_err());
        assert!(parse_duration("365d").is_ok());
    }

    #[test]
    fn optional_duration_accepts_toml_integer_and_string() {
        let int_parsed: OptionalDurationHolder =
            toml::from_str("inactivity_timeout = 300\n").unwrap();
        assert_eq!(
            int_parsed.inactivity_timeout,
            Some(Duration::from_secs(300))
        );

        let str_parsed: OptionalDurationHolder =
            toml::from_str("inactivity_timeout = \"5m\"\n").unwrap();
        assert_eq!(
            str_parsed.inactivity_timeout,
            Some(Duration::from_secs(300))
        );

        let empty_parsed: OptionalDurationHolder =
            toml::from_str("inactivity_timeout = \"\"\n").unwrap();
        assert_eq!(empty_parsed.inactivity_timeout, None);

        let absent_parsed: OptionalDurationHolder = toml::from_str("").unwrap();
        assert_eq!(absent_parsed.inactivity_timeout, None);

        let neg_result: Result<OptionalDurationHolder, _> =
            toml::from_str("inactivity_timeout = -5\n");
        assert!(neg_result.is_err());
    }
}
