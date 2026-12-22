use std::fmt;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

/// TOTP-based multi-factor authentication settings, used by the Jumpserver
/// gateway and the keyboard-interactive auth flow to generate one-time codes.
#[derive(Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct MfaConfig {
    pub totp_secret_base32: String,
    pub digits: u32,
    pub period: u64,
    pub digest: String,
}

impl fmt::Debug for MfaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secret_display = if self.totp_secret_base32.is_empty() {
            ""
        } else {
            "<redacted>"
        };
        f.debug_struct("MfaConfig")
            .field("totp_secret_base32", &secret_display)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("digest", &self.digest)
            .finish()
    }
}

impl Default for MfaConfig {
    fn default() -> Self {
        Self {
            totp_secret_base32: String::new(),
            digits: 6,
            period: 30,
            digest: "sha1".to_string(),
        }
    }
}

impl MfaConfig {
    pub fn validate(&self) -> Result<()> {
        if self.period == 0 {
            bail!("mfa.period must be greater than 0");
        }
        if self.digits == 0 {
            bail!("mfa.digits must be greater than 0");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_totp_secret() {
        let cfg = MfaConfig {
            totp_secret_base32: "JBSWY3DPEHPK3PXP".to_string(),
            ..Default::default()
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("JBSWY3DPEHPK3PXP"));
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn validate_rejects_zero_period_and_digits() {
        assert!(MfaConfig::default().validate().is_ok());

        let bad_period = MfaConfig {
            period: 0,
            ..Default::default()
        };
        assert!(bad_period.validate().is_err());

        let bad_digits = MfaConfig {
            digits: 0,
            ..Default::default()
        };
        assert!(bad_digits.validate().is_err());
    }
}
