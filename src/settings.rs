//! Organization settings + password policy.
//!
//! Stored as JSON in `orgs.settings` and exposed so the client can show a
//! live strength meter and block non-compliant passwords before encryption.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswordPolicy {
    pub min_length: usize,
    pub require_upper: bool,
    pub require_lower: bool,
    pub require_digit: bool,
    pub require_symbol: bool,
    /// Minimum estimated strength (0..=4), 0=very weak..4=excellent.
    pub min_strength: u8,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            min_length: 12,
            require_upper: true,
            require_lower: true,
            require_digit: true,
            require_symbol: false,
            min_strength: 1,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct OrgSettings {
    pub password_policy: PasswordPolicy,
    /// Seconds of inactivity after which the web vault auto-locks (0 = never).
    pub auto_lock_seconds: u64,
    /// Whether members must have 2FA configured in their account (enforced
    /// by clients; server records it for policy reporting).
    pub require_2fa: bool,
    /// Max password history retained client-side per item (0 = off).
    pub password_history: usize,
    /// Block known-breached passwords on save (client-side HIBP check).
    pub block_breached: bool,
}

impl Default for OrgSettings {
    fn default() -> Self {
        Self {
            password_policy: PasswordPolicy::default(),
            auto_lock_seconds: 300,
            require_2fa: false,
            password_history: 5,
            block_breached: true,
        }
    }
}
