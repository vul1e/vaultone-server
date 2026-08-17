//! RBAC roles for organization members.
//!
//! Role hierarchy: owner > admin > editor > viewer.
//! - owner: everything, including deleting the org and promoting/demoting.
//! - admin: manage members, read everything, write items.
//! - editor: read + write items.
//! - viewer: read-only.

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Owner,
    Admin,
    Editor,
    Viewer,
}

impl Role {
    pub fn can_manage_members(self) -> bool {
        matches!(self, Role::Owner | Role::Admin)
    }
    pub fn can_write_items(self) -> bool {
        !matches!(self, Role::Viewer)
    }
    #[allow(dead_code)]
    pub fn can_manage_org(self) -> bool {
        matches!(self, Role::Owner)
    }
    #[allow(dead_code)]
    pub fn rank(self) -> u8 {
        match self {
            Role::Owner => 4,
            Role::Admin => 3,
            Role::Editor => 2,
            Role::Viewer => 1,
        }
    }
    pub fn parse(s: &str) -> Option<Role> {
        match s {
            "owner" => Some(Role::Owner),
            "admin" => Some(Role::Admin),
            "editor" => Some(Role::Editor),
            "viewer" => Some(Role::Viewer),
            _ => None,
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}",
            serde_json::to_value(*self)
                .unwrap()
                .as_str()
                .unwrap_or("viewer")
        )
    }
}
