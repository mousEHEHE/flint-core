//! Which hosts a coding agent may use through this app. It lives in the encrypted payload,
//! where the agent cannot write it, and stays on this device: never synced, never exported.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{VaultError, VaultManager};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentPermission {
    #[default]
    Off,
    /// The user answers a question for every call.
    Ask,
    Allow,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct AgentAccess {
    is_on: bool,
    /// Hosts that are not off.
    hosts: BTreeMap<Uuid, AgentPermission>,
}

impl VaultManager {
    pub fn is_agent_access_on(&self) -> bool {
        self.payload.agent_access.is_on
    }

    pub fn set_agent_access_on(&mut self, is_on: bool) -> Result<(), VaultError> {
        self.change_agent_access(|access| access.is_on = is_on)
    }

    /// Whoever edits a team host could point it elsewhere, so there it is never "allow".
    pub fn agent_permission(&self, host: Uuid) -> AgentPermission {
        let stored = self.payload.agent_access.hosts.get(&host);
        self.agent_limit(host, stored.copied().unwrap_or_default())
    }

    pub fn set_agent_permission(
        &mut self,
        host: Uuid,
        permission: AgentPermission,
    ) -> Result<(), VaultError> {
        self.change_agent_access(|access| {
            access.hosts.insert(host, permission);
        })
    }

    /// After a failed save the old rules stay: a "no" that is not stored would come back as
    /// a "yes" with the next start, and the user must see that.
    fn change_agent_access(
        &mut self,
        change: impl FnOnce(&mut AgentAccess),
    ) -> Result<(), VaultError> {
        let old = self.payload.agent_access.clone();
        change(&mut self.payload.agent_access);
        self.save().inspect_err(|_| self.payload.agent_access = old)
    }

    /// Runs before every save. A host that was in a team once stays at "ask" after it left, and
    /// one that was deleted comes back from the trash as "off".
    pub(super) fn tidy_agent_access(&mut self) {
        let mut hosts = std::mem::take(&mut self.payload.agent_access.hosts);
        hosts.retain(|id, permission| {
            *permission = self.agent_limit(*id, *permission);
            *permission != AgentPermission::Off
        });
        self.payload.agent_access.hosts = hosts;
    }

    fn agent_limit(&self, id: Uuid, permission: AgentPermission) -> AgentPermission {
        if !self.payload.entries.iter().any(|entry| entry.id == id) {
            return AgentPermission::Off;
        }
        match permission {
            AgentPermission::Allow if self.is_team_record(id) => AgentPermission::Ask,
            permission => permission,
        }
    }
}
