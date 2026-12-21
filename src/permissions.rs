//! Tool permission policy.
//!
//! Effective permission = your saved choice → session approvals → category default.
//! Read-only tools run freely inside the working directory; anything that writes,
//! deletes, runs commands, touches the network, or reaches outside the working
//! directory asks first.

use crate::tools::Category;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Perm {
    Ask,
    Allow,
    Deny,
}

impl Perm {
    pub fn name(self) -> &'static str {
        match self {
            Perm::Ask => "ask",
            Perm::Allow => "allow",
            Perm::Deny => "deny",
        }
    }
    pub fn parse(s: &str) -> Option<Perm> {
        match s {
            "ask" => Some(Perm::Ask),
            "allow" | "always" | "yes" => Some(Perm::Allow),
            "deny" | "never" | "no" => Some(Perm::Deny),
            _ => None,
        }
    }
}

pub fn default_for(cat: Category) -> Perm {
    match cat {
        Category::Read | Category::Compute | Category::System => Perm::Allow,
        Category::Write | Category::Delete | Category::Shell | Category::Network => Perm::Ask,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Run,
    Ask { outside_cwd: bool },
    Refuse,
}

#[derive(Default)]
pub struct Permissions {
    pub saved: BTreeMap<String, Perm>,
    session: HashSet<String>,
    /// Session-wide auto-approval of everything (`/yolo`).
    pub yolo: bool,
}

impl Permissions {
    pub fn new(saved: BTreeMap<String, Perm>) -> Self {
        Self {
            saved,
            ..Default::default()
        }
    }

    pub fn effective(&self, tool: &str, cat: Category) -> (Perm, &'static str) {
        if let Some(p) = self.saved.get(tool) {
            return (*p, "saved");
        }
        if self.session.contains(tool) {
            return (Perm::Allow, "session");
        }
        (default_for(cat), "default")
    }

    pub fn decide(&self, tool: &str, cat: Category, outside_cwd: bool) -> Decision {
        let (perm, source) = self.effective(tool, cat);
        if perm == Perm::Deny {
            return Decision::Refuse;
        }
        if self.yolo {
            return Decision::Run;
        }
        match perm {
            Perm::Allow if outside_cwd && source == "default" => Decision::Ask { outside_cwd },
            Perm::Allow => Decision::Run,
            _ => Decision::Ask { outside_cwd },
        }
    }

    pub fn allow_session(&mut self, tool: &str) {
        self.session.insert(tool.to_string());
    }

    pub fn set(&mut self, tool: &str, p: Perm) {
        self.saved.insert(tool.to_string(), p);
    }

    pub fn unset(&mut self, tool: &str) {
        self.saved.remove(tool);
        self.session.remove(tool);
    }

    pub fn reset(&mut self) {
        self.saved.clear();
        self.session.clear();
        self.yolo = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let p = Permissions::default();
        assert_eq!(p.decide("read_file", Category::Read, false), Decision::Run);
        assert_eq!(
            p.decide("read_file", Category::Read, true),
            Decision::Ask { outside_cwd: true }
        );
        assert_eq!(
            p.decide("execute_shell", Category::Shell, false),
            Decision::Ask { outside_cwd: false }
        );
    }

    #[test]
    fn session_and_saved() {
        let mut p = Permissions::default();
        p.allow_session("execute_shell");
        assert_eq!(
            p.decide("execute_shell", Category::Shell, false),
            Decision::Run
        );
        p.set("execute_shell", Perm::Deny);
        assert_eq!(
            p.decide("execute_shell", Category::Shell, false),
            Decision::Refuse
        );
        p.set("read_file", Perm::Allow);
        assert_eq!(p.decide("read_file", Category::Read, true), Decision::Run);
    }
}
