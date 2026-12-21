//! Conversation data model shared by every provider.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    /// Always a JSON object.
    pub arguments: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Image {
    pub name: String,
    pub mime: String,
    /// Raw base64 (no `data:` prefix).
    pub data: String,
}

impl Image {
    pub fn data_url(&self) -> String {
        format!("data:{};base64,{}", self.mime, self.data)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    #[serde(default)]
    pub content: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<Image>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_details: Option<Value>,
}

impl Message {
    pub fn new(role: Role, content: impl Into<String>) -> Self {
        Self {
            role,
            content: content.into(),
            images: Vec::new(),
            tool_calls: Vec::new(),
            tool_call_id: None,
            tool_name: None,
            reasoning: None,
            reasoning_details: None,
        }
    }
    pub fn system(c: impl Into<String>) -> Self {
        Self::new(Role::System, c)
    }
    pub fn user(c: impl Into<String>) -> Self {
        Self::new(Role::User, c)
    }
    pub fn tool_result(call: &ToolCall, content: impl Into<String>) -> Self {
        let mut m = Self::new(Role::Tool, content);
        m.tool_call_id = Some(call.id.clone());
        m.tool_name = Some(call.name.clone());
        m
    }
}

/// Mistral requires 9-character alphanumeric tool-call ids; that format works everywhere.
pub fn new_call_id() -> String {
    use rand::Rng;
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..9)
        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
        .collect()
}

/// Trim history so it fits a rough character budget, always cutting at a user turn so
/// tool calls are never separated from their results.
pub fn trim_history(history: &[Message], max_chars: usize) -> &[Message] {
    let size = |m: &Message| {
        m.content.len()
            + m.reasoning.as_ref().map_or(0, |r| r.len())
            + m.tool_calls
                .iter()
                .map(|t| t.arguments.to_string().len() + 32)
                .sum::<usize>()
            + m.images.len() * 4000
    };
    let total: usize = history.iter().map(size).sum();
    if total <= max_chars {
        return history;
    }
    let mut acc = 0usize;
    let mut start = history.len();
    for (i, m) in history.iter().enumerate().rev() {
        acc += size(m);
        if m.role == Role::User {
            start = i;
            if acc > max_chars {
                break;
            }
        }
    }
    // Always keep at least the latest user turn.
    if start == history.len() {
        start = history
            .iter()
            .rposition(|m| m.role == Role::User)
            .unwrap_or(0);
    }
    &history[start..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_ids_are_nine_alnum() {
        let id = new_call_id();
        assert_eq!(id.len(), 9);
        assert!(id.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn trim_cuts_at_user_boundary() {
        let mut h = vec![];
        for i in 0..10 {
            h.push(Message::user(format!("question {i} {}", "x".repeat(100))));
            let mut a = Message::new(Role::Assistant, "");
            a.tool_calls.push(ToolCall {
                id: "abc".into(),
                name: "t".into(),
                arguments: serde_json::json!({}),
            });
            h.push(a);
            h.push(Message::tool_result(
                &h.last().unwrap().tool_calls[0].clone(),
                "r".repeat(100),
            ));
        }
        let t = trim_history(&h, 700);
        assert!(!t.is_empty());
        assert_eq!(t[0].role, Role::User);
        assert!(t.len() < h.len());
    }
}
