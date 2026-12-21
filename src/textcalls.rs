//! Tool calling for models without native function calling: the tools are described in
//! the system prompt and the model replies with `<tool_call>{json}</tool_call>` blocks.

use crate::message::{new_call_id, ToolCall};
use crate::providers::{partial_suffix, ToolSpec};
use serde_json::{json, Value};

pub fn prompt(tools: &[ToolSpec]) -> String {
    let mut s = String::from(
        "\n\n# Tools\nYou can call tools. To call one, reply with a block exactly like this and then stop and wait for the result:\n\
<tool_call>{\"name\": \"tool_name\", \"arguments\": {\"param\": \"value\"}}</tool_call>\n\
You may emit several <tool_call> blocks in one reply. Results come back in the next message. \
Only use the tools listed here, with JSON arguments matching their schema.\n\nAvailable tools:\n",
    );
    for t in tools {
        s.push_str(&format!(
            "\n- {}: {}\n  parameters: {}\n",
            t.name, t.description, t.parameters
        ));
    }
    s
}

fn call_from_value(v: &Value) -> Option<ToolCall> {
    let (name, args) = if let Some(f) = v.get("function") {
        (
            f.get("name")?.as_str()?,
            f.get("arguments").or_else(|| f.get("parameters")).cloned(),
        )
    } else {
        (
            v.get("name").or_else(|| v.get("tool"))?.as_str()?,
            v.get("arguments")
                .or_else(|| v.get("params"))
                .or_else(|| v.get("parameters"))
                .cloned(),
        )
    };
    let arguments = match args {
        Some(Value::String(s)) => crate::providers::openrouter::parse_args(&s),
        Some(v @ Value::Object(_)) => v,
        _ => json!({}),
    };
    Some(ToolCall {
        id: new_call_id(),
        name: name.to_string(),
        arguments,
    })
}

/// Parse the first JSON value starting at `s` (handles nesting and strings correctly).
fn first_json(s: &str) -> Option<(Value, usize)> {
    let start = s.find('{')?;
    let mut de = serde_json::Deserializer::from_str(&s[start..]).into_iter::<Value>();
    match de.next()? {
        Ok(v) => Some((v, start + de.byte_offset())),
        Err(_) => None,
    }
}

/// Returns the text with tool-call blocks removed, plus the parsed calls.
pub fn extract(text: &str) -> (String, Vec<ToolCall>) {
    let mut calls = Vec::new();
    let mut clean = String::new();
    let mut rest = text;
    while let Some(pos) = rest.find("<tool_call>") {
        clean.push_str(&rest[..pos]);
        let after = &rest[pos + "<tool_call>".len()..];
        let end = after.find("</tool_call>").unwrap_or(after.len());
        let mut body = &after[..end];
        while let Some((v, used)) = first_json(body) {
            if let Some(c) = call_from_value(&v) {
                calls.push(c);
            }
            body = &body[used..];
        }
        rest = after.get(end + "</tool_call>".len()..).unwrap_or("");
    }
    clean.push_str(rest);
    if calls.is_empty() {
        // Fallbacks: a ```json fenced call, or a reply that is just a JSON object.
        let t = text.trim();
        let candidate = if let Some(i) = t.find("```json") {
            let inner = &t[i + 7..];
            inner.find("```").map(|e| &inner[..e])
        } else if t.starts_with('{') && t.ends_with('}') {
            Some(t)
        } else {
            None
        };
        if let Some(c) = candidate {
            if let Some((v, _)) = first_json(c) {
                if v.get("name")
                    .or_else(|| v.get("tool"))
                    .or_else(|| v.get("function"))
                    .is_some()
                {
                    if let Some(call) = call_from_value(&v) {
                        if crate::tools::find(&call.name).is_some() {
                            calls.push(call);
                            return (String::new(), calls);
                        }
                    }
                }
            }
        }
    }
    (clean.trim().to_string(), calls)
}

/// Hides `<tool_call>…</tool_call>` blocks from streamed display text.
#[derive(Default)]
pub struct TagFilter {
    inside: bool,
    buf: String,
}

impl TagFilter {
    pub fn push(&mut self, s: &str) -> String {
        self.buf.push_str(s);
        let mut out = String::new();
        loop {
            let tag = if self.inside {
                "</tool_call>"
            } else {
                "<tool_call>"
            };
            if let Some(p) = self.buf.find(tag) {
                if !self.inside {
                    out.push_str(&self.buf[..p]);
                }
                self.buf.drain(..p + tag.len());
                self.inside = !self.inside;
                continue;
            }
            let keep = partial_suffix(&self.buf, tag);
            let cut = self.buf.len() - keep;
            if !self.inside {
                out.push_str(&self.buf[..cut]);
            }
            self.buf.drain(..cut);
            return out;
        }
    }

    pub fn finish(&mut self) -> String {
        let rest = std::mem::take(&mut self.buf);
        if self.inside {
            String::new()
        } else {
            rest
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_tagged_calls() {
        let t = "Let me look.\n<tool_call>{\"name\": \"read_file\", \"arguments\": {\"path\": \"a {b}.txt\"}}</tool_call>";
        let (clean, calls) = extract(t);
        assert_eq!(clean, "Let me look.");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].arguments["path"], "a {b}.txt");
    }

    #[test]
    fn extracts_legacy_and_fenced() {
        let (_, c) = extract(r#"{"tool": "calculate", "params": {"expression": "2+2"}}"#);
        assert_eq!(c[0].name, "calculate");
        let (_, c) = extract("```json\n{\"name\":\"system_info\",\"arguments\":{}}\n```");
        assert_eq!(c[0].name, "system_info");
        let (_, c) = extract(r#"{"name": "not_a_tool"}"#);
        assert!(c.is_empty());
    }

    #[test]
    fn filter_hides_blocks_across_chunks() {
        let mut f = TagFilter::default();
        let mut out = String::new();
        for c in ["Hi <tool", "_call>{\"x\":1}</tool_", "call> bye"] {
            out.push_str(&f.push(c));
        }
        out.push_str(&f.finish());
        assert_eq!(out, "Hi  bye");
    }
}
