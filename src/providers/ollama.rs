//! Native Ollama API (`/api/chat`, NDJSON streaming).

use super::{
    error_from_body, Caps, ChatRequest, Event, ModelInfo, Outcome, ProviderSpec, ThinkSplitter,
    Usage,
};
use crate::config::ThinkMode;
use crate::message::{new_call_id, Message, Role, ToolCall};
use anyhow::{bail, Result};
use futures_util::{stream, StreamExt};
use serde_json::{json, Map, Value};
use std::time::Duration;

fn url(spec: &ProviderSpec, path: &str) -> String {
    format!("{}/{}", spec.base_url.trim_end_matches('/'), path)
}

fn auth(rb: reqwest::RequestBuilder, key: Option<&str>) -> reqwest::RequestBuilder {
    match key {
        Some(k) => rb.bearer_auth(k),
        None => rb,
    }
}

fn format_size(bytes: u64) -> String {
    let gb = bytes as f64 / 1e9;
    if gb >= 1.0 {
        format!("{gb:.1} GB")
    } else {
        format!("{:.0} MB", bytes as f64 / 1e6)
    }
}

pub async fn list_models(
    client: &reqwest::Client,
    spec: &ProviderSpec,
    key: Option<&str>,
) -> Result<Vec<ModelInfo>> {
    let resp = auth(client.get(url(spec, "api/tags")), key)
        .timeout(Duration::from_secs(5))
        .send()
        .await?;
    let status = resp.status();
    let body = resp.text().await?;
    if !status.is_success() {
        return Err(error_from_body(status.as_u16(), &body).into());
    }
    let v: Value = serde_json::from_str(&body)?;
    let tags: Vec<(String, Option<String>)> = v
        .get("models")
        .and_then(|m| m.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|m| {
                    let name = m
                        .get("name")
                        .or_else(|| m.get("model"))?
                        .as_str()?
                        .to_string();
                    let size = m
                        .get("size")
                        .and_then(|s| s.as_u64())
                        .filter(|s| *s > 0)
                        .map(format_size);
                    let params = m
                        .pointer("/details/parameter_size")
                        .and_then(|s| s.as_str())
                        .map(String::from);
                    let note = match (params, size) {
                        (Some(p), Some(s)) => Some(format!("{p} · {s}")),
                        (Some(p), None) => Some(p),
                        (None, Some(s)) => Some(s),
                        _ => None,
                    };
                    Some((name, note))
                })
                .collect()
        })
        .unwrap_or_default();

    // Ask each model for its capabilities in parallel (Ollama ≥ 0.6 reports them).
    let results: Vec<Option<ModelInfo>> = stream::iter(tags)
        .map(|(name, note)| async move {
            let caps = show_caps(client, spec, key, &name).await;
            if matches!(caps, Some((_, true))) {
                return None; // embedding-only model
            }
            Some(ModelInfo {
                provider: spec.id.clone(),
                id: name,
                label: None,
                caps: caps.map(|c| c.0).unwrap_or_default(),
                note,
                featured: false,
                offline: false,
            })
        })
        .buffer_unordered(6)
        .collect()
        .await;
    let mut out: Vec<ModelInfo> = results.into_iter().flatten().collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

/// Returns capabilities and whether the model is embedding-only.
async fn show_caps(
    client: &reqwest::Client,
    spec: &ProviderSpec,
    key: Option<&str>,
    name: &str,
) -> Option<(Caps, bool)> {
    let resp = auth(client.post(url(spec, "api/show")), key)
        .json(&json!({ "model": name }))
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let v: Value = resp.json().await.ok()?;
    let mut caps = Caps::default();
    let mut embedding_only = false;
    if let Some(list) = v.get("capabilities").and_then(|c| c.as_array()) {
        let has = |n: &str| list.iter().any(|x| x.as_str() == Some(n));
        caps.tools = Some(has("tools"));
        caps.vision = Some(has("vision"));
        caps.thinking = Some(has("thinking"));
        embedding_only = has("embedding") && !has("completion");
    }
    if let Some(info) = v.get("model_info").and_then(|m| m.as_object()) {
        caps.context = info
            .iter()
            .find(|(k, _)| k.ends_with(".context_length"))
            .and_then(|(_, v)| v.as_u64());
    }
    Some((caps, embedding_only))
}

fn build_messages(msgs: &[Message]) -> Vec<Value> {
    msgs.iter()
        .map(|m| {
            let mut o = Map::new();
            let role = match m.role {
                Role::System => "system",
                Role::User => "user",
                Role::Assistant => "assistant",
                Role::Tool => "tool",
            };
            o.insert("role".into(), json!(role));
            o.insert("content".into(), json!(m.content));
            if !m.images.is_empty() {
                // Ollama wants raw base64, not data URLs.
                o.insert(
                    "images".into(),
                    json!(m.images.iter().map(|i| i.data.clone()).collect::<Vec<_>>()),
                );
            }
            if !m.tool_calls.is_empty() {
                let calls: Vec<Value> = m
                    .tool_calls
                    .iter()
                    .map(|c| json!({"function": {"name": c.name, "arguments": c.arguments}}))
                    .collect();
                o.insert("tool_calls".into(), Value::Array(calls));
            }
            if let (Role::Tool, Some(name)) = (m.role, &m.tool_name) {
                o.insert("tool_name".into(), json!(name));
            }
            Value::Object(o)
        })
        .collect()
}

pub fn build_body(req: &ChatRequest<'_>) -> Value {
    let mut body = Map::new();
    body.insert("model".into(), json!(req.model));
    body.insert(
        "messages".into(),
        Value::Array(build_messages(req.messages)),
    );
    body.insert("stream".into(), json!(true));
    let mut options = Map::new();
    if let Some(t) = req.temperature {
        options.insert("temperature".into(), json!(t));
    }
    if let Some(n) = req.num_ctx {
        options.insert("num_ctx".into(), json!(n));
    }
    if !options.is_empty() {
        body.insert("options".into(), Value::Object(options));
    }
    if !req.tools.is_empty() {
        let tools: Vec<Value> = req
            .tools
            .iter()
            .map(|t| json!({"type": "function", "function": {"name": t.name, "description": t.description, "parameters": t.parameters}}))
            .collect();
        body.insert("tools".into(), Value::Array(tools));
    }
    // Only send `think` to models that report the capability; others reject it.
    if req.model_thinks {
        match (req.think, req.effort) {
            (ThinkMode::Off, _) => {
                body.insert("think".into(), json!(false));
            }
            (_, Some(e)) if matches!(e, "low" | "medium" | "high") => {
                body.insert("think".into(), json!(e));
            }
            (ThinkMode::On, _) => {
                body.insert("think".into(), json!(true));
            }
            _ => {
                body.insert("think".into(), json!(true));
            }
        }
    }
    Value::Object(body)
}

fn parse_tool_calls(v: &Value) -> Vec<ToolCall> {
    v.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|c| {
                    let f = c.get("function")?;
                    let name = f.get("name")?.as_str()?.to_string();
                    let arguments = match f.get("arguments") {
                        Some(Value::String(s)) => super::openrouter::parse_args(s),
                        Some(v @ Value::Object(_)) => v.clone(),
                        _ => json!({}),
                    };
                    let id = c
                        .get("id")
                        .and_then(|x| x.as_str())
                        .map(String::from)
                        .unwrap_or_else(new_call_id);
                    Some(ToolCall {
                        id,
                        name,
                        arguments,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

pub async fn chat(
    client: &reqwest::Client,
    spec: &ProviderSpec,
    key: Option<&str>,
    req: &ChatRequest<'_>,
    on: &mut dyn FnMut(Event),
) -> Result<Outcome> {
    let body = build_body(req);
    let resp = auth(client.post(url(spec, "api/chat")), key)
        .json(&body)
        .send()
        .await?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        return Err(error_from_body(status.as_u16(), &text).into());
    }
    let mut out = Outcome::default();
    let mut splitter = ThinkSplitter::default();
    let mut stream = resp.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();

    let mut handle = |e: Event, out: &mut Outcome| {
        match &e {
            Event::Text(t) => out.content.push_str(t),
            Event::Reasoning(t) => out.reasoning.push_str(t),
        }
        on(e);
    };

    while let Some(chunk) = stream.next().await {
        buf.extend_from_slice(&chunk?);
        while let Some(nl) = buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = buf.drain(..=nl).collect();
            let Ok(v) = serde_json::from_slice::<Value>(&line) else {
                continue;
            };
            if let Some(err) = v.get("error").and_then(|e| e.as_str()) {
                bail!(super::ApiError {
                    status: 400,
                    message: err.to_string()
                });
            }
            if let Some(msg) = v.get("message") {
                if let Some(t) = msg
                    .get("thinking")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                {
                    handle(Event::Reasoning(t.to_string()), &mut out);
                }
                if let Some(c) = msg
                    .get("content")
                    .and_then(|x| x.as_str())
                    .filter(|s| !s.is_empty())
                {
                    let mut pending = Vec::new();
                    splitter.push(c, &mut |e| pending.push(e));
                    for e in pending {
                        handle(e, &mut out);
                    }
                }
                if let Some(tc) = msg.get("tool_calls") {
                    out.tool_calls.extend(parse_tool_calls(tc));
                }
            }
            if v.get("done").and_then(|d| d.as_bool()) == Some(true) {
                out.usage = Some(Usage {
                    input: v
                        .get("prompt_eval_count")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(0),
                    output: v.get("eval_count").and_then(|x| x.as_u64()).unwrap_or(0),
                });
                out.finish_reason = v
                    .get("done_reason")
                    .and_then(|x| x.as_str())
                    .map(String::from);
            }
        }
    }
    let mut pending = Vec::new();
    splitter.finish(&mut |e| pending.push(e));
    for e in pending {
        handle(e, &mut out);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_arguments_are_accepted() {
        // The old C# client typed `arguments` as a string, so every native Ollama tool
        // call failed to deserialize and was silently dropped.
        let v = json!([{"function": {"name": "read_file", "arguments": {"path": "x"}}}]);
        let calls = parse_tool_calls(&v);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].arguments["path"], "x");
        assert_eq!(calls[0].id.len(), 9);
    }

    #[test]
    fn images_are_raw_base64() {
        let mut u = Message::user("look");
        u.images.push(crate::message::Image {
            name: "a".into(),
            mime: "image/png".into(),
            data: "QUJD".into(),
        });
        let v = build_messages(&[u]);
        assert_eq!(v[0]["images"][0], "QUJD");
    }

    #[test]
    fn think_only_for_thinking_models() {
        let msgs = vec![Message::user("q")];
        let mut req = ChatRequest {
            model: "m",
            messages: &msgs,
            tools: &[],
            temperature: None,
            think: ThinkMode::Auto,
            effort: None,
            num_ctx: Some(8192),
            model_thinks: false,
        };
        assert!(build_body(&req).get("think").is_none());
        req.model_thinks = true;
        req.think = ThinkMode::Off;
        assert_eq!(build_body(&req)["think"], false);
        assert_eq!(build_body(&req)["options"]["num_ctx"], 8192);
    }
}
