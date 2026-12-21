//! OpenRouter: OpenAI-compatible chat completions over SSE, plus OpenRouter's reasoning
//! extensions (`reasoning` controls, streamed `reasoning` / `reasoning_details`).

use super::{
    catalog, error_from_body, Caps, ChatRequest, Event, Kind, ModelInfo, Outcome, ProviderSpec,
    ThinkSplitter, Usage,
};
use crate::config::ThinkMode;
use crate::message::{new_call_id, Message, Role, ToolCall};
use anyhow::{bail, Result};
use futures_util::StreamExt;
use serde_json::{json, Map, Value};
use std::time::Duration;

fn url(spec: &ProviderSpec, path: &str) -> String {
    format!(
        "{}/{}",
        spec.base_url.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

fn request(
    client: &reqwest::Client,
    method: reqwest::Method,
    spec: &ProviderSpec,
    key: Option<&str>,
    path: &str,
) -> reqwest::RequestBuilder {
    let mut rb = client.request(method, url(spec, path));
    if let Some(k) = key {
        rb = rb.bearer_auth(k);
    }
    for (h, v) in &spec.headers {
        rb = rb.header(h.as_str(), v.as_str());
    }
    rb
}

pub async fn list_models(
    client: &reqwest::Client,
    spec: &ProviderSpec,
    key: Option<&str>,
) -> Result<Vec<ModelInfo>> {
    debug_assert_eq!(spec.kind, Kind::OpenRouter);
    let resp = request(client, reqwest::Method::GET, spec, key, "models")
        .timeout(Duration::from_secs(10))
        .send()
        .await?;
    let status = resp.status();
    let body = resp.text().await?;
    if !status.is_success() {
        return Err(error_from_body(status.as_u16(), &body).into());
    }
    let v: Value = serde_json::from_str(&body)?;
    let items = v
        .get("data")
        .or_else(|| v.get("models"))
        .and_then(|d| d.as_array())
        .cloned()
        .unwrap_or_default();

    let mut out = Vec::new();
    for item in items {
        let Some(raw_id) = item
            .get("id")
            .or_else(|| item.get("name"))
            .and_then(|x| x.as_str())
        else {
            continue;
        };
        let id = raw_id.strip_prefix("models/").unwrap_or(raw_id).to_string();
        if catalog::is_non_chat(&id) {
            continue;
        }
        let mut caps = Caps::default();
        // Mistral-style capability object.
        if let Some(c) = item.get("capabilities") {
            if c.get("completion_chat").and_then(|x| x.as_bool()) == Some(false) {
                continue;
            }
            caps.tools = c.get("function_calling").and_then(|x| x.as_bool());
            caps.vision = c.get("vision").and_then(|x| x.as_bool());
            caps.thinking = c.get("reasoning").and_then(|x| x.as_bool()).filter(|b| *b);
        }
        // OpenRouter-style metadata.
        if let Some(params) = item.get("supported_parameters").and_then(|x| x.as_array()) {
            let has = |n: &str| params.iter().any(|p| p.as_str() == Some(n));
            caps.tools = Some(has("tools"));
            if has("reasoning") || has("include_reasoning") {
                caps.thinking = Some(true);
            }
        }
        if let Some(mods) = item
            .pointer("/architecture/input_modalities")
            .and_then(|x| x.as_array())
        {
            caps.vision = Some(mods.iter().any(|m| m.as_str() == Some("image")));
            if !mods.iter().any(|m| m.as_str() == Some("text")) {
                continue;
            }
        }
        if let Some(out_mods) = item
            .pointer("/architecture/output_modalities")
            .and_then(|x| x.as_array())
        {
            if !out_mods.iter().any(|m| m.as_str() == Some("text")) {
                continue;
            }
        }
        caps.context = item
            .get("context_length")
            .or_else(|| item.get("max_context_length"))
            .or_else(|| item.get("context_window"))
            .and_then(|x| x.as_u64());
        out.push(ModelInfo {
            provider: spec.id.clone(),
            id,
            label: item
                .get("name")
                .and_then(|x| x.as_str())
                .filter(|n| *n != raw_id)
                .map(String::from),
            caps,
            note: None,
            featured: false,
            offline: false,
        });
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out.dedup_by(|a, b| a.id == b.id);
    Ok(out)
}

pub fn build_messages(msgs: &[Message]) -> Vec<Value> {
    msgs.iter()
        .map(|m| match m.role {
            Role::System => json!({"role": "system", "content": m.content}),
            Role::User => {
                if m.images.is_empty() {
                    json!({"role": "user", "content": m.content})
                } else {
                    let mut parts = vec![json!({"type": "text", "text": m.content})];
                    for img in &m.images {
                        parts.push(
                            json!({"type": "image_url", "image_url": {"url": img.data_url()}}),
                        );
                    }
                    json!({"role": "user", "content": parts})
                }
            }
            Role::Assistant => {
                let mut o = Map::new();
                o.insert("role".into(), json!("assistant"));
                if m.tool_calls.is_empty() || !m.content.is_empty() {
                    o.insert("content".into(), json!(m.content));
                } else {
                    o.insert("content".into(), Value::Null);
                }
                if !m.tool_calls.is_empty() {
                    let calls: Vec<Value> = m
                        .tool_calls
                        .iter()
                        .map(|c| {
                            json!({
                                "id": c.id,
                                "type": "function",
                                "function": {"name": c.name, "arguments": c.arguments.to_string()}
                            })
                        })
                        .collect();
                    o.insert("tool_calls".into(), Value::Array(calls));
                }
                // Send reasoning back so thinking models (DeepSeek V4.1, Claude, GPT…) keep
                // their chain of thought across tool calls. Structured details are preferred
                // because they carry encrypted/signed blocks.
                if let Some(d) = &m.reasoning_details {
                    o.insert("reasoning_details".into(), d.clone());
                } else if let Some(r) = &m.reasoning {
                    o.insert("reasoning".into(), json!(r));
                }
                Value::Object(o)
            }
            Role::Tool => json!({
                "role": "tool",
                "tool_call_id": m.tool_call_id.clone().unwrap_or_default(),
                "content": m.content,
            }),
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
    if let Some(t) = req.temperature {
        body.insert("temperature".into(), json!(t));
    }
    if !req.tools.is_empty() {
        let tools: Vec<Value> = req
            .tools
            .iter()
            .map(|t| json!({"type": "function", "function": {"name": t.name, "description": t.description, "parameters": t.parameters}}))
            .collect();
        body.insert("tools".into(), Value::Array(tools));
    }
    let reasoning = match (req.think, req.effort) {
        (ThinkMode::Off, _) => Some(json!({"enabled": false})),
        (_, Some(e)) => Some(json!({"effort": e})),
        (ThinkMode::On, None) => Some(json!({"enabled": true})),
        (ThinkMode::Auto, None) => None,
    };
    if let Some(r) = reasoning {
        body.insert("reasoning".into(), r);
    }
    Value::Object(body)
}

#[derive(Default)]
struct PartialCall {
    id: Option<String>,
    name: String,
    args: String,
}

/// Accumulates streamed tool-call fragments. OpenAI/DeepSeek stream by `index` with
/// argument fragments; Mistral sends whole calls, sometimes without an index.
#[derive(Default)]
pub struct CallAccumulator {
    calls: Vec<(Option<u64>, PartialCall)>,
}

impl CallAccumulator {
    pub fn push(&mut self, delta: &Value) {
        let index = delta.get("index").and_then(|x| x.as_u64());
        let id = delta
            .get("id")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty());
        let f = delta.get("function");
        let name = f.and_then(|f| f.get("name")).and_then(|x| x.as_str());
        let args = f.and_then(|f| f.get("arguments"));

        let pos = if let Some(i) = index {
            self.calls.iter().position(|(ci, _)| *ci == Some(i))
        } else if let Some(id) = id {
            self.calls
                .iter()
                .position(|(_, c)| c.id.as_deref() == Some(id))
        } else {
            self.calls.len().checked_sub(1)
        };
        let pos = match pos {
            Some(p) => p,
            None => {
                self.calls.push((index, PartialCall::default()));
                self.calls.len() - 1
            }
        };
        let call = &mut self.calls[pos].1;
        if let Some(id) = id {
            call.id = Some(id.to_string());
        }
        if let Some(n) = name.filter(|n| !n.is_empty()) {
            if call.name.is_empty() {
                call.name = n.to_string();
            }
        }
        match args {
            Some(Value::String(s)) => call.args.push_str(s),
            Some(v @ Value::Object(_)) => call.args = v.to_string(),
            _ => {}
        }
    }

    pub fn finish(self) -> Vec<ToolCall> {
        self.calls
            .into_iter()
            .filter(|(_, c)| !c.name.is_empty())
            .map(|(_, c)| ToolCall {
                id: c.id.unwrap_or_else(new_call_id),
                name: c.name,
                arguments: parse_args(&c.args),
            })
            .collect()
    }
}

/// Merges streamed `reasoning_details` fragments: entries sharing an `index` are one block
/// whose string fields (`text`, `summary`, `data`) arrive in pieces.
#[derive(Default)]
pub struct DetailsAccumulator {
    blocks: Vec<Map<String, Value>>,
}

impl DetailsAccumulator {
    pub fn push(&mut self, d: &Value) {
        let Some(obj) = d.as_object() else { return };
        let idx = obj.get("index").and_then(|x| x.as_u64());
        let existing = idx.and_then(|i| {
            self.blocks
                .iter_mut()
                .find(|b| b.get("index").and_then(|x| x.as_u64()) == Some(i))
        });
        match existing {
            Some(block) => {
                for (k, v) in obj {
                    match (k.as_str(), v, block.get_mut(k)) {
                        (
                            "text" | "summary" | "data",
                            Value::String(add),
                            Some(Value::String(cur)),
                        ) => cur.push_str(add),
                        (_, v, _) if !v.is_null() => {
                            block.insert(k.clone(), v.clone());
                        }
                        _ => {}
                    }
                }
            }
            None => self.blocks.push(obj.clone()),
        }
    }

    pub fn finish(self) -> Option<Value> {
        (!self.blocks.is_empty())
            .then(|| Value::Array(self.blocks.into_iter().map(Value::Object).collect()))
    }
}

pub fn parse_args(s: &str) -> Value {
    let t = s.trim();
    if t.is_empty() {
        return json!({});
    }
    match serde_json::from_str::<Value>(t) {
        Ok(v @ Value::Object(_)) => v,
        Ok(Value::String(inner)) => parse_args(&inner),
        Ok(other) => json!({ "value": other }),
        Err(_) => json!({ "_raw": t }),
    }
}

/// Text from a delta `content` that may be a string or an array of typed parts
/// (Mistral reasoning models stream `{"type":"thinking"}` parts).
fn content_parts(v: &Value, on_text: &mut dyn FnMut(&str), on_think: &mut dyn FnMut(&str)) {
    match v {
        Value::String(s) => on_text(s),
        Value::Array(parts) => {
            for p in parts {
                match p.get("type").and_then(|t| t.as_str()) {
                    Some("thinking") | Some("reasoning") => {
                        match p.get("thinking").or_else(|| p.get("text")) {
                            Some(Value::String(s)) => on_think(s),
                            Some(Value::Array(inner)) => {
                                for i in inner {
                                    if let Some(s) = i.get("text").and_then(|x| x.as_str()) {
                                        on_think(s);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    _ => {
                        if let Some(s) = p.get("text").and_then(|x| x.as_str()) {
                            on_text(s);
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

pub async fn chat(
    client: &reqwest::Client,
    spec: &ProviderSpec,
    key: Option<&str>,
    req: &ChatRequest<'_>,
    on: &mut dyn FnMut(Event),
) -> Result<Outcome> {
    let body = build_body(req);
    let resp = request(client, reqwest::Method::POST, spec, key, "chat/completions")
        .header("Accept", "text/event-stream")
        .json(&body)
        .send()
        .await?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        return Err(error_from_body(status.as_u16(), &text).into());
    }

    let mut out = Outcome::default();
    let mut calls = CallAccumulator::default();
    let mut details_acc = DetailsAccumulator::default();
    let mut splitter = ThinkSplitter::default();
    let mut stream = resp.bytes_stream();
    let mut buf: Vec<u8> = Vec::new();
    let mut done = false;

    // Route events into both the caller and our outcome.
    let mut emit = |e: Event, out: &mut Outcome| {
        match &e {
            Event::Text(t) => out.content.push_str(t),
            Event::Reasoning(t) => out.reasoning.push_str(t),
        }
        on(e);
    };

    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        buf.extend_from_slice(&chunk);
        while let Some(nl) = buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = buf.drain(..=nl).collect();
            let line = String::from_utf8_lossy(&line);
            let line = line.trim();
            let Some(data) = line.strip_prefix("data:") else {
                continue;
            };
            let data = data.trim();
            if data == "[DONE]" {
                done = true;
                break;
            }
            let Ok(v) = serde_json::from_str::<Value>(data) else {
                continue;
            };
            if let Some(err) = v.get("error") {
                let msg = err
                    .get("message")
                    .and_then(|m| m.as_str())
                    .map(String::from)
                    .unwrap_or_else(|| err.to_string());
                bail!(super::ApiError {
                    status: 500,
                    message: msg
                });
            }
            if let Some(u) = v.get("usage").filter(|u| !u.is_null()) {
                out.usage = Some(Usage {
                    input: u.get("prompt_tokens").and_then(|x| x.as_u64()).unwrap_or(0),
                    output: u
                        .get("completion_tokens")
                        .and_then(|x| x.as_u64())
                        .unwrap_or(0),
                });
            }
            let Some(choice) = v.get("choices").and_then(|c| c.get(0)) else {
                continue;
            };
            if let Some(fr) = choice.get("finish_reason").and_then(|x| x.as_str()) {
                out.finish_reason = Some(fr.to_string());
            }
            let Some(delta) = choice.get("delta").or_else(|| choice.get("message")) else {
                continue;
            };

            let mut shown_reasoning = false;
            for field in ["reasoning", "reasoning_content"] {
                if let Some(r) = delta
                    .get(field)
                    .and_then(|x| x.as_str())
                    .filter(|r| !r.is_empty())
                {
                    emit(Event::Reasoning(r.to_string()), &mut out);
                    shown_reasoning = true;
                    break;
                }
            }
            if let Some(details) = delta.get("reasoning_details").and_then(|x| x.as_array()) {
                for d in details {
                    if !shown_reasoning {
                        if let Some(t) = d
                            .get("text")
                            .or_else(|| d.get("summary"))
                            .and_then(|x| x.as_str())
                        {
                            emit(Event::Reasoning(t.to_string()), &mut out);
                        }
                    }
                    details_acc.push(d);
                }
            }
            if let Some(c) = delta.get("content") {
                let mut texts: Vec<String> = Vec::new();
                let mut thinks: Vec<String> = Vec::new();
                content_parts(c, &mut |s| texts.push(s.to_string()), &mut |s| {
                    thinks.push(s.to_string())
                });
                for t in thinks {
                    emit(Event::Reasoning(t), &mut out);
                }
                for t in texts {
                    let mut pending = Vec::new();
                    splitter.push(&t, &mut |e| pending.push(e));
                    for e in pending {
                        emit(e, &mut out);
                    }
                }
            }
            if let Some(tcs) = delta.get("tool_calls").and_then(|x| x.as_array()) {
                for tc in tcs {
                    calls.push(tc);
                }
            }
        }
        if done {
            break;
        }
    }
    let mut pending = Vec::new();
    splitter.finish(&mut |e| pending.push(e));
    for e in pending {
        emit(e, &mut out);
    }
    out.tool_calls = calls.finish();
    out.reasoning_details = details_acc.finish();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accumulates_indexed_fragments() {
        let mut a = CallAccumulator::default();
        a.push(&json!({"index":0,"id":"call_1","type":"function","function":{"name":"read_file","arguments":""}}));
        a.push(&json!({"index":0,"function":{"arguments":"{\"pa"}}));
        a.push(&json!({"index":0,"function":{"arguments":"th\":\"a.txt\"}"}}));
        a.push(
            &json!({"index":1,"id":"call_2","function":{"name":"list_directory","arguments":"{}"}}),
        );
        let calls = a.finish();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].name, "read_file");
        assert_eq!(calls[0].arguments["path"], "a.txt");
        assert_eq!(calls[1].id, "call_2");
    }

    #[test]
    fn accumulates_whole_calls_without_index() {
        let mut a = CallAccumulator::default();
        a.push(&json!({"id":"abcdefghi","function":{"name":"calculate","arguments":"{\"expression\":\"1+1\"}"}}));
        a.push(&json!({"id":"jklmnopqr","function":{"name":"system_info","arguments":"{}"}}));
        let calls = a.finish();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].arguments["expression"], "1+1");
    }

    #[test]
    fn passes_reasoning_back_and_controls_it() {
        let mut a = Message::new(Role::Assistant, "hi");
        a.reasoning = Some("because".into());
        let mut b = Message::new(Role::Assistant, "");
        b.reasoning = Some("x".into());
        b.reasoning_details = Some(json!([{"type": "reasoning.encrypted", "data": "abc"}]));
        b.tool_calls.push(ToolCall {
            id: "c1".into(),
            name: "read_file".into(),
            arguments: json!({"path": "a"}),
        });
        let msgs = vec![Message::user("q"), a, b];
        let mut req = ChatRequest {
            model: "deepseek/deepseek-v4.1-flash",
            messages: &msgs,
            tools: &[],
            temperature: None,
            think: ThinkMode::Off,
            effort: Some("high"),
            num_ctx: None,
            model_thinks: true,
        };
        let body = build_body(&req);
        assert_eq!(body["messages"][1]["reasoning"], "because");
        assert_eq!(body["messages"][2]["reasoning_details"][0]["data"], "abc");
        assert!(body["messages"][2].get("reasoning").is_none());
        assert!(body["messages"][2]["content"].is_null());
        assert_eq!(
            body["messages"][2]["tool_calls"][0]["function"]["arguments"],
            "{\"path\":\"a\"}"
        );
        assert_eq!(body["reasoning"]["enabled"], false);
        assert!(body.get("temperature").is_none());
        req.think = ThinkMode::Auto;
        assert_eq!(build_body(&req)["reasoning"]["effort"], "high");
        req.effort = None;
        assert!(build_body(&req).get("reasoning").is_none());
    }

    #[test]
    fn images_use_openai_parts() {
        let mut u = Message::user("what is this");
        u.images.push(crate::message::Image {
            name: "a.png".into(),
            mime: "image/png".into(),
            data: "AAAA".into(),
        });
        let v = build_messages(&[u]);
        assert_eq!(
            v[0]["content"][1]["image_url"]["url"],
            "data:image/png;base64,AAAA"
        );
    }

    #[test]
    fn merges_reasoning_detail_fragments() {
        let mut d = DetailsAccumulator::default();
        d.push(&json!({"type": "reasoning.text", "index": 0, "text": "Let me "}));
        d.push(&json!({"type": "reasoning.text", "index": 0, "text": "think", "signature": "sig"}));
        d.push(&json!({"type": "reasoning.encrypted", "index": 1, "data": "zz"}));
        let v = d.finish().unwrap();
        assert_eq!(v[0]["text"], "Let me think");
        assert_eq!(v[0]["signature"], "sig");
        assert_eq!(v[1]["data"], "zz");
    }

    #[test]
    fn parses_mistral_thinking_parts() {
        let v = json!([{"type":"thinking","thinking":[{"type":"text","text":"hmm"}]},{"type":"text","text":"ok"}]);
        let mut t = String::new();
        let mut r = String::new();
        content_parts(&v, &mut |s| t.push_str(s), &mut |s| r.push_str(s));
        assert_eq!(t, "ok");
        assert_eq!(r, "hmm");
    }
}
