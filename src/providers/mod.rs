//! Model providers: OpenRouter (hundreds of cloud models behind one key) and Ollama
//! (local models, plus Ollama's own cloud models).

pub mod catalog;
pub mod ollama;
pub mod openrouter;

use crate::config::{Config, ThinkMode};
use crate::message::{Message, ToolCall};
use crate::secrets::Secrets;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::time::Duration;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Ollama,
    OpenRouter,
}

#[derive(Clone, Debug)]
pub struct ProviderSpec {
    pub id: String,
    pub name: String,
    pub kind: Kind,
    pub base_url: String,
    /// Environment variable that holds the API key.
    pub key_env: Option<String>,
    /// Chat requires a key (model listing may not).
    pub needs_key: bool,
    /// Extra HTTP headers (OpenRouter app attribution).
    pub headers: Vec<(String, String)>,
    pub local: bool,
    pub key_url: Option<String>,
}

pub fn presets(cfg: &Config) -> Vec<ProviderSpec> {
    let ollama_url = cfg
        .ollama_url
        .clone()
        .or_else(|| {
            std::env::var("OLLAMA_HOST").ok().map(|h| {
                if h.starts_with("http") {
                    h
                } else {
                    format!("http://{h}")
                }
            })
        })
        .unwrap_or_else(|| "http://localhost:11434".into());
    let openrouter_url = cfg
        .openrouter_url
        .clone()
        .unwrap_or_else(|| "https://openrouter.ai/api/v1".into());

    vec![
        ProviderSpec {
            id: "openrouter".into(),
            name: "OpenRouter".into(),
            kind: Kind::OpenRouter,
            base_url: openrouter_url,
            key_env: Some("OPENROUTER_API_KEY".into()),
            needs_key: true,
            headers: vec![
                (
                    "HTTP-Referer".into(),
                    "https://github.com/salo-yek/Clique".into(),
                ),
                ("X-Title".into(), "Clique".into()),
            ],
            local: false,
            key_url: Some("https://openrouter.ai/settings/keys".into()),
        },
        ProviderSpec {
            id: "ollama".into(),
            name: "Ollama".into(),
            kind: Kind::Ollama,
            base_url: ollama_url,
            // Optional: only needed for Ollama's hosted models or a protected server.
            key_env: Some("OLLAMA_API_KEY".into()),
            needs_key: false,
            headers: Vec::new(),
            local: true,
            key_url: Some("https://ollama.com/settings/keys".into()),
        },
    ]
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Caps {
    pub tools: Option<bool>,
    pub vision: Option<bool>,
    pub thinking: Option<bool>,
    pub context: Option<u64>,
}

impl Caps {
    pub fn merge_missing(&mut self, other: &Caps) {
        self.tools = self.tools.or(other.tools);
        self.vision = self.vision.or(other.vision);
        self.thinking = self.thinking.or(other.thinking);
        self.context = self.context.or(other.context);
    }
}

#[derive(Clone, Debug)]
pub struct ModelInfo {
    pub provider: String,
    pub id: String,
    pub label: Option<String>,
    pub caps: Caps,
    pub note: Option<String>,
    pub featured: bool,
    /// Listed from the catalog because the live listing was unavailable.
    pub offline: bool,
}

impl ModelInfo {
    pub fn key(&self) -> String {
        format!("{}/{}", self.provider, self.id)
    }
}

#[derive(Clone, Debug)]
pub enum Status {
    Unchecked,
    Online(usize),
    NoKey,
    Offline(String),
}

pub struct Provider {
    pub spec: ProviderSpec,
    pub key: Option<String>,
    pub status: Status,
}

#[derive(Clone, Debug, Serialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

pub struct ChatRequest<'a> {
    pub model: &'a str,
    pub messages: &'a [Message],
    pub tools: &'a [ToolSpec],
    pub temperature: Option<f32>,
    pub think: ThinkMode,
    pub effort: Option<&'a str>,
    pub num_ctx: Option<u64>,
    /// Model is known to support reasoning controls.
    pub model_thinks: bool,
}

#[derive(Debug)]
pub enum Event {
    Text(String),
    Reasoning(String),
}

#[derive(Default, Debug, Clone, Copy)]
pub struct Usage {
    pub input: u64,
    pub output: u64,
}

#[derive(Default, Debug)]
pub struct Outcome {
    pub content: String,
    pub reasoning: String,
    /// OpenRouter's structured reasoning blocks, passed back unmodified on later turns.
    pub reasoning_details: Option<Value>,
    pub tool_calls: Vec<ToolCall>,
    pub usage: Option<Usage>,
    pub finish_reason: Option<String>,
}

#[derive(Debug)]
pub struct ApiError {
    pub status: u16,
    pub message: String,
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hint = match self.status {
            401 | 403 => " — check the API key with /key",
            402 => " — out of credit on this account",
            404 => " — unknown model or endpoint",
            429 => " — rate limited, try again shortly",
            _ => "",
        };
        write!(f, "HTTP {}: {}{}", self.status, self.message, hint)
    }
}

impl std::error::Error for ApiError {}

impl ApiError {
    pub fn tools_unsupported(&self) -> bool {
        let m = self.message.to_lowercase();
        (400..500).contains(&self.status)
            && (m.contains("tool") || m.contains("function"))
            && (m.contains("support")
                || m.contains("not allowed")
                || m.contains("unknown")
                || m.contains("invalid"))
    }
}

/// Pull a human message out of a JSON error body.
pub fn error_from_body(status: u16, body: &str) -> ApiError {
    let message = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            let e = v.get("error").unwrap_or(&v);
            e.get("message")
                .or_else(|| e.get("detail"))
                .or_else(|| v.get("message"))
                .or_else(|| v.get("detail"))
                .map(|m| match m {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .or_else(|| e.as_str().map(String::from))
        })
        .unwrap_or_else(|| {
            let t = body.trim();
            if t.is_empty() {
                "no details".into()
            } else {
                t.chars().take(300).collect()
            }
        });
    ApiError { status, message }
}

pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .user_agent(concat!("clique/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("http client")
}

pub struct Registry {
    pub providers: Vec<Provider>,
    pub models: Vec<ModelInfo>,
    pub client: reqwest::Client,
}

impl Registry {
    pub fn new(cfg: &Config, secrets: &Secrets, client: reqwest::Client) -> Registry {
        let providers = presets(cfg)
            .into_iter()
            .map(|spec| {
                let key = secrets.get(&spec.id, spec.key_env.as_deref());
                Provider {
                    spec,
                    key,
                    status: Status::Unchecked,
                }
            })
            .collect();
        Registry {
            providers,
            models: Vec::new(),
            client,
        }
    }

    pub fn provider(&self, id: &str) -> Option<&Provider> {
        self.providers.iter().find(|p| p.spec.id == id)
    }

    pub fn set_key(&mut self, id: &str, key: Option<String>) {
        if let Some(p) = self.providers.iter_mut().find(|p| p.spec.id == id) {
            p.key = key;
        }
    }

    pub fn model(&self, provider: &str, id: &str) -> Option<&ModelInfo> {
        self.models
            .iter()
            .find(|m| m.provider == provider && m.id == id)
    }

    /// Refresh model lists. Providers that need a key but have none are skipped.
    /// `only` limits the refresh to one provider.
    pub async fn refresh(&mut self, only: Option<&str>) {
        let client = self.client.clone();
        let jobs: Vec<_> = self
            .providers
            .iter()
            .enumerate()
            .filter(|(_, p)| only.is_none_or(|o| p.spec.id == o))
            .map(|(i, p)| {
                let spec = p.spec.clone();
                let key = p.key.clone();
                let client = client.clone();
                async move {
                    if spec.needs_key && key.is_none() {
                        return (i, Err(None));
                    }
                    let fut = async {
                        match spec.kind {
                            Kind::Ollama => {
                                ollama::list_models(&client, &spec, key.as_deref()).await
                            }
                            Kind::OpenRouter => {
                                openrouter::list_models(&client, &spec, key.as_deref()).await
                            }
                        }
                    };
                    match tokio::time::timeout(Duration::from_secs(12), fut).await {
                        Ok(Ok(models)) => (i, Ok(models)),
                        Ok(Err(e)) => (i, Err(Some(short_err(&e)))),
                        Err(_) => (i, Err(Some("timed out".into()))),
                    }
                }
            })
            .collect();
        let results = futures_util::future::join_all(jobs).await;

        for (i, res) in results {
            let pid = self.providers[i].spec.id.clone();
            self.models.retain(|m| m.provider != pid);
            match res {
                Ok(mut models) => {
                    catalog::enrich(&pid, &mut models);
                    self.providers[i].status = Status::Online(models.len());
                    self.models.extend(models);
                }
                Err(None) => {
                    self.providers[i].status = Status::NoKey;
                }
                Err(Some(msg)) => {
                    // Keep well-known models selectable when the listing endpoint fails
                    // but a key is configured (the chat endpoint may still work).
                    if self.providers[i].spec.needs_key {
                        self.models.extend(catalog::offline_models(&pid));
                    }
                    self.providers[i].status = Status::Offline(msg);
                }
            }
        }
        self.sort();
    }

    fn sort(&mut self) {
        let order: Vec<String> = self.providers.iter().map(|p| p.spec.id.clone()).collect();
        self.models.sort_by(|a, b| {
            let pa = order.iter().position(|x| *x == a.provider);
            let pb = order.iter().position(|x| *x == b.provider);
            pa.cmp(&pb)
                .then(b.featured.cmp(&a.featured))
                .then(a.id.cmp(&b.id))
        });
    }

    pub async fn chat(
        &self,
        provider_id: &str,
        req: &ChatRequest<'_>,
        on: &mut dyn FnMut(Event),
    ) -> Result<Outcome> {
        let p = self
            .provider(provider_id)
            .ok_or_else(|| anyhow::anyhow!("unknown provider '{provider_id}'"))?;
        if p.spec.needs_key && p.key.is_none() {
            anyhow::bail!("{} has no API key — run /key {}", p.spec.name, p.spec.id);
        }
        match p.spec.kind {
            Kind::Ollama => ollama::chat(&self.client, &p.spec, p.key.as_deref(), req, on).await,
            Kind::OpenRouter => {
                openrouter::chat(&self.client, &p.spec, p.key.as_deref(), req, on).await
            }
        }
    }
}

pub fn short_err(e: &anyhow::Error) -> String {
    if let Some(api) = e.downcast_ref::<ApiError>() {
        return format!("HTTP {}", api.status);
    }
    if let Some(re) = e.downcast_ref::<reqwest::Error>() {
        if re.is_connect() {
            return "not reachable".into();
        }
        if re.is_timeout() {
            return "timed out".into();
        }
    }
    let s = e.to_string();
    s.chars().take(60).collect()
}

/// Splits `<think>…</think>` blocks out of a content stream (used by many local models).
#[derive(Default)]
pub struct ThinkSplitter {
    inside: bool,
    buf: String,
}

impl ThinkSplitter {
    pub fn push(&mut self, chunk: &str, out: &mut dyn FnMut(Event)) {
        self.buf.push_str(chunk);
        loop {
            let tag = if self.inside { "</think>" } else { "<think>" };
            if let Some(pos) = self.buf.find(tag) {
                let before: String = self.buf[..pos].to_string();
                self.emit(before, out);
                self.buf.drain(..pos + tag.len());
                self.inside = !self.inside;
                continue;
            }
            // Hold back a possible partial tag at the end.
            let keep = partial_suffix(&self.buf, tag);
            let cut = self.buf.len() - keep;
            let ready: String = self.buf[..cut].to_string();
            self.buf.drain(..cut);
            self.emit(ready, out);
            break;
        }
    }

    pub fn finish(&mut self, out: &mut dyn FnMut(Event)) {
        let rest = std::mem::take(&mut self.buf);
        self.emit(rest, out);
    }

    fn emit(&self, s: String, out: &mut dyn FnMut(Event)) {
        if s.is_empty() {
            return;
        }
        if self.inside {
            out(Event::Reasoning(s));
        } else {
            out(Event::Text(s));
        }
    }
}

/// Length of the longest suffix of `s` that is a proper prefix of `tag`.
pub fn partial_suffix(s: &str, tag: &str) -> usize {
    let max = tag.len().saturating_sub(1).min(s.len());
    for n in (1..=max).rev() {
        if s.is_char_boundary(s.len() - n) && tag.starts_with(&s[s.len() - n..]) {
            return n;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_think_tags_across_chunks() {
        let mut s = ThinkSplitter::default();
        let mut text = String::new();
        let mut think = String::new();
        let mut sink = |e: Event| match e {
            Event::Text(t) => text.push_str(&t),
            Event::Reasoning(t) => think.push_str(&t),
        };
        for c in ["Hi <thi", "nk>pondering", "</th", "ink> answer"] {
            s.push(c, &mut sink);
        }
        s.finish(&mut sink);
        assert_eq!(text, "Hi  answer");
        assert_eq!(think, "pondering");
    }

    #[test]
    fn parses_error_bodies() {
        let e = error_from_body(
            400,
            r#"{"error":{"message":"model does not support tools"}}"#,
        );
        assert!(e.tools_unsupported());
        let e = error_from_body(422, r#"{"detail":"bad"}"#);
        assert_eq!(e.message, "bad");
        let e = error_from_body(500, "");
        assert_eq!(e.message, "no details");
    }
}
