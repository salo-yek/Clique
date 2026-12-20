//! Persistent settings, stored as JSON in the platform config directory.

use crate::permissions::Perm;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Chat,
    #[default]
    Agent,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Chat => "chat",
            Mode::Agent => "agent",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum ThinkMode {
    /// Let the provider/model decide.
    #[default]
    Auto,
    On,
    Off,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SearchConfig {
    /// SearXNG instance base URL (uses its JSON API).
    pub searxng_url: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// `provider/model`, e.g. `openrouter/deepseek/deepseek-v4.1-flash` or `ollama/qwen3:8b`.
    pub default_model: Option<String>,
    pub mode: Mode,
    /// `None` = provider default (some reasoning models reject custom temperatures).
    pub temperature: Option<f32>,
    pub think: ThinkMode,
    /// Reasoning effort hint: low / medium / high / max (provider dependent).
    pub effort: Option<String>,
    /// Stream reasoning text to the terminal instead of a compact spinner.
    pub show_thinking: bool,
    pub ollama_url: Option<String>,
    /// Override the OpenRouter endpoint (rarely needed).
    pub openrouter_url: Option<String>,
    /// Context window requested from Ollama (it silently defaults to a few thousand tokens).
    pub ollama_num_ctx: Option<u64>,
    pub max_agent_steps: usize,
    /// Rough history budget in characters before old turns are dropped.
    pub max_history_chars: usize,
    pub system_prompt: Option<String>,
    pub permissions: BTreeMap<String, Perm>,
    pub search: SearchConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            default_model: None,
            mode: Mode::Agent,
            temperature: None,
            think: ThinkMode::Auto,
            effort: None,
            show_thinking: false,
            ollama_url: None,
            openrouter_url: None,
            ollama_num_ctx: None,
            max_agent_steps: 30,
            max_history_chars: 400_000,
            system_prompt: None,
            permissions: BTreeMap::new(),
            search: SearchConfig::default(),
        }
    }
}

pub fn config_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("CLIQUE_HOME") {
        return PathBuf::from(dir);
    }
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("clique")
}

pub fn data_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("CLIQUE_HOME") {
        return PathBuf::from(dir);
    }
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("clique")
}

impl Config {
    fn path() -> PathBuf {
        config_dir().join("config.json")
    }

    pub fn load() -> Config {
        let path = Self::path();
        match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_else(|e| {
                eprintln!("warning: ignoring invalid {}: {e}", path.display());
                Config::default()
            }),
            Err(_) => Config::default(),
        }
    }

    pub fn save(&self) -> Result<()> {
        let path = Self::path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let text = serde_json::to_string_pretty(self)?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }
}
