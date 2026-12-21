//! Built-in knowledge about notable models: friendly names and capabilities. OpenRouter's
//! live listing is always preferred; these entries label it, and keep the headline models
//! selectable when the listing endpoint can't be reached.
//!
//! Sources (December 2026):
//!   Mistral 5 Flash / Nano — Mistral release notes 2026-12-17 (public preview); OpenRouter
//!     ids mistralai/mistral-5-flash and mistralai/mistral-5-nano
//!   DeepSeek V4.1 Flash — openrouter.ai/deepseek/deepseek-v4.1-flash (1,048,576 context,
//!     text + image input, reasoning, tool calling)

use super::{Caps, ModelInfo};

struct Known {
    provider: &'static str,
    id: &'static str,
    label: &'static str,
    tools: bool,
    vision: bool,
    thinking: bool,
    context: u64,
    note: &'static str,
}

const KNOWN: &[Known] = &[
    Known {
        provider: "openrouter",
        id: "deepseek/deepseek-v4.1-flash",
        label: "DeepSeek V4.1 Flash",
        tools: true,
        vision: true,
        thinking: true,
        context: 1_048_576,
        note: "fast reasoning · multimodal",
    },
    Known {
        provider: "openrouter",
        id: "mistralai/mistral-5-flash",
        label: "Mistral 5 Flash",
        tools: true,
        vision: true,
        thinking: false,
        context: 1_000_000,
        note: "preview · 422B MoE · coding & agents",
    },
    Known {
        provider: "openrouter",
        id: "mistralai/mistral-5-nano",
        label: "Mistral 5 Nano",
        tools: true,
        vision: true,
        thinking: false,
        context: 1_000_000,
        note: "preview · 95B MoE · fast & cheap",
    },
];

fn caps(k: &Known) -> Caps {
    Caps {
        tools: Some(k.tools),
        vision: Some(k.vision),
        thinking: Some(k.thinking),
        context: Some(k.context),
    }
}

/// Label live models and promote known ones.
pub fn enrich(provider: &str, models: &mut [ModelInfo]) {
    for m in models.iter_mut() {
        if let Some(k) = KNOWN
            .iter()
            .find(|k| k.provider == provider && k.id == m.id)
        {
            m.label = Some(k.label.into());
            m.note = Some(k.note.into());
            m.featured = true;
            // Catalog facts are more specific than heuristics, but live data wins
            // where the provider actually reports a capability.
            let mut c = m.caps.clone();
            c.merge_missing(&caps(k));
            m.caps = c;
        } else {
            let mut c = m.caps.clone();
            c.merge_missing(&heuristic_caps(&m.id));
            m.caps = c;
            // "Mistral: Mistral Large" → "Mistral Large"
            if let Some(l) = m.label.as_mut() {
                if let Some((_, rest)) = l.split_once(": ") {
                    *l = rest.to_string();
                }
            }
        }
    }
}

pub fn offline_models(provider: &str) -> Vec<ModelInfo> {
    KNOWN
        .iter()
        .filter(|k| k.provider == provider)
        .map(|k| ModelInfo {
            provider: provider.into(),
            id: k.id.into(),
            label: Some(k.label.into()),
            caps: caps(k),
            note: Some(k.note.into()),
            featured: true,
            offline: true,
        })
        .collect()
}

pub fn known_caps(provider: &str, id: &str) -> Option<Caps> {
    KNOWN
        .iter()
        .find(|k| k.provider == provider && k.id == id)
        .map(caps)
}

/// Conservative name-based guesses; `None` means unknown, not "no".
pub fn heuristic_caps(id: &str) -> Caps {
    let s = id.to_lowercase();
    let has = |xs: &[&str]| xs.iter().any(|x| s.contains(x));
    Caps {
        tools: None,
        vision: has(&[
            "vision",
            "-vl",
            "vl-",
            "pixtral",
            "llava",
            "moondream",
            "minicpm-v",
        ])
        .then_some(true),
        thinking: has(&["reason", "think", "magistral", "-r1", "qwq"]).then_some(true),
        context: None,
    }
}

/// Model ids that are clearly not chat models (embeddings, audio, image generation…).
pub fn is_non_chat(id: &str) -> bool {
    let s = id.to_lowercase();
    [
        "embed",
        "tts",
        "whisper",
        "dall-e",
        "moderation",
        "transcribe",
        "audio",
        "realtime",
        "image-",
        "-image",
        "imagen",
        "rerank",
        "ocr",
        "veo",
        "babbage",
        "davinci",
        "-search-",
    ]
    .iter()
    .any(|x| s.contains(x))
}

/// Preferred defaults when no model is configured, best first.
pub const DEFAULT_PREFERENCE: &[(&str, &str)] = &[
    ("openrouter", "deepseek/deepseek-v4.1-flash"),
    ("openrouter", "mistralai/mistral-5-flash"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enriches_known_models() {
        let mut v = vec![ModelInfo {
            provider: "openrouter".into(),
            id: "deepseek/deepseek-v4.1-flash".into(),
            label: None,
            caps: Caps::default(),
            note: None,
            featured: false,
            offline: false,
        }];
        enrich("openrouter", &mut v);
        assert_eq!(v[0].label.as_deref(), Some("DeepSeek V4.1 Flash"));
        assert!(v[0].featured);
        assert_eq!(v[0].caps.vision, Some(true));
    }

    #[test]
    fn filters_non_chat() {
        assert!(is_non_chat("mistralai/mistral-embed-2312"));
        assert!(is_non_chat("text-embedding-3-large"));
        assert!(!is_non_chat("mistralai/mistral-5-flash"));
    }
}
