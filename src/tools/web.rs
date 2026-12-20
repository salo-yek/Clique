//! Web search and page fetching.
//!
//! Search backends, first configured wins: Brave Search API (`BRAVE_API_KEY`),
//! Tavily (`TAVILY_API_KEY`), a SearXNG instance (`search.searxng_url` in config),
//! then DuckDuckGo's HTML endpoint as a keyless fallback.

use super::{arg_str, arg_u64, Ctx, Output};
use futures_util::StreamExt;
use regex::Regex;
use serde_json::{json, Value};
use std::sync::OnceLock;
use std::time::Duration;

const BROWSER_UA: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";

#[derive(Debug, Clone)]
pub struct Hit {
    pub title: String,
    pub url: String,
    pub snippet: String,
}

pub async fn search(args: &Value, ctx: &Ctx) -> Output {
    let Some(query) = arg_str(args, "query")
        .map(str::trim)
        .filter(|q| !q.is_empty())
    else {
        return Output::err("missing 'query'");
    };
    let count = arg_u64(args, "count").unwrap_or(6).clamp(1, 10) as usize;
    let mut errors = Vec::new();

    let mut attempts: Vec<(&str, Result<Vec<Hit>, String>)> = Vec::new();
    if let Some(key) = &ctx.brave_key {
        attempts.push(("brave", brave(&ctx.client, key, query, count).await));
    } else if let Some(key) = &ctx.tavily_key {
        attempts.push(("tavily", tavily(&ctx.client, key, query, count).await));
    } else if let Some(url) = &ctx.searxng_url {
        attempts.push(("searxng", searxng(&ctx.client, url, query, count).await));
    }
    if attempts
        .iter()
        .all(|(_, r)| r.as_ref().map(|v| v.is_empty()).unwrap_or(true))
    {
        attempts.push(("duckduckgo", duckduckgo(&ctx.client, query, count).await));
    }
    for (engine, res) in attempts {
        match res {
            Ok(hits) if !hits.is_empty() => {
                let mut text = format!("Results for \"{query}\" (via {engine}):\n");
                for (i, h) in hits.iter().take(count).enumerate() {
                    text.push_str(&format!("\n{}. {}\n   {}\n", i + 1, h.title, h.url));
                    if !h.snippet.is_empty() {
                        text.push_str(&format!("   {}\n", h.snippet));
                    }
                }
                let n = hits.len().min(count);
                return Output::ok(text, format!("{n} results · {engine}"));
            }
            Ok(_) => errors.push(format!("{engine}: no results")),
            Err(e) => errors.push(format!("{engine}: {e}")),
        }
    }
    Output::err(format!(
        "web search failed ({}). Set BRAVE_API_KEY or TAVILY_API_KEY, or configure a SearXNG URL, for reliable search.",
        errors.join("; ")
    ))
}

async fn brave(client: &reqwest::Client, key: &str, q: &str, n: usize) -> Result<Vec<Hit>, String> {
    let v: Value = client
        .get("https://api.search.brave.com/res/v1/web/search")
        .query(&[("q", q), ("count", &n.to_string())])
        .header("X-Subscription-Token", key)
        .header("Accept", "application/json")
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    Ok(collect_hits(
        v.pointer("/web/results"),
        "title",
        "url",
        "description",
    ))
}

async fn tavily(
    client: &reqwest::Client,
    key: &str,
    q: &str,
    n: usize,
) -> Result<Vec<Hit>, String> {
    let v: Value = client
        .post("https://api.tavily.com/search")
        .bearer_auth(key)
        .json(&json!({"query": q, "max_results": n}))
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    Ok(collect_hits(v.get("results"), "title", "url", "content"))
}

async fn searxng(
    client: &reqwest::Client,
    base: &str,
    q: &str,
    _n: usize,
) -> Result<Vec<Hit>, String> {
    let v: Value = client
        .get(format!("{}/search", base.trim_end_matches('/')))
        .query(&[("q", q), ("format", "json")])
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    Ok(collect_hits(v.get("results"), "title", "url", "content"))
}

fn collect_hits(arr: Option<&Value>, t: &str, u: &str, s: &str) -> Vec<Hit> {
    arr.and_then(|a| a.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|r| {
                    Some(Hit {
                        title: strip_tags(r.get(t)?.as_str()?),
                        url: r.get(u)?.as_str()?.to_string(),
                        snippet: strip_tags(r.get(s).and_then(|x| x.as_str()).unwrap_or("")),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

async fn duckduckgo(client: &reqwest::Client, q: &str, n: usize) -> Result<Vec<Hit>, String> {
    let html = client
        .post("https://html.duckduckgo.com/html/")
        .header("User-Agent", BROWSER_UA)
        .header("Accept", "text/html")
        .header("Accept-Language", "en-US,en;q=0.9")
        .form(&[("q", q), ("kl", "wt-wt")])
        .timeout(Duration::from_secs(15))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .text()
        .await
        .map_err(|e| e.to_string())?;
    let hits = parse_ddg(&html, n);
    if hits.is_empty() && html.contains("anomaly") {
        return Err("rate limited (bot check)".into());
    }
    Ok(hits)
}

pub fn parse_ddg(html: &str, n: usize) -> Vec<Hit> {
    static LINK: OnceLock<Regex> = OnceLock::new();
    static SNIP: OnceLock<Regex> = OnceLock::new();
    let link = LINK.get_or_init(|| {
        Regex::new(r#"(?s)<a[^>]*class="result__a"[^>]*href="([^"]+)"[^>]*>(.*?)</a>"#).unwrap()
    });
    let snip = SNIP.get_or_init(|| {
        Regex::new(r#"(?s)class="result__snippet"[^>]*>(.*?)</(?:a|div|td)>"#).unwrap()
    });
    let snippets: Vec<String> = snip
        .captures_iter(html)
        .map(|c| strip_tags(&c[1]))
        .collect();
    let mut out: Vec<Hit> = Vec::new();
    for (i, c) in link.captures_iter(html).enumerate() {
        let url = decode_ddg_url(&c[1]);
        if !url.starts_with("http")
            || url.contains("duckduckgo.com/y.js")
            || out.iter().any(|h| h.url == url)
        {
            continue;
        }
        out.push(Hit {
            title: strip_tags(&c[2]),
            url,
            snippet: snippets.get(i).cloned().unwrap_or_default(),
        });
        if out.len() >= n {
            break;
        }
    }
    out
}

fn decode_ddg_url(href: &str) -> String {
    let href = html_escape::decode_html_entities(href);
    if let Some(pos) = href.find("uddg=") {
        let rest = &href[pos + 5..];
        let end = rest.find('&').unwrap_or(rest.len());
        return percent_decode(&rest[..end]);
    }
    if let Some(s) = href.strip_prefix("//") {
        return format!("https://{s}");
    }
    href.to_string()
}

pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && s.is_char_boundary(i + 3) {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn strip_tags(s: &str) -> String {
    static TAG: OnceLock<Regex> = OnceLock::new();
    let tag = TAG.get_or_init(|| Regex::new(r"(?s)<[^>]*>").unwrap());
    let t = tag.replace_all(s, "");
    let t = html_escape::decode_html_entities(&t);
    t.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Convert an HTML document into readable plain text.
pub fn html_to_text(html: &str) -> (Option<String>, String) {
    static TITLE: OnceLock<Regex> = OnceLock::new();
    static DROP: OnceLock<Regex> = OnceLock::new();
    static BLOCK: OnceLock<Regex> = OnceLock::new();
    static LI: OnceLock<Regex> = OnceLock::new();
    static HEAD: OnceLock<Regex> = OnceLock::new();
    let title = TITLE
        .get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap())
        .captures(html)
        .map(|c| strip_tags(&c[1]))
        .filter(|t| !t.is_empty());
    let drop = DROP.get_or_init(|| {
        Regex::new(r"(?is)<(script|style|noscript|svg|head|template|iframe|nav|footer|form)\b.*?</(script|style|noscript|svg|head|template|iframe|nav|footer|form)>|<!--.*?-->").unwrap()
    });
    let t = drop.replace_all(html, " ");
    let t = HEAD
        .get_or_init(|| Regex::new(r"(?i)<h([1-6])[^>]*>").unwrap())
        .replace_all(&t, |c: &regex::Captures| {
            format!("\n\n{} ", "#".repeat(c[1].parse().unwrap_or(2)))
        });
    let t = LI
        .get_or_init(|| Regex::new(r"(?i)<li[^>]*>").unwrap())
        .replace_all(&t, "\n- ");
    let t = BLOCK
        .get_or_init(|| {
            Regex::new(
                r"(?i)<br\s*/?>|</(p|div|section|article|h[1-6]|tr|table|ul|ol|pre|blockquote)>",
            )
            .unwrap()
        })
        .replace_all(&t, "\n");
    static TAG: OnceLock<Regex> = OnceLock::new();
    let t = TAG
        .get_or_init(|| Regex::new(r"(?s)<[^>]*>").unwrap())
        .replace_all(&t, "");
    let t = html_escape::decode_html_entities(&t);
    let mut out = String::new();
    let mut blank = 0;
    for line in t.lines() {
        let l = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if l.is_empty() {
            blank += 1;
            if blank == 1 && !out.is_empty() {
                out.push('\n');
            }
        } else {
            blank = 0;
            out.push_str(&l);
            out.push('\n');
        }
    }
    (title, out.trim().to_string())
}

pub async fn fetch(args: &Value, ctx: &Ctx) -> Output {
    let Some(url) = arg_str(args, "url").map(str::trim) else {
        return Output::err("missing 'url'");
    };
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Output::err("only http(s) URLs are supported");
    }
    let max = arg_u64(args, "max_chars")
        .unwrap_or(20_000)
        .clamp(500, 100_000) as usize;
    let resp = match ctx
        .client
        .get(url)
        .header("User-Agent", BROWSER_UA)
        .header(
            "Accept",
            "text/html,application/xhtml+xml,text/plain,application/json;q=0.9,*/*;q=0.5",
        )
        .timeout(Duration::from_secs(25))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return Output::err(format!("request failed: {e}")),
    };
    let status = resp.status();
    let final_url = resp.url().to_string();
    let ctype = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_lowercase();
    if [
        "image/",
        "audio/",
        "video/",
        "application/pdf",
        "application/zip",
        "application/octet-stream",
    ]
    .iter()
    .any(|t| ctype.starts_with(t))
    {
        return Output::err(format!("{ctype} content can't be shown as text"));
    }
    let mut body = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(c) => {
                body.extend_from_slice(&c);
                if body.len() > 5 * 1024 * 1024 {
                    break;
                }
            }
            Err(e) => return Output::err(format!("download failed: {e}")),
        }
    }
    let raw = String::from_utf8_lossy(&body);
    let (title, mut text) = if ctype.contains("html") || raw.trim_start().starts_with('<') {
        html_to_text(&raw)
    } else {
        (None, raw.into_owned())
    };
    let full = text.chars().count();
    if full > max {
        text = text.chars().take(max).collect();
        text.push_str(&format!(
            "\n\n[truncated: showing {max} of {full} characters]"
        ));
    }
    let head = format!(
        "URL: {final_url}\nStatus: {}\n{}\n",
        status.as_u16(),
        title
            .as_deref()
            .map(|t| format!("Title: {t}\n"))
            .unwrap_or_default()
    );
    let summary = format!(
        "{} · {}",
        status.as_u16(),
        title.unwrap_or_else(|| format!("{} chars", full.min(max)))
    );
    Output {
        ok: status.is_success(),
        content: format!("{head}{text}"),
        summary,
        image: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_duckduckgo_html() {
        let html = r#"
        <div class="result"><h2><a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fa%3Fb%3D1&amp;rut=x">Example <b>A</b></a></h2>
        <a class="result__snippet" href="x">Snippet &amp; more</a></div>
        <div class="result"><h2><a rel="nofollow" class="result__a" href="https://rust-lang.org/">Rust</a></h2>
        <a class="result__snippet" href="y">Fast</a></div>"#;
        let hits = parse_ddg(html, 5);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].url, "https://example.com/a?b=1");
        assert_eq!(hits[0].title, "Example A");
        assert_eq!(hits[0].snippet, "Snippet & more");
    }

    #[test]
    fn html_to_text_drops_scripts() {
        let (t, body) = html_to_text("<html><head><title>Hi &amp; bye</title><script>evil()</script></head><body><h1>Head</h1><p>One</p><ul><li>a</li><li>b</li></ul></body></html>");
        assert_eq!(t.as_deref(), Some("Hi & bye"));
        assert!(!body.contains("evil"));
        assert!(body.contains("# Head"));
        assert!(body.contains("- a"));
    }

    #[test]
    fn percent() {
        assert_eq!(percent_decode("a%20b%2Fc"), "a b/c");
        assert_eq!(percent_decode("100%"), "100%");
    }
}
