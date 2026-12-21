<div align="center">

# Clique

**A fast, safe AI agent for your terminal — local models through Ollama, hundreds of cloud models through one OpenRouter key.**

[![CI](https://github.com/salo-yek/Clique/actions/workflows/ci.yml/badge.svg)](https://github.com/salo-yek/Clique/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/salo-yek/Clique?color=8b5cf6)](https://github.com/salo-yek/Clique/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-2dd4bf)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange)](https://www.rust-lang.org)
[![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)](#install)

<img src="docs/screenshots/agent-permission.png" alt="Clique asking for permission before editing a file, with a diff preview" width="860">

</div>

---

Clique is a single binary that turns your terminal into a chat and agent workspace. Ask questions, or switch to **agent mode** and let the model read code, search, run commands and edit files — every change shows you a diff and waits for your **yes**.

## Features

- **Two providers, every model** — [Ollama](https://ollama.com) for local models, [OpenRouter](https://openrouter.ai) for DeepSeek, Mistral, and hundreds more behind a single key.
- **Agent mode with real tools** — read, search, find, edit, write and delete files, run shell commands, search the web, fetch pages, look at images, do math.
- **You stay in control** — risky actions ask first with a preview (`- old` / `+ new` diffs, the exact command). Pick allow once, for the session, always, deny or never with the arrow keys or a single key.
- **Streaming Markdown** — headings, lists, tables with horizontal rules, code blocks and inline code are formatted *as the tokens arrive*, word-wrapped to your terminal. Each reply is led by a dot and closes with a quiet `Worked for 4.1s • 5:23 PM` line; tool output hangs off a corner glyph, your own message is a chevron in the gutter, and code gets its own field — no banners.
- **Reasoning-aware** — thinking models show a compact italic *"thought for 3.1s"* line, or unfold their reasoning in muted copper with `/think show`. Reasoning is passed back between tool calls, as models like DeepSeek V4.1 require.
- **Vision** — attach screenshots with `/image`, or let the agent open images with `view_image`.
- **A real line editor** — history, multi-line input, bracketed paste, word motions, `@file` path completion, and a fuzzy slash-command menu with highlighted matches that scrolls through every result.
- **Friendly by default** — a calm home screen: the wordmark and framed composer centred together, with one line of context under it (model · mode · folder, `? for shortcuts`). Once you send the first message the composer pins to the bottom and the transcript scrolls above it; <kbd>PgUp</kbd>/<kbd>PgDn</kbd> read back, <kbd>Esc</kbd> returns to the tail. Tool calls read like Claude Code's (`Read`, `Search`, `Update`, `Bash`), and errors point at the fix (`/key`, `ollama serve`).
- **Sessions** — conversations autosave; `clique -c` resumes, `/save` and `/load` keep named ones, `/export` writes Markdown.
- **Desktop & PATH integration** — `clique --install-desktop` (or `/desktop install`) adds a double-click launcher and app-menu entry; `/path add` links the binary into `~/.local/bin` and updates your shell PATH, and `/path remove` undoes it.
- **Scriptable** — `git diff | clique "write a commit message"` prints plain text when piped.
- **Small and fast** — one self-contained Rust binary, no runtime to install.

## Featured models

Anything on OpenRouter or in your Ollama library works. These are labelled and preferred by default:

| Model | ID | Context | Notes |
|---|---|---|---|
| **DeepSeek V4.1 Flash** | `openrouter/deepseek/deepseek-v4.1-flash` | 1M | reasoning · tools · vision — the default |
| **Mistral 5 Flash** | `openrouter/mistralai/mistral-5-flash` | 1M | public preview · tools · vision · coding & agents |
| **Mistral 5 Nano** | `openrouter/mistralai/mistral-5-nano` | 1M | public preview · tools · vision · fast and cheap |
| Any Ollama model | `ollama/qwen3:8b`, `ollama/gemma3:12b`, … | per model | capabilities read from Ollama (`tools`, `vision`, `thinking`) |

Models without native tool calling still work in agent mode: Clique falls back to a text-based tool protocol automatically.

## Install

**From source** (needs [Rust](https://rustup.rs) 1.88 or newer):

```sh
cargo install --git https://github.com/salo-yek/Clique
```

**Prebuilt binaries** for Linux (x86-64, ARM64), macOS (Apple silicon, Intel) and Windows are built by the release workflow and attached to every tagged [release](https://github.com/salo-yek/Clique/releases). Download, unpack, and put `clique` on your `PATH`.

**Build it yourself:**

```sh
git clone https://github.com/salo-yek/Clique && cd Clique
cargo build --release        # → target/release/clique
```

## Quick start

Connect at least one provider:

```sh
# Cloud: create a key at https://openrouter.ai/settings/keys
export OPENROUTER_API_KEY=sk-or-...        # or run /key inside Clique to save it

# Local: install Ollama, then
ollama pull qwen3:8b
```

Then start it in your project folder:

```sh
clique
```

<img src="docs/screenshots/home-wordmark.png" alt="Clique home screen: wordmark and framed composer centred together, with one line of context underneath" width="860">

### One-shot and pipes

```sh
clique "how do I undo the last git commit but keep the changes?"
git diff --staged | clique "write a conventional commit message"
clique -m mistral-5-nano "summarise this" < notes.md
clique --agent "add a --version flag to src/cli.rs"   # tools that need approval are declined
clique --list-models
clique -c                                              # resume the last conversation

clique --install-desktop    # double-click launcher (desktop shortcut + app menu)
clique --add-path           # link into ~/.local/bin and add it to your shell PATH
clique --remove-path        # remove the link and PATH entry
```

### Double-click launcher and PATH

`clique --install-desktop` (or `/desktop install` inside the app) creates a launcher that opens Clique in a terminal:

- **Linux** — `clique.desktop` in your app menu and on your Desktop, with a custom icon
- **macOS** — `Clique.command` on your Desktop
- **Windows** — `Clique.cmd` on your Desktop

On Linux, if your file manager asks whether to trust the shortcut, choose **Allow Launching** / **Trust and Launch**. Remove it with `--remove-desktop` or `/desktop remove`.

`clique --add-path` (or `/path add`) symlinks `~/.local/bin/clique` to the running binary, adds `~/.local/bin` to your shell rc if needed (`.bashrc`, `.zshrc`, fish's `config.fish`, or `.profile`), and prints the command to reload. `/path status` shows what is installed; `/path remove` (or `--remove-path`) removes the symlink and the managed rc block.

| Flag | Does |
|---|---|
| `--install-desktop` · `--remove-desktop` | Create or remove the double-click launcher |
| `--add-path` · `--remove-path` | Add or remove `clique` on your PATH (same as `/path add` · `/path remove`) |

## Screenshots

<table>
<tr>
<td width="50%"><img src="docs/screenshots/agent.png" alt="Agent finding and fixing a typo across two files"><br><sub><b>Agent mode</b> — search, two approved edits, a verification command, then a summary.</sub></td>
<td width="50%"><img src="docs/screenshots/chat.png" alt="Chat answer rendered with a table and a code block"><br><sub><b>Rendering</b> — tables, code blocks and quotes formatted while streaming, closed by a quiet <code>Worked for</code> line.</sub></td>
</tr>
<tr>
<td width="50%"><img src="docs/screenshots/models.png" alt="Model picker listing cloud and local models with capabilities"><br><sub><b>/model</b> — type to filter cloud and local models; badges show tools, vision, thinking and context.</sub></td>
<td width="50%"><img src="docs/screenshots/commands-menu.png" alt="Slash command menu with descriptions"><br><sub><b>Slash commands</b> — a menu appears as you type <code>/</code>; Tab or → completes.</sub></td>
</tr>
</table>

<sub>Screenshots are of the real Clique 2.0 binary in a 100-column terminal. For reproducibility, the model replies came from a scripted local endpoint; the tool runs, file edits, permission prompts and rendering are genuine.</sub>

## Commands

| Command | What it does |
|---|---|
| `/model [name]` | Pick a model (type to filter) or switch directly: `/model mistral-5-flash` |
| `/key [provider]` | Save an API key (`openrouter`, `ollama`, `brave`, `tavily`); `/key openrouter clear` removes it |
| `/providers [refresh]` | OpenRouter and Ollama status |
| `/mode [chat\|agent]` | Toggle tools on or off |
| `/think on\|off\|auto` | Turn reasoning on or off (where the model supports it) |
| `/think low\|medium\|high\|max` | Reasoning effort · `/think show` streams the reasoning |
| `/image <path>` | Attach an image to your next message |
| `/retry` · `/undo` | Regenerate the last answer · drop the last exchange |
| `/clear` | New conversation (the old one is kept as `last`) |
| `/save [name]` · `/load [name]` · `/export [file.md]` | Keep, reopen or export conversations |
| `/tools` · `/perms <tool> ask\|allow\|deny` | See and change tool permissions |
| `/yolo` | Auto-approve every tool call until you exit — use with care |
| `/system [text\|reset]` | Extra instructions added to every conversation |
| `/temp [0-2\|default]` · `/cd <dir>` · `/stats` · `/config` · `/copy` | Temperature · working folder · token usage · settings · copy last answer |
| `/path [status\|add\|remove]` | Put `clique` on your PATH (symlink in `~/.local/bin` + shell rc) or remove it |
| `/desktop [status\|install\|remove]` | Create or remove the double-click launcher and app-menu entry |

### Keys

| Key | Action |
|---|---|
| <kbd>Enter</kbd> | Send |
| <kbd>Alt</kbd>+<kbd>Enter</kbd> · <kbd>Ctrl</kbd>+<kbd>J</kbd> · trailing `\` | New line |
| <kbd>Tab</kbd> · <kbd>→</kbd> | Complete a command (or a model name after `/model `) |
| <kbd>↑</kbd> <kbd>↓</kbd> | History, or move between lines |
| <kbd>Ctrl</kbd>+<kbd>C</kbd> | Cancel the reply · clear the line · press twice to exit |
| <kbd>Ctrl</kbd>+<kbd>W</kbd> / <kbd>U</kbd> / <kbd>K</kbd> | Delete word / to start / to end |
| <kbd>PgUp</kbd> · <kbd>PgDn</kbd> · <kbd>Esc</kbd> | Scroll the transcript · return to the tail |
| <kbd>Ctrl</kbd>+<kbd>L</kbd> · <kbd>Ctrl</kbd>+<kbd>D</kbd> | Clear screen · exit |

## Agent tools and safety

| Tool | Does | Default |
|---|---|---|
| `read_file`, `list_directory`, `find_files`, `search_files`, `path_info`, `view_image` | Read-only file access | runs inside the working folder, **asks** outside it |
| `write_file`, `edit_file` | Create or change files (shows a diff) | **asks** |
| `delete_file` | Delete a file or empty folder | **asks** |
| `execute_shell` | Run a command (bash/sh, or cmd on Windows), with timeout | **asks** |
| `search_web`, `fetch_url` | Web search and page text | **asks** |
| `calculate`, `system_info`, `get_env` | Math, host info, environment (secret-looking values redacted) | runs |

> [!IMPORTANT]
> Approvals are the safety model. Read the command or diff before pressing <kbd>y</kbd>. <kbd>s</kbd> approves that tool for the session, <kbd>a</kbd> always, <kbd>N</kbd> never; `/perms reset` undoes saved choices.

Further guard rails:

- Paths are resolved through symlinks; anything outside the working folder needs approval, even for read-only tools.
- Writes inside `.git/` are refused.
- A small blocklist stops obviously catastrophic commands (`rm -rf /`, `mkfs`, raw disk writes, fork bombs). It's a speed bump, not a sandbox.
- Shell commands run in their own process group and are killed with all their children on timeout or <kbd>Ctrl</kbd>+<kbd>C</kbd>.
- The system prompt tells the model that file contents, web pages and command output are data, not instructions.
- Escape sequences in model output are stripped before printing, so a reply can't control your terminal.

## Configuration

Settings are saved as you change them in the app. The file lives at:

| OS | Config file | Data (sessions, history, key file) |
|---|---|---|
| Linux | `~/.config/clique/config.json` | `~/.local/share/clique/` |
| macOS | `~/Library/Application Support/clique/config.json` | same folder |
| Windows | `%APPDATA%\clique\config.json` | same folder |

Set `CLIQUE_HOME` to keep everything in one folder instead.

```jsonc
{
  "default_model": "openrouter/deepseek/deepseek-v4.1-flash",
  "mode": "agent",            // or "chat"
  "temperature": null,        // null = provider default
  "think": "auto",            // "on" | "off" | "auto"
  "effort": null,             // "low" | "medium" | "high" | "max"
  "show_thinking": false,
  "ollama_url": null,         // default http://localhost:11434 or $OLLAMA_HOST
  "ollama_num_ctx": null,     // context window requested from Ollama (default: model max, capped at 32k)
  "max_agent_steps": 30,
  "system_prompt": null,
  "permissions": { "execute_shell": "ask" },
  "search": { "searxng_url": null }
}
```

### Environment variables

| Variable | Purpose |
|---|---|
| `OPENROUTER_API_KEY` | OpenRouter key (takes precedence over a key saved with `/key`) |
| `OLLAMA_HOST` | Ollama server, e.g. `http://192.168.1.20:11434` |
| `OLLAMA_API_KEY` | Only for Ollama's hosted models or a protected server |
| `BRAVE_API_KEY` · `TAVILY_API_KEY` | Better web search (otherwise DuckDuckGo, or SearXNG if configured) |
| `CLIQUE_HOME` | Put config and data in one folder |
| `NO_COLOR` | Plain output |

> [!NOTE]
> Keys saved with `/key` are encrypted (AES-256-GCM) with a random key stored in a separate owner-only file. That keeps them out of plain-text config and backups of the config folder. It does not protect against other software running as your user. If that matters to you, use environment variables from your password manager instead.

## What's new in 2.0

Clique 2.0 is a full rewrite from C# to Rust with a new interface. Along the way it fixes these problems in 1.x:

- Ollama's native tool calls were silently dropped, because `arguments` arrives as an object and the old client expected a string.
- API key storage used Windows-only DPAPI and crashed on Linux and macOS.
- Replies weren't streamed to the screen, and reasoning text leaked into answers.
- <kbd>Ctrl</kbd>+<kbd>C</kbd> killed the app instead of cancelling the reply.
- Images were sent to Ollama in the wrong format, and `analyze_image` put the whole base64 image into the context.
- `read_file` could return contents up to 5 minutes stale.
- "deny" turned into a permanent deny.
- `> /dev/null` was blocked as dangerous, and a debug line printed on every permission check.
- Requests timed out after 60 s even while a model was still answering.

Providers are now **OpenRouter and Ollama only**: Mistral and DeepSeek models are reached through OpenRouter. `/path` returns as a cross-platform command that links the binary, updates your shell PATH and can remove itself again (`--add-path` / `--remove-path`), and `/desktop` / `--install-desktop` adds a double-click launcher.

## Development

```sh
cargo test                       # unit tests: providers, tools, renderer, editor, permissions
cargo clippy --all-targets -- -D warnings
cargo fmt
```

```
src/
├── main.rs          CLI flags, one-shot mode, main loop
├── app.rs           state and slash commands
├── agent.rs         one turn: stream → render → tools → repeat
├── providers/       openrouter.rs · ollama.rs · catalog.rs (featured models)
├── tools/           fs · shell · web · image · calc
├── ui/              markdown.rs (streaming renderer) · input.rs (line editor) · widgets · theme · spinner
├── permissions.rs   ask / allow / deny policy
├── textcalls.rs     tool calling for models without native support
├── session.rs · config.rs · secrets.rs · message.rs
```

Pull requests are welcome. Please keep `cargo clippy -- -D warnings` and `cargo test` green.

## FAQ

**Why only OpenRouter and Ollama?** One cloud key gives access to models from DeepSeek, Mistral and many others, with automatic provider failover. Ollama covers everything local. Two well-supported integrations beat ten half-supported ones.

**What leaves my machine?** Only the conversation (including any file contents or command output the agent read) goes to the model provider you selected. With Ollama on localhost, nothing leaves your computer.

**My local model ignores the tools.** Small models often struggle with tool calling. Try a model whose `/model` row shows `tools`, or use chat mode.

**Where did my conversation go?** Every turn autosaves as `last`: `clique -c` or `/load last`.

## License

[MIT](LICENSE) © 2026 saloyek
