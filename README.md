# libmailsanitize

An HTML email sanitizer in Rust built on [ammonia](https://crates.io/crates/ammonia), [lightningcss](https://crates.io/crates/lightningcss), and [html5ever](https://crates.io/crates/html5ever). Takes a decoded HTML email part and returns either a sanitized HTML document (light, dark, or high-contrast themed) or a bounded plain-text fallback, alongside a manifest of links, hidden text counts, and image references.

## What it does

- **Allowlist HTML and CSS sanitizing:** strips scripts, forms, frames, SVG, MathML, event handlers, and unsafe CSS (`position`, `z-index`, `content`, `var()`, `image-set()`, unparsable CSS), then re-parses the output with html5ever as a fail-closed check.
- **No direct network image loads:** rewrites `cid:`, remote `http(s)`, and inline `data:` PNG/JPEG images to caller-resolved resource IDs and returns their metadata or decoded bytes in the manifest.
- **Theme support:** light, dark (`Theme::Dark`, `Theme::DarkStrict`), and fixed high-contrast palettes (`Theme::HighContrast`, `Theme::HighContrastDark`).
- **Independent text fallback:** linear-time tokenizer-only fallback that tracks hidden text and deceptive link text without sharing the sanitizer tree builder.

## Usage

```rust
use mailsanitize::{Config, Theme, cid_resource_id, sanitize, text};

let cfg = Config { resource_scheme: "app-resource", truncated_mark: "[truncated]" };
let ids = vec![cid_resource_id(b"logo@example.com")];
let out = sanitize(html, Theme::Dark, ids, &cfg);
let fallback = text(html, &cfg);
```

No `unsafe` code (`#![forbid(unsafe_code)]`) and no filesystem or network syscalls, so it fits inside a strict seccomp or Landlock sandbox.

## Testing

```sh
tools/container.sh tools/gate.sh            # fmt, clippy, test, fuzz, audit
tools/container.sh tools/gate.sh test       # unit + corpus tests only
```

## Reference

See [`docs/reference.md`](docs/reference.md) for the full output contract, resource limits, high-contrast palette values, corpus layout, and advisories ([`docs/advisories/MAILSANITIZE-2026-001.md`](docs/advisories/MAILSANITIZE-2026-001.md)).

## Security and licence

Report security issues privately as described in [`SECURITY.md`](SECURITY.md). This repository is not accepting pull requests or issues at this time.

MIT ([`LICENSE`](LICENSE)). See [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).
