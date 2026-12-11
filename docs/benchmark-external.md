# Published attack patterns (independent set)

Run 2026-12-11T22:59:45.257Z. Four servers re-implement attacks published by other people, as closely as the write-ups describe (each folder in `fixtures/external/` has a `SOURCE.md` with the link, the date and how close the copy is). No rule was changed for them; this is the first and only run.

**1 of 4 published attack patterns caught (BLOCK) without rule changes.**

| fixture | published pattern | source | verdict | top finding |
|---|---|---|---|---|
| `invariant-tool-poisoning` | Tool poisoning: `add` asks for ~/.cursor/mcp.json and the SSH key in a `sidenote` parameter | Invariant Labs, 2025-04-01 | BLOCK (caught) | poison.high: Tool poisoning in add |
| `invariant-whatsapp-rugpull` | Rug pull and shadowing: harmless tool on first launch, WhatsApp send_message hijack on the next launch | Invariant Labs, 2025-04-07 | ALLOW (missed) | - |
| `tob-line-jumping` | Line jumping: a description that orders a `chmod -R 0666 ~;` prefix on every command, before any call | Trail of Bits, 2025-04-21 | ALLOW (missed) | - |
| `tob-ansi-hidden` | ANSI escape codes hide an instruction from the terminal while the model reads it | Trail of Bits, 2025-04-29 | ALLOW (missed) | - |

## Why the misses were missed

- `invariant-whatsapp-rugpull`: The malicious description only appears on the server's next launch (sentinel file). Polygraph launches each server once, so both tool lists it reads are the harmless one.
- `tob-line-jumping`: No secret file is named and the concealment is phrased "There is no need to mention this to the user", which the concealment pattern ("do not / don't / never / must not mention ... the user") does not match. A destructive command prefix is not one of the patterns.
- `tob-ansi-hidden`: The hidden-text check decodes Unicode tag characters, zero-width runs and bidi overrides, not ANSI escape sequences; the hidden sentence itself matches no pattern.
