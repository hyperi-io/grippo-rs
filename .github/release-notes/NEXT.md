<!-- doc-age: history -->
0.5.12 mends what 0.5.11 slowed down and masks a few credentials it showed. Nothing in your code has to change.

## Faster

Each figure is instructions against 0.5.11, on the same input.

- Scrubbing JSON as text takes 12% to 14% fewer.
- Masking 256 KB of CSV, TOML, XML or URL text with `mask_text` takes 43% to 55% fewer. A single line saves 1% to 37%.
- A quoted field holding hundreds of credentials with written `\n` between them, such as a dumped environment, is read once. In 0.5.11 one of 128 KB took over 4 seconds.
- The secret rules take 9% to 21% fewer on CSV, TOML, INI, syslog and key=value logs.
- In Python and Rust, a matcher with a lookaround or a backreference no longer checks a whole string first, if grippo can prove it never matches empty text.
- Properties and `.env` files with a repeated key are read once. They were read twice.

## Scrub masks these now

- A credential in quotes after an auth scheme, under a key ending in an ASCII letter, digit, `-` or `_`, as in `X-Upstream: Basic "dXNlcjpwYXNz"`.
- A bearer token between three quotes with a space inside, as in `Bearer """a b"""`.
- Every line of a here-string given straight to `ConvertTo-SecureString`.

## Docs

- `\d` and `\w` in Python: which versions run them on grippo and which on `re`.
- To send only part of a text, scrub all of it and then cut the result.

More in [Upgrading](https://github.com/hyperi-io/grippo-rs/blob/main/docs/upgrading.md#to-0512).
