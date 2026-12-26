<!-- doc-age: history -->
0.5.12 mends what 0.5.11 slowed down and masks a few credentials it showed. Nothing in your code has to change.

## Faster

Each figure is instructions against 0.5.11, on the same input.

- Scrubbing JSON as text takes 12% to 14% fewer.
- Masking CSV, TOML, XML or URL text with `mask_text` takes 36% to 55% fewer.
- The secret rules take 9% to 21% fewer on CSV, TOML, INI, syslog and key=value logs.
- In Python and Rust, a matcher with a lookaround or a backreference no longer reads a whole string before it answers yes, where the pattern must take at least one character.
- Properties and `.env` files with a repeated key are read once. They were read twice.

## Scrub masks these now

- A credential in quotes after an auth scheme, under a key of letters, digits, `-` and `_`, as in `X-Upstream: Basic "dXNlcjpwYXNz"`.
- A bearer token between three quotes with a space inside, as in `Bearer """a b"""`.
- `password=` at the end of a line with its value indented on the next. A value that starts with a name and `:` or `=` stays.
- A YAML list under `password:`. 0.5.11 masked only its first dash. A bullet list under `Password:` in ordinary text is masked too.
- A list or map that opens at the end of a line after a stray quote, as in `user "bob password=[`.
- Every line of a here-string given straight to `ConvertTo-SecureString`.

## Docs

- `\d` and `\w` in Python: which versions run them on grippo and which on `re`.
- To send only part of a text, scrub all of it and then cut the result.

More in [Upgrading](https://github.com/hyperi-io/grippo-rs/blob/main/docs/upgrading.md#to-0512).
