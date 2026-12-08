// Project:   grippo
// File:      tests/fixtures/dialect/js_oracle.js
// Purpose:   Run JavaScript's RegExp and String.replace over rows read from stdin
// Language:  JavaScript
//
// License:   Apache-2.0
// Copyright: (c) 2026 HYPERI PTY LIMITED

// Reads {"mode": "match" or "replace", "rows", "hays"} on stdin, writes each row with its answer.

"use strict";

const input = JSON.parse(require("fs").readFileSync(0, "utf8"));

/** The source and flags of a /source/flags literal. */
function split(literal) {
  const close = literal.lastIndexOf("/");
  if (!literal.startsWith("/") || close < 1) throw new SyntaxError("not a /source/flags literal");
  return [literal.slice(1, close), literal.slice(close + 1)];
}

/** UTF-8 byte offset of each UTF-16 index of `s`, -1 between the halves of a surrogate pair. */
function offsets(s) {
  const out = new Array(s.length + 1).fill(0);
  let bytes = 0;
  for (let i = 0; i < s.length; i++) {
    out[i] = bytes;
    const c = s.charCodeAt(i);
    if (c < 0x80) bytes += 1;
    else if (c < 0x800) bytes += 2;
    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) {
        out[i + 1] = -1;
        bytes += 4;
        i += 1;
      } else bytes += 3;
    } else bytes += 3;
  }
  out[s.length] = bytes;
  return out;
}

const astral = (s) => /[\ud800-\udbff][\udc00-\udfff]/.test(s);

function matches(row, hays) {
  let flags;
  let re;
  try {
    let source;
    [source, flags] = split(row.pattern);
    re = new RegExp(source, flags.includes("g") ? flags : flags + "g");
  } catch (e) {
    return { error: String(e.message) };
  }
  const unicode = flags.includes("u") || flags.includes("v");
  return {
    matches: hays.map((hay) => {
      // Without u, JavaScript reads a character outside the BMP as two units.
      if (!unicode && astral(hay)) return null;
      const at = offsets(hay);
      const spans = [];
      for (const m of hay.matchAll(re)) {
        spans.push([at[m.index], at[m.index + m[0].length]]);
      }
      return spans;
    }),
  };
}

function replace(row) {
  let re;
  try {
    const [source, flags] = split(row.pattern);
    re = new RegExp(source, flags);
  } catch (e) {
    return { error: String(e.message) };
  }
  return { out: row.hays.map((hay) => hay.replace(re, row.template)) };
}

const lines = [];
for (const row of input.rows) {
  const answer = input.mode === "match" ? matches(row, input.hays) : replace(row);
  const { matches: _m, out: _o, error: _e, ...rest } = row;
  lines.push(JSON.stringify({ ...rest, ...answer }));
}
const meta = { engine: `node ${process.version}, V8 ${process.versions.v8}` };
if (input.mode === "match") meta.hays = input.hays;
lines.push(JSON.stringify(meta));
process.stdout.write(lines.join("\n") + "\n");
