# Convert

Field text turned into a typed value: an integer, a float at single or double precision, a boolean or an IP address. Each call borrows the text and allocates nothing, except `java::format_double`, which writes a number and returns a `String`.

The calls sit in these modules:

| Module | Feature | Source | Entry points |
| --- | --- | --- | --- |
| `grippo::convert` | `convert` | `crates/grippo/src/sub/text/convert.rs` | `parse_*`, the `Value` calls, `narrow`, `truncate` |
| `grippo::convert::java` | `convert` | `crates/grippo/src/sub/text/convert/java.rs` | `parse_*`, `decode`, `format_double`, `trim` |
| `grippo::number` | `parse`, `record` or `time` | `crates/grippo/src/sub/core/number.rs` | `NumberReading::read`, [`Number`](#number-readings) |

```rust
use grippo::convert::{Width, parse_float, parse_int, truncate};

assert_eq!(parse_int(" 0x1F "), Ok(31));
assert_eq!(parse_int("0080"), Ok(80));
assert_eq!(parse_float("0.1", Width::Single), Ok(0.1));
assert_eq!(truncate(2.7), Ok(2));
```

Each call reads and rejects as follows:

| Call | Trims whitespace | Reads | Rejects |
| --- | --- | --- | --- |
| `parse_int(text)` | yes | `0x` then hex digits, else a signed decimal | a fraction, an exponent, `_`, a number past `i64` |
| `parse_int_as(text, syntax)` | no | the form `syntax` names | what that form doesn't read, a number past `i64` |
| `parse_float(text, width)` | yes | what Rust's `f64` and `f32` parsers read | hex, a `f` suffix, a decimal comma |
| `parse_bool(text)` | yes | `true` or `false` in any ASCII case | everything else, `1` and `t` included |
| `parse_bool_words(text)` | yes | `true`, `yes`, `on`, `1`, `false`, `no`, `off` or `0` in any ASCII case | everything else, `y` and `t` included |
| `parse_ip(text)` | yes | dotted IPv4 and IPv6, as Rust's `IpAddr` parser reads them | leading zeros in IPv4, an IPv6 zone, brackets, a port |
| `narrow(value, width)` | - | an `f64` held at `width` | never fails |
| `truncate(value)` | - | an `f64` cut toward zero to an `i64` | `NaN`, an infinity, anything outside `i64` |

`parse_int` never reads a leading `0` as octal, so a port written `0080` is 80 and `010` is 10. It reads hex digits of either case and rejects `0X`, `-0x1F` and `0x-1F`.

`parse_int_as(text, syntax)` trims nothing and reads the form an `IntSyntax` names. `HexOrDecimal` is `parse_int`'s own, and `DecimalOnly` is an optional sign and decimal digits. `AutoRadix` takes the base from the prefix: `0b`, `0o` and `0x` read base 2, 8 and 16, and another leading `0` reads base 8, so `010` is 8. Under it a sign may only lead the digits read, so `0x-1F` is -31 and `-0x1F` is rejected.

`parse_float` reads `1e3`, `.5`, `5.`, `inf` and `NaN`.

`Width::Single` holds a float to the digits an `f32` carries, then gives back the `f64` nearest the `f32`'s shortest decimal. `0.1` stays `0.1`, where widening the `f32`'s bits would give `0.10000000149011612`. Text is rounded to an `f32` once, never to an `f64` first.

`truncate` returns `OutOfRange` where an `as` cast would clamp, so `1e300` is an error rather than `i64::MAX`. `-9223372036854775808.0` is `i64::MIN` exactly and converts.

`parse_ip` returns the trimmed text beside the address, so a caller that writes the value back keeps it as written.

`int(&Value)`, `float(&Value, width)`, `bool(&Value)` and `ip(&Value)` take a `grippo::Value` from a record read. A bool or an integer of the right kind passes as it is, `float` rounds a number to `width`, and a string is read as `parse_int`, `parse_float`, `parse_bool` or `parse_ip` reads it. `int` takes a `UInt` that fits `i64` and rejects a float, as `1.0` is rejected, so `truncate` is the call that cuts one. `ip` takes a string alone.

Each error is a `ConvertError` variant: `NotInteger`, `OutOfRange`, `NotFloat`, `NotBoolean` or `NotIp`. The caller adds the field name.

## Java's readings

`convert::java` reads text as Java does, through `Long.parseLong`, `Long.decode`, `Double.parseDouble` and `Float.parseFloat`. A pipeline that must give a Java ingest processor's answers uses it. Each row below was checked against a Java ingest processor.

| Call | Trims whitespace | Differs |
| --- | --- | --- |
| `java::parse_int(text)` | no | `-0x1F` is -31 |
| `java::decode(text)` | no | `Long.decode` whole: `#ff`, a leading `0` is octal |
| `java::parse_float(text, width)` | up to U+0020 | `NaN` and `Infinity` only |
| `java::parse_bool(text)` | no | - |
| `java::parse_ip(text)` | no | an IPv6 zone is kept |

- A call that doesn't trim rejects a space either side: `443`, `true` and `10.0.0.1` each fail with one.
- `java::parse_int` rejects `0X1F`, `+0x1F` and `1.9`, as a JSON double sent to `long` is rejected.
- `java::decode` reads a sign, then `0x`, `0X` or `#` for hex, a `0` with more digits for octal, else decimal. `-0x1F` is -31, `-010` is -8, and `-9223372036854775808` and `-0x8000000000000000` are `i64::MIN`. A sign after the prefix, as in `0x-1F`, is rejected.
- `java::parse_float` trims as Java's `String.trim` does, so a no-break space stays. `inf` is rejected because only `NaN` and `Infinity` read, and one `f`, `F`, `d` or `D` may end a decimal.
- `java::parse_bool` reads `true` and `false` in any ASCII case. `String.equalsIgnoreCase` also folds U+017F to `s`, which isn't read.
- `java::parse_ip` reads an IPv6 zone such as `fe80::1%eth0` unchecked and keeps it in `text`. An IPv4 zone is rejected.
- `java::format_double(value)` writes `Double.toString`: the shortest decimal that reads back, or a closer one of two digits, plain from `0.001` to under `10000000.0` and as `1.0E7` or `1.234E-5` outside it, with a digit after the point. The smallest subnormal is `4.9E-324`, where Rust writes `5e-324`. Where two shortest decimals are as close as each other the last digit can differ from Java's: 1.00000762939453125 is `1.0000076293945313`, and Java ends it in 2.
- `java::trim(text)` is `String.trim`: it drops every character up to U+0020 at both ends and keeps a no-break space.

Two Java readings aren't taken: a hex float such as `0x1p3` is rejected, and only ASCII digits are read, where Java takes any Unicode decimal digit. A JSON number reaches these calls as its text, so a double sent to `long` fails as Java's does, and `truncate` is for the default reading only.

`convert` is the lenient read a transform asks for by name, and its errors say why. The strict read a typed sink uses is a number reading, below.

## Number readings

A reading turns number text into a `grippo::number::Number`, and the calls in the first half of this page aren't readings. `NumberReading` comes with `parse`, `record` or `time`:

- `Exact` never rounds an integer. A whole number is `Int` when it fits `i64`, `UInt` past that when it fits `u64`, and past that it has no value, so the caller keeps the text. A typed column reads this, and so does `Record::value_exact`, which keeps the text as a string.
- `Cel` reads a JSON number as the cel crate does, so a whole number past `u64` is the nearest double. A filter that has to agree with cel reads this, and so does `Record::value`.

```rust
use grippo::number::{Number, NumberReading};

assert_eq!(NumberReading::Exact.read("18446744073709551616"), None);
assert_eq!(
    NumberReading::Cel.read("18446744073709551616"),
    Some(Number::Float(18_446_744_073_709_551_616.0))
);
```

Both take the same text: an optional `+` or `-`, digits with an optional point, and an optional `e` or `E` exponent. A point or exponent makes it a float and anything else is whole. `007` is 7. Spaces, `inf`, `nan`, hex and a digit separator give `None`. The readings differ in two places. One is a whole number below `i64::MIN` or past `u64`. The other is `-0`, which `Exact` reads as `Int(0)` and `Cel` as `Float(-0.0)`.

`number::number_from_hint`, which `FieldValue::number` calls, is `Exact` under the field's hint. `Int` reads whole text, so `1e5` is `None`, and `Float` reads any decimal as a float, so `3` is `Float(3.0)`. The hint says whole or float, never the spelling. `Cel` takes the spelling and ignores a hint.

Every reading and conversion run on the same text is in the table below, and both float columns read at `Width::Double`. `Exact, Int hint` and `Exact, Float hint` are `FieldValue::number`, and the two `cel` columns are cel's `int(s)` and `double(s)` on a string. A test holds each cell to the code, then runs the same checks on generated text and on the records in the corpus.

<details>
<summary>All rows</summary>

| Text | Exact | Cel | Exact, Int hint | Exact, Float hint | parse_int | java::parse_int | parse_float | java::parse_float | cel int() | cel double() |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `"0"` | `Int(0)` | `Int(0)` | `Int(0)` | `Float(0.0)` | `Ok(0)` | `Ok(0)` | `Ok(0.0)` | `Ok(0.0)` | `Ok(0)` | `Ok(0.0)` |
| `"42"` | `Int(42)` | `Int(42)` | `Int(42)` | `Float(42.0)` | `Ok(42)` | `Ok(42)` | `Ok(42.0)` | `Ok(42.0)` | `Ok(42)` | `Ok(42.0)` |
| `"-7"` | `Int(-7)` | `Int(-7)` | `Int(-7)` | `Float(-7.0)` | `Ok(-7)` | `Ok(-7)` | `Ok(-7.0)` | `Ok(-7.0)` | `Ok(-7)` | `Ok(-7.0)` |
| `"+5"` | `Int(5)` | `Int(5)` | `Int(5)` | `Float(5.0)` | `Ok(5)` | `Ok(5)` | `Ok(5.0)` | `Ok(5.0)` | `Ok(5)` | `Ok(5.0)` |
| `"007"` | `Int(7)` | `Int(7)` | `Int(7)` | `Float(7.0)` | `Ok(7)` | `Ok(7)` | `Ok(7.0)` | `Ok(7.0)` | `Ok(7)` | `Ok(7.0)` |
| `"-0"` | `Int(0)` | `Float(-0.0)` | `Int(0)` | `Float(-0.0)` | `Ok(0)` | `Ok(0)` | `Ok(-0.0)` | `Ok(-0.0)` | `Ok(0)` | `Ok(-0.0)` |
| `"9223372036854775807"` | `Int(9223372036854775807)` | `Int(9223372036854775807)` | `Int(9223372036854775807)` | `Float(9.223372036854776e18)` | `Ok(9223372036854775807)` | `Ok(9223372036854775807)` | `Ok(9.223372036854776e18)` | `Ok(9.223372036854776e18)` | `Ok(9223372036854775807)` | `Ok(9.223372036854776e18)` |
| `"9223372036854775808"` | `UInt(9223372036854775808)` | `UInt(9223372036854775808)` | `UInt(9223372036854775808)` | `Float(9.223372036854776e18)` | `OutOfRange` | `OutOfRange` | `Ok(9.223372036854776e18)` | `Ok(9.223372036854776e18)` | `error` | `Ok(9.223372036854776e18)` |
| `"18446744073709551615"` | `UInt(18446744073709551615)` | `UInt(18446744073709551615)` | `UInt(18446744073709551615)` | `Float(1.8446744073709552e19)` | `OutOfRange` | `OutOfRange` | `Ok(1.8446744073709552e19)` | `Ok(1.8446744073709552e19)` | `error` | `Ok(1.8446744073709552e19)` |
| `"18446744073709551616"` | `None` | `Float(1.8446744073709552e19)` | `None` | `Float(1.8446744073709552e19)` | `OutOfRange` | `OutOfRange` | `Ok(1.8446744073709552e19)` | `Ok(1.8446744073709552e19)` | `error` | `Ok(1.8446744073709552e19)` |
| `"99999999999999999999999999999999999999999"` | `None` | `Float(1e41)` | `None` | `Float(1e41)` | `OutOfRange` | `OutOfRange` | `Ok(1e41)` | `Ok(1e41)` | `error` | `Ok(1e41)` |
| `"-9223372036854775808"` | `Int(-9223372036854775808)` | `Int(-9223372036854775808)` | `Int(-9223372036854775808)` | `Float(-9.223372036854776e18)` | `Ok(-9223372036854775808)` | `Ok(-9223372036854775808)` | `Ok(-9.223372036854776e18)` | `Ok(-9.223372036854776e18)` | `Ok(-9223372036854775808)` | `Ok(-9.223372036854776e18)` |
| `"-9223372036854775809"` | `None` | `Float(-9.223372036854776e18)` | `None` | `Float(-9.223372036854776e18)` | `OutOfRange` | `OutOfRange` | `Ok(-9.223372036854776e18)` | `Ok(-9.223372036854776e18)` | `error` | `Ok(-9.223372036854776e18)` |
| `"9007199254740993"` | `Int(9007199254740993)` | `Int(9007199254740993)` | `Int(9007199254740993)` | `Float(9007199254740992.0)` | `Ok(9007199254740993)` | `Ok(9007199254740993)` | `Ok(9007199254740992.0)` | `Ok(9007199254740992.0)` | `Ok(9007199254740993)` | `Ok(9007199254740992.0)` |
| `"1.5"` | `Float(1.5)` | `Float(1.5)` | `None` | `Float(1.5)` | `NotInteger` | `NotInteger` | `Ok(1.5)` | `Ok(1.5)` | `error` | `Ok(1.5)` |
| `"1.0"` | `Float(1.0)` | `Float(1.0)` | `None` | `Float(1.0)` | `NotInteger` | `NotInteger` | `Ok(1.0)` | `Ok(1.0)` | `error` | `Ok(1.0)` |
| `"1e5"` | `Float(100000.0)` | `Float(100000.0)` | `None` | `Float(100000.0)` | `NotInteger` | `NotInteger` | `Ok(100000.0)` | `Ok(100000.0)` | `error` | `Ok(100000.0)` |
| `"1E+3"` | `Float(1000.0)` | `Float(1000.0)` | `None` | `Float(1000.0)` | `NotInteger` | `NotInteger` | `Ok(1000.0)` | `Ok(1000.0)` | `error` | `Ok(1000.0)` |
| `".5"` | `Float(0.5)` | `Float(0.5)` | `None` | `Float(0.5)` | `NotInteger` | `NotInteger` | `Ok(0.5)` | `Ok(0.5)` | `error` | `Ok(0.5)` |
| `"5."` | `Float(5.0)` | `Float(5.0)` | `None` | `Float(5.0)` | `NotInteger` | `NotInteger` | `Ok(5.0)` | `Ok(5.0)` | `error` | `Ok(5.0)` |
| `"-0.0"` | `Float(-0.0)` | `Float(-0.0)` | `None` | `Float(-0.0)` | `NotInteger` | `NotInteger` | `Ok(-0.0)` | `Ok(-0.0)` | `error` | `Ok(-0.0)` |
| `"1e309"` | `None` | `None` | `None` | `None` | `NotInteger` | `NotInteger` | `Ok(inf)` | `Ok(inf)` | `error` | `Ok(inf)` |
| `"1e-9999"` | `Float(0.0)` | `Float(0.0)` | `None` | `Float(0.0)` | `NotInteger` | `NotInteger` | `Ok(0.0)` | `Ok(0.0)` | `error` | `Ok(0.0)` |
| `" 42 "` | `None` | `None` | `None` | `None` | `Ok(42)` | `NotInteger` | `Ok(42.0)` | `Ok(42.0)` | `error` | `error` |
| `"42\n"` | `None` | `None` | `None` | `None` | `Ok(42)` | `NotInteger` | `Ok(42.0)` | `Ok(42.0)` | `error` | `error` |
| `"0x1F"` | `None` | `None` | `None` | `None` | `Ok(31)` | `Ok(31)` | `NotFloat` | `NotFloat` | `error` | `error` |
| `"-0x1F"` | `None` | `None` | `None` | `None` | `NotInteger` | `Ok(-31)` | `NotFloat` | `NotFloat` | `error` | `error` |
| `"+0x1F"` | `None` | `None` | `None` | `None` | `NotInteger` | `NotInteger` | `NotFloat` | `NotFloat` | `error` | `error` |
| `"0X1F"` | `None` | `None` | `None` | `None` | `NotInteger` | `NotInteger` | `NotFloat` | `NotFloat` | `error` | `error` |
| `"0x-1F"` | `None` | `None` | `None` | `None` | `NotInteger` | `NotInteger` | `NotFloat` | `NotFloat` | `error` | `error` |
| `"0x7fffffffffffffff"` | `None` | `None` | `None` | `None` | `Ok(9223372036854775807)` | `Ok(9223372036854775807)` | `NotFloat` | `NotFloat` | `error` | `error` |
| `"0x8000000000000000"` | `None` | `None` | `None` | `None` | `OutOfRange` | `OutOfRange` | `NotFloat` | `NotFloat` | `error` | `error` |
| `"-0x8000000000000000"` | `None` | `None` | `None` | `None` | `NotInteger` | `Ok(-9223372036854775808)` | `NotFloat` | `NotFloat` | `error` | `error` |
| `"0xfffffffffffffffffg"` | `None` | `None` | `None` | `None` | `NotInteger` | `NotInteger` | `NotFloat` | `NotFloat` | `error` | `error` |
| `"99999999999999999999x"` | `None` | `None` | `None` | `None` | `NotInteger` | `NotInteger` | `NotFloat` | `NotFloat` | `error` | `error` |
| `"12345678901234567890.5"` | `Float(1.2345678901234567e19)` | `Float(1.2345678901234567e19)` | `None` | `Float(1.2345678901234567e19)` | `NotInteger` | `NotInteger` | `Ok(1.2345678901234567e19)` | `Ok(1.2345678901234567e19)` | `error` | `Ok(1.2345678901234567e19)` |
| `"1_000"` | `None` | `None` | `None` | `None` | `NotInteger` | `NotInteger` | `NotFloat` | `NotFloat` | `error` | `error` |
| `"1,5"` | `None` | `None` | `None` | `None` | `NotInteger` | `NotInteger` | `NotFloat` | `NotFloat` | `error` | `error` |
| `"inf"` | `None` | `None` | `None` | `None` | `NotInteger` | `NotInteger` | `Ok(inf)` | `NotFloat` | `error` | `Ok(inf)` |
| `"NaN"` | `None` | `None` | `None` | `None` | `NotInteger` | `NotInteger` | `Ok(NaN)` | `Ok(NaN)` | `error` | `Ok(NaN)` |
| `"Infinity"` | `None` | `None` | `None` | `None` | `NotInteger` | `NotInteger` | `Ok(inf)` | `Ok(inf)` | `error` | `Ok(inf)` |
| `"-Infinity"` | `None` | `None` | `None` | `None` | `NotInteger` | `NotInteger` | `Ok(-inf)` | `Ok(-inf)` | `error` | `Ok(-inf)` |
| `"1.5f"` | `None` | `None` | `None` | `None` | `NotInteger` | `NotInteger` | `NotFloat` | `Ok(1.5)` | `error` | `error` |
| `"2d"` | `None` | `None` | `None` | `None` | `NotInteger` | `NotInteger` | `NotFloat` | `Ok(2.0)` | `error` | `error` |
| `""` | `None` | `None` | `None` | `None` | `NotInteger` | `NotInteger` | `NotFloat` | `NotFloat` | `error` | `error` |
| `"-"` | `None` | `None` | `None` | `None` | `NotInteger` | `NotInteger` | `NotFloat` | `NotFloat` | `error` | `error` |

</details>

`parse_float` and cel's `double()` read `inf` and `NaN`, and neither reading does: a typed column has no use for them, and JSON has none. `java::parse_float` reads `NaN` and `Infinity` in that spelling. An `Ok(inf)` from a decimal past `f64` is `None` to a reading.

See [records and values](record.md) for how a record hands these calls its text.
