# Building for speed

grippo is a library, so your binary's build decides how fast it runs. Three choices matter: the CPU features the compiler may use, the release profile, and a profile-guided build, which tunes the binary from a profile of a real run. Every figure in [the benchmarks](benchmarks.md) says which of these it was built with.

## The CPU floor

On x86_64 Linux, build for `x86-64-v3` with PCLMULQDQ (a carryless-multiply instruction), or some dependencies fall back to slow loops. SIMD code runs one instruction on many bytes at once. Some crates in grippo's tree check the CPU at run time and pick their SIMD code themselves. Others decide at compile time and fall back to plain loops when the build doesn't turn the features on. Those fallbacks are correct but slow, and nothing tells you they ran. The table shows which crates choose at run time and what the others need turned on.

| Crate | SIMD choice | Needs |
| --- | --- | --- |
| `aho-corasick`, `memchr`, `simdutf8` | at run time | - |
| `hashbrown` | at compile time | sse2, which every x86_64 has |
| `sonic-rs` | at compile time | avx2, pclmulqdq and sse2, all three |
| `sonic-simd` | at compile time | avx2 for its wide path |
| `zmij` | at compile time | sse4.1 for one path |

`sonic-rs` needs the most care. Its `util/arch` SIMD module compiles when avx2, pclmulqdq and sse2 are all on, else it takes a per-byte fallback. `-C target-cpu=x86-64-v3` turns on AVX2 but not PCLMULQDQ, so add it by name. A default build has no carryless-multiply instruction and a build with both flags has them.

So for x86_64 Linux:

```toml
# .cargo/config.toml in your binary's workspace
[target.x86_64-unknown-linux-gnu]
rustflags = ["-C", "target-cpu=x86-64-v3", "-C", "target-feature=+pclmulqdq"]
```

- Use `[target.<triple>]` rather than `[build]` or `RUSTFLAGS`. Cargo joins every matching `[target]` section with the profile-guided build tools' flags. `RUSTFLAGS` replaces them and drops anything else you set, such as `crt-static` on Windows.
- grippo's `.cargo/config.toml` sets these flags for its tests and benches. Cargo never applies a dependency's config to your build.
- aarch64 needs nothing: NEON is part of the base target, and `sonic-rs`'s aarch64 path keys on it.
- grippo's NDJSON parser never calls the `sonic-rs` routine that module serves, so it keeps its speed without the flags. See [the figures with and without them](benchmarks.md#json-read-once).

## Hosts below the floor

`x86-64-v3` with PCLMULQDQ means Intel Haswell or newer, or AMD Excavator or newer. Two cases fall short:

- Endpoints and older hardware you don't control. Many low-end Pentium and Celeron parts lack AVX2. An agent shipped to customer machines should stay on the base target and accept the fallbacks.
- Virtual machines with a CPU model that hides the features. QEMU's default `qemu64` and `kvm64` models do this. Check `/proc/cpuinfo` for `avx2` and `pclmulqdq` on every build runner and host.

A binary built for v3 on a CPU without it dies with SIGILL, at whatever instruction comes first. Linking with `-C link-arg=-Wl,-z,x86-64-v3` writes the requirement into the binary, and `readelf -n` shows `x86 ISA needed: x86-64-baseline, x86-64-v3`. A glibc loader that reads that note stops the program before any code runs. The note names `x86-64-v3` alone, so it doesn't check for PCLMULQDQ.

Pass the flag with an explicit `--target`. Without one it reaches build scripts as well, and a build host below the marked level then can't run them.

## The release profile

These two settings let the compiler inline grippo's hot functions into your binary.

```toml
[profile.release]
lto = "fat"
codegen-units = 1
```

Link-time optimisation (LTO) set to fat lets the compiler inline grippo's hot functions into your loop, across the crate boundary. One codegen unit stops it splitting them apart again. Benches inherit the release profile.

## Profile-guided builds and BOLT

A profile-guided build (PGO) lays your binary out by what your own traffic does. It compiles twice: once instrumented and run on a workload, then again laid out by what ran. BOLT, LLVM's post-link optimiser, then rewrites the binary's layout from a second run. The workload has to be your traffic through your parsers. Startup and config loading don't belong in it.

Link a build for BOLT with lld or GNU ld. BOLT fails on some mold-linked binaries with `BOLT-ERROR: unable to disassemble instruction in PLT section`. `-C link-arg=-fuse-ld=lld` on the BOLT build avoids it.

[cargo-pgo](https://github.com/kobzol/cargo-pgo) drives both:

1. `cargo pgo build`, then run the instrumented binary on the workload.
2. `cargo pgo optimize`.
3. `cargo pgo bolt build --with-pgo`, then run its `-bolt-instrumented` binary on the workload.
4. `cargo pgo bolt optimize --with-pgo`.

It needs the `llvm-tools-preview` component, plus `llvm-bolt` and `merge-fdata` for BOLT. `crates/grippo/examples/grok_lines.rs` makes a workload from a file of your lines.

See [what a profile-guided build gains on grok parsing](benchmarks.md#profile-guided-builds) and [JSON lines with profile-guided builds and BOLT](benchmarks.md#json-read-once). Each is against the same code built without them.

## Checking what a binary got

Two commands show which CPU instructions a binary has and what CPU floor it demands.

```sh
objdump -d --no-show-raw-insn your-binary | grep -c pclmul   # 0 in a binary that calls sonic-rs's lazy or skip routines: they are on the fallback
readelf -n your-binary | grep -A1 'x86 ISA'                  # the CPU floor, if you linked the note in
```

See [how fast grippo runs](performance.md).
