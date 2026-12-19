# Luraph v14.7 obfuscator replica (Lua)

A 1:1, from-scratch reimplementation of the Luraph v14.7 protection pipeline for
the canonical sample flavor (`0e656c334afb45a2.lua`), written in Lua 5.4.

It takes ordinary Lua/Luau source and produces a `.lua` artifact that the
**original loader shell and canonical VM** execute. No Python is used at
runtime.

```
source.lua
  -> source-level control-flow flattening   (cff.lua; protected builds)
  -> luau-compile --binary -O0              (Luau v14 bytecode)
  -> flat Luraph v14.7 container            (custom sections / constants / protos)
  -> LZ + custom base85 blobs               (pack.lua)
  -> polymorphic VM + hidden guard          (poly.lua / protect.lua)
  -> polymorphic loader shell + anti-dump   (shell.lua / artifact.lua)
  -> squish layout                          (squish.lua)
  -> protected.lua
```

`--canonical` bypasses every protection transform and uses the exact canonical
loader shell (`artifact.lua`) for byte-identical reference output.

## Requirements

- `lua5.4` (bitwise ops, `string.pack`, `math.frexp`)
- `luau-compile` (Luau bytecode compiler)
  - default search: `$LUAU_COMPILE`, then
    `/tmp/opencode/luau/build/luau-compile`, then `luau-compile` in `PATH`
  - must have `kMaxLocalCount` raised from the stock `200` to `255` in
    `Bytecode/include/Luau/BytecodeBuilder.h` to compile 200+ locals
    (the register-file ceiling is 255; up to ~252 locals are usable in
    practice once call temporaries are accounted for). The bundled compiler
    at `/tmp/opencode/luau/build/luau-compile` is built with this change.

## Usage

```sh
lua5.4 replica/luraph.lua input.lua output.lua
```

Options:

```
--assets DIR      format assets (default: <script>/assets)
--vm FILE         VM source used for blob1 (default: assets/vm.lua)
--template FILE   loader shell template (default: assets/template.lua)
--container FILE  also write the intermediate container bytes
--seed N          deterministic per-build seed (default: fresh random)
--canonical       exact canonical output (no poly/CFF/protection layers)
--poly / --no-poly                 per-build VM polymorphism (default: on)
--cff / --no-cff                   source-level control-flow flattening (default: on)
--cff-style S                     CFF dispatcher shape: branch|repeat|guarded|auto (default: branch)
--shell-style S                   loader wrapper shape: direct|wrap|helper|auto (default: direct)
--entry-style S                   top-level entry form: return|table|auto (default: auto)
--antitamper / --no-antitamper     hidden guard inside the VM blob (default: on)
--antidump / --no-antidump         clear decoded buffers after construction (default: on)
--squish          watermark line 1, blank line 2, obfuscated code line 3
--punish-limit N  anti-tamper failure loop cap (default: reference value)
```

Protected builds no longer emit a visible anti-tamper prelude. The guard is
generated per build with random identifiers and XOR-encoded metadata/error
tables, injected inside the shuffled VM entry handler in blob1 (before its
body runs), and receives the decoded VM source and container as hidden
arguments from the loader. Protected builds also flatten source control flow
into dispatcher state machines before compilation and randomize the outer
loader shell: every loader binding is alpha-renamed, builtin alias declarations
are shuffled and split, probe constants and helper padding vary, opaque dead
branches are inserted, and the anti-dump cleanup order is shuffled.
`--cff-style` selects the dispatcher loop shape (`branch` while-true/break,
`repeat` repeat/until-false, `guarded` while-state-not-done, or `auto`);
`--shell-style` selects the outer wrapper shape (`direct` canonical-style
wrapper, `wrap` nested-IIFE wrapper, `helper` local-function wrapper, or
`auto`); `--entry-style` selects the visible top-level entry form matching the
two shapes present in the real v14.7 corpus: `return`
(`return(function...)()(...)`) or `table` (the table-method form
`return({...}):M()(...)`, with randomized method names, field order, optional
harmless extra fields, and a returned closure matching the corpus's nested
method samples), or `auto`. Entry forms preserve the exact loader call/vararg
semantics and never use `loadstring`. Defaults remain `branch`, `direct`, and
`auto` entry selection; passing `--entry-style return` with `--shell-style
direct` reproduces the legacy `return(function...)` wrapper byte-for-byte.
`--canonical` remains byte-identical to the canonical reference, disables
CFF/shell randomization, and cannot be combined with squishing or protection
transforms.

Example:

```sh
lua5.4 replica/luraph.lua test.lua test.protected.lua --container test.bc
/tmp/opencode/luau/build/luau test.protected.lua
```

## Layout

```
replica/
  luraph.lua            CLI
  selftest.lua          differential self-test
  COMPARISON.md         field-by-field comparison with the sample corpus
  samples/              strong samples + shell/CFF variants + print samples (src/protected/containers/expected/variants/prints)
  src/                  sample source files (mirror of samples/src)
  tools/
    survey.py           corpus survey / canonical-vs-artifact comparison
  luraph/
    cff.lua             source-level control-flow flattening + alpha-renaming
    compiler.lua        Luau v14 bytecode -> flat v14.7 container
    bc.lua              Luau v14 binary bytecode parser
    container.lua       container/payload builder + constant encoding
    pack.lua            LZ range encoder + custom base85 blob packer
    poly.lua            per-build VM polymorphism / magic transforms
    protect.lua         hidden per-build anti-tamper guard injection
    shell.lua           per-build polymorphic loader shell (wrappers + real corpus entry forms)
    squish.lua          real-layout squisher (watermark / blank / one-line code)
    artifact.lua        canonical shell splice + protected shell/anti-dump wiring
  assets/
    vm.lua              canonical VM source (blob1 payload)
    template.lua        original loader shell sample
    meta.lua            section-2 template metadata
    s2_prefix.bin       section 1 + preamble (copied verbatim)
    s2_consts.bin       21 base section-2 constants (copied verbatim)
    s2_flag.bin         section-2 flag byte
    antitamper.lua      anti-tamper contract source (compiled into the hidden guard)
```

## Samples

`replica/samples/` covers four strong programs:

- `02_loops_closures`
- `05_pcall_coroutines`
- `06_varargs_floats_binary`
- `08_locals_250` (250 locals, exercising the patched compiler limit)

Each program has plain source in `src/`, a **polymorphic** base protected
artifact in `protected/` built with `--poly --cff --antitamper --antidump
--squish` plus a per-build randomized loader shell (branch CFF + direct
wrapper + seed-selected `return`/`table` top-level entry form), matching the real layout:
Luraph watermark on line 1, blank line 2, obfuscated code on line 3, the
matching container in `containers/`, and byte-verified direct/protected
outputs in `expected/`.
Every strong sample also has protected-only style variants under
`variants/protected/` (with containers in `variants/containers/` and verified
outputs in `variants/expected/`): `shell_wrap` and `shell_helper` use alternate
loader wrapper shapes, `cff_repeat` and `cff_guarded` use alternate CFF
dispatcher loop shapes, and `combo_repeat_helper` combines both. In addition,
`prints/` contains four small print-focused samples (`print_greeting`,
`print_numbers`, `print_strings`, `print_tables`) with distinct multi-line
outputs and varied shell/CFF combinations; each has source, protected
3-line artifact, container, and verified outputs under `prints/`. That is 28
protected artifacts total, each with exact 3-line layout, a unique polymorphic
VM, and a unique randomized wrapper; all 28 outputs match their direct sources
byte-for-byte. Across the suite both real corpus top-level entry forms appear
through seeded `--entry-style auto` selection (`return` 12x, `table` 16x).
`samples/MANIFEST.txt` records per-sample/variant/print seeds, CFF/shell/entry
styles, VM hashes, wrapper hashes, and file hashes.
The same suite is mirrored at `/sdcard/luraph_samples/`, and the sources are
mirrored in `replica/src/`. Line 1 is the Luraph watermark
`-- This file was protected using Luraph Obfuscator v14.7 [https://lura.ph/]`,
matching the real corpus.

A complete copy of the replica source (`luraph.lua`, `luraph/`, `assets/`,
`selftest.lua`, `samples/`, `src/`, and docs) is also mirrored at
`/sdcard/luraph_replica/`.

```sh
/tmp/opencode/luau/build/luau replica/samples/protected/08_locals_250.protected.lua
```

## What is reproduced

- **Container**: exact section layout, offset counts (`-51309`, `-1746`,
  `-7821`), constant tags, negated integer encoding, 21 base constants,
  optional table on the main proto, upvalue descriptors.
- **Instruction encoding**: `(payload << 3) | kind`, kinds `5` register/plain,
  `0` lazy constant handle, `1` forward jump, `4` backward jump, `2` proto
  reference.
- **Lowering**: every Luau v14 `-O0` opcode used by the test corpus, including
  calls/returns/varargs, table ops, closures/upvalues, numeric and generic
  loops, comparisons, arithmetic, K-variants, and multret SETLIST.
- **Control-flow flattening**: protected builds alpha-rename locals, hoist
  scope bindings, lower blocks/branches/loops into seeded dispatcher state
  machines with shuffled branch order and opaque dead states, and use a
  global-state fallback for scopes with 250+ hoisted locals. Dispatchers can
  use `branch` (`while true` + break), `repeat` (`repeat ... until false`), or
  `guarded` (`while state ~= done`) loop shapes. `--canonical` skips CFF and
  remains byte-identical.
- **Packing**: the 12-state LZ range coder and shuffled base85, including the
  `LPH>` junk prefix and `]=]`-safe retry rule.
- **Strings**: header `0xB1 0x09` plus XOR with the recovered 256-byte
  keystream (`dd58...4f3a`). The original sample uses several stream offsets;
  offset 0 is valid for all lengths and is what the replica emits.
- **Artifact**: canonical mode performs the byte-exact pre/mid/post shell splice
  with the canonical VM. Protected builds add hidden in-blob anti-tamper/checksum
  checks, per-build polymorphic VM/magic, anti-dump clearing, a randomized
  loader shell (alpha-renamed loader/decompressor bindings, shuffled/split
  alias declarations, varied probe constants and `string.rep(" ", N)` padding,
  dead branches, shuffled cleanup tail, direct/wrap/helper outer wrapper
  shapes, and seed-selected top-level entry forms matching the real corpus:
  function-return and table-method `return({...}):M()(...)`, without
  `loadstring`), and optional squishing that keeps the Luraph watermark on
  line 1, a blank line 2, and all obfuscated code on line 3.

## Verification

- `lua5.4 selftest.lua`: **24/24 passed** — 12 differential programs through
  direct Luau, protected (CFF + polymorphic VM + randomized shell) artifacts,
  and canonical artifacts; source-level CFF output equality for branch, repeat,
  and guarded dispatchers; loader-wrapper uniqueness across seeds and
  direct/wrap/helper wrapper shapes; both real corpus top-level entry forms
  (`return(function...)` and `return({...}):M()(...)`) distinct and
  output-preserving, with seed-selected `--entry-style auto` variation and no
  `loadstring`; 51,587-byte canonical byte-identity and
  `--canonical --squish` rejection; tampered VM/container/builtin rejection.
- Sample suite: 4 base samples + 20 style variants + 4 print samples (28
  protected artifacts), all exact 3-line layouts, unique polymorphic
  VMs/wrappers, and byte-identical to direct-source outputs; manifest hashes
  verified.
- `test_compile.py`: 13/13 cases run under the canonical VM.
- `test_diff.py`: 104/104 differential cases vs direct Luau.
- Lua compiler vs Python reference compiler: **104/104 containers byte-identical**
  for the same `luau-compile` input.
- Full Lua pipeline vs Python pipeline: byte-identical artifacts; the broad
  288-instruction program (closures, 24-argument varargs, table/string
  libraries, metamethods, pcall, coroutines, string interpolation) produces
  identical output.
- Binary and long string constants (NUL/high bytes, 600+ characters) are
  byte-exact.

## Known divergence

The target VM has no separate closure-constant opcode: `op50` always creates a
fresh closure. Luau's `DUPCLOSURE` identity semantics therefore differ
(`make() == make()`), but this matches the original Luraph payload, which uses
the same opcode. Recorded as `dupclosure_identity` in `test_diff.py`.

## Corpus scope

Other `v14.7` samples in the corpus use different shell/container variants
(different constant tags, base85 layouts, VM shapes). This replica targets the
canonical sample flavor and its canonical VM, as required for
artifact-interchangeability with the original loader.

## Comparison with the sample corpus

[`COMPARISON.md`](COMPARISON.md) compares the replica's output with all 1,123
v14.7 samples: shell fingerprints, byte-level equality against the canonical
sample, container field tables, and the known differences (LZ match choices,
multi-proto optional table, other variants). Reproduce with:

```sh
python3 tools/survey.py --artifact examples/demo.protected.lua
```
