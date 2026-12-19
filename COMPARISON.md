# Replica vs. real Luraph v14.7 samples

Comparison of the Lua replica's output with the real sample corpus in
`/home/rei/obfuscator-samples/Luraph/v14.7/` (1,123 files, ~1.0 GB).
The corpus is treated as read-only reference; nothing was copied from or
modified in it.

The replica targets the **canonical sample flavor**
`0e656c334afb45a2.lua` — the loader shell and VM it was reverse-engineered
from.

## Real corpus snapshot

Fresh scan of all 1,123 files (2026-12-17):

| Metric | Value |
|---|---:|
| Files | 1,123 (all unique SHA-256) |
| Total bytes | 1,069,714,835 |
| Size min / p25 / median / p75 / max | 47,332 / 243,831 / 1,158,238 / 1,641,924 / 9,851,442 |
| Standard watermark line 1 | 1,118 |
| `lura.phz` watermark typo line 1 | 5 |
| Watermark + blank line 2 + code line 3 | 1,122 (942 without trailing LF, 180 with trailing LF) |
| Extra 4th line after code | 1 (`cdbb16ff96992e59.lua`, trailing `end `) |
| Code entry `return(function()` | 720 |
| Code entry `return({...})` | 403 |
| Valid dual-blob `LPH>` shell | 27 |
| Non-LPH shell | 1,096 |
| Non-LPH files mentioning `Enum.CompressionAlgorithm` in first 4 KB | 186 |

Every real file has the watermark on line 1, a blank line 2, and the
obfuscated code on line 3. The 27 dual-blob `LPH>` shell files all have unique
shell fingerprints (27 groups, max group size 1); the canonical sample is the
smallest.

### Small dual-blob real samples

Only one of the 27 `LPH>` shell samples parses with the canonical container
grammar:

| Real file | Size | Decoded VM | Decoded container | Canonical parser result |
|---|---:|---:|---:|---|
| `0e656c334afb45a2.lua` | 47,332 | 48,084 | 36,363 | parses: s1 714/31, s2 21/1, main 42 instrs |
| `b92cb7f457634fd2.lua` | 104,170 | 68,590 | 113,530 | fails at EOF (different layout) |
| `ed05726f4830de88.lua` | 162,013 | 68,609 | 210,010 | 93 trailing bytes |
| `31c2b6ad52184e62.lua` | 162,288 | timeout >5 s | timeout >5 s | different LZ/codec shape |
| `42892cb06e22be8c.lua` | 242,335 | 72,409 | 344,785 | 94 trailing bytes |
| `3b0fd50c1b6b769e.lua` | 354,964 | 46,930 | 565,401 | unknown const tag `0xD6` at offset 4 |

The remaining 21 dual-blob `LPH>` files are 1.1–1.7 MB and use different
shell/container layouts; their shell fingerprints are also unique.

## Exact canonical shell comparison

`replica/examples/demo.protected.lua` (current `--canonical` build) vs
`0e656c334afb45a2.lua`:

| Item | Real sample | Replica canonical | Match |
|---|---:|---:|---|
| Header line 1 | 75 B | 75 B | **byte-identical** |
| Prefix before blob1 | 896 B | 896 B | **byte-identical** |
| blob1 decoded VM source | 48,084 B | 48,084 B | **byte-identical** |
| blob1 packed text | 17,774 B | 20,149 B | same payload, different LZ matches |
| Middle (`]=]...[=[`) | 10 B | 10 B | **byte-identical** |
| blob2 decoded container | 36,363 B | 37,456 B | different program |
| blob2 packed text | 26,019 B | 28,734 B | false |
| Section 1 + preamble | 35,865 B | 35,865 B | **byte-identical** |
| Section-2 flag + 21 base constants | 202 B | 202 B | **byte-identical** |
| Tail after blob2 | 2,633 B | 2,633 B | **byte-identical** |
| **Total file** | **47,332 B** | **52,422 B** | shell identical, payload differs |

The first differing byte is at absolute offset **910** (896-byte shell plus
14 bytes into blob1). The last differing byte is at offset **44,698**, the end
of blob2 immediately before the identical 2,633-byte tail.

The demo container is larger because the real sample's section-2 payload is a
42-instruction loader stub, while the demo contains a 166-instruction program
with three extra protos. The replica `--canonical` build of `cli_test.lua` is
51,587 B with a 36,406-byte container.

## Replica protected samples vs real samples

The four retained base replica samples were built with
`--seed ... --poly --cff --antitamper --antidump --squish` (branch CFF,
direct wrapper, seeded `--entry-style auto`); protected builds also use a
per-build randomized loader shell. `samples/variants/` adds 20 alternate
builds (5 per strong sample) covering `wrap`/`helper` loader wrappers,
`repeat`/`guarded` CFF dispatchers, and a combined repeat+helper build.
`samples/prints/` adds four small print-focused programs (`print_greeting`,
`print_numbers`, `print_strings`, `print_tables`, 64.1–64.6 KB) with distinct
multi-line outputs and varied shell/CFF/entry combinations. Across all 28
protected artifacts both real corpus top-level entry forms appear:
`return(function...)` (12x) and the table-method form
`return({...}):M()(...)` (16x), none using `loadstring`.

| Sample | File size | Lines | Prefix | Decoded VM | Decoded container | CFF scopes/states | s2 extra consts/protos | Main instrs/regs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `02_loops_closures` | 65,760 | 3 | 1,129 | 67,804 | 38,629 | 10 / 39 | 79 / 4 | 359 / 56 |
| `05_pcall_coroutines` | 64,615 | 3 | 1,156 | 67,957 | 37,000 | 3 / 12 | 37 / 3 | 90 / 32 |
| `06_varargs_floats_binary` | 65,350 | 3 | 1,060 | 67,913 | 38,603 | 2 / 14 | 105 / 2 | 314 / 98 |
| `08_locals_250` | 71,343 | 3 | 1,131 | 67,797 | 53,712 | 1 / 252 | 508 / 1 | 2,544 / 774 |

Prefix = bytes before the blob1 opener; s2 extra constants exclude the 21 base
constants; main columns are the section-2 program proto (instruction count /
register-count field).

Comparison with the real corpus:

- **Layout:** Replica matches the real corpus layout exactly: line 1 is the
  exact 75-byte standard watermark used by 1,118/1,123 real files, line 2 is
  blank, and line 3 is the single-line obfuscated code (zero CR bytes, exactly
  two LF bytes).
- **Outer shell:** Canonical mode keeps the 896-byte prefix, 10-byte middle
  (`]=]),c([=[`), and 2,633-byte tail byte-identical to the real canonical
  sample. Protected builds intentionally randomize the loader wrapper: loader
  and decompressor bindings are alpha-renamed, builtin alias declarations are
  shuffled and split, probe constants and `string.rep(" ", N)` padding vary,
  dead branches are inserted, and the anti-dump cleanup order is shuffled.
  Protected builds support three outer wrapper shapes (`direct`, nested-IIFE
  `wrap`, and local-function `helper`), selected per sample/variant via
  `--shell-style` (or `auto`), and the two real corpus top-level entry forms
  selected by seeded `--entry-style auto`: `return(function...)` and the
  table-method form `return({...}):M()(...)` (randomized method/field names,
  field order, optional harmless extra fields, and nested method closure),
  without `loadstring`. Prefix before blob1 is 1,032–1,163 B, the inter-blob
  splice is `),<randomized decoder>(`, and the tail after blob2 is
  3,453–3,731 B (vs 2,633 B canonical) because of randomized shell/entry code
  plus the hidden anti-tamper argument (`x(f,U)`) and anti-dump clears. All 28
  wrapper SHA-256 hashes differ across base samples, style variants, and print
  samples, and are recorded in `samples/MANIFEST.txt` and `samples/README.md`.
- **Control-flow flattening:** Protected builds run source-level CFF before
  compilation (10 scopes/39 states for `02`, 3/12 for `05`, 2/14 for `06`,
  1/252 for `08`; the 250-local sample uses the global-state fallback). Three
  dispatcher loop shapes are available via `--cff-style`: `branch`
  (`while true`/break), `repeat` (`repeat ... until false`), and `guarded`
  (`while state ~= done`); base samples use `branch`, and `variants/` includes
  `repeat` and `guarded` builds. This grows main-proto instruction counts and
  section-2 constants accordingly.
- **Size distribution:** Replica protected base samples are 64.6–71.3 KB,
  style variants are 64.2–71.7 KB, and print samples are 64.1–64.6 KB — near
  the small end of the real corpus (min 47.3 KB, p25 243.8 KB, median 1.16 MB,
  max 9.85 MB). They protect small test programs; real samples are mostly much
  larger programs.
- **Decoded VM size:** Replica protected VMs are 67,797–67,957 B. The real
  small dual-blob samples that decode have VMs from 46,930 B to 72,409 B
  (canonical 48,084 B), so the replica polymorphic VM falls inside the real
  size range. All four replica VMs are distinct from each other and from the
  canonical VM.
- **Decoded container size:** Replica protected containers are 37,000–53,712
  B. The CFF-flattened 250-local program is the largest; the other three are
  close to the real canonical container (36,363 B). The other decodable small
  real containers are 113–565 KB because they embed larger programs.
- **Section structure:** Every replica container begins with the canonical
  section-1 shape (714 constants, 31 protos, with section counts rewritten for
  per-build magic); section-2 has the canonical 21 base constants followed by
  compiled program constants. The real canonical sample has section-2 21/1 and
  42 instructions.
- **Per-build magic:** Protected replica containers randomize the three
  section counts (`const`, `proto`, `instr`) per seed — e.g. seed 2112 uses
  `54421/2210/8137` and seed 8778 uses `61087/3043/8189`. This is a replica
  protection layer extension; the real canonical sample uses the fixed
  `51309/1746/7821` values. A canonical-only parser must be given the
  per-build magic or it rejects the protected container (e.g. `0xc1` at 4942);
  the replica VM and a magic-aware parser read it correctly. The
  `--canonical` path remains byte-identical with the real fixed values.
- **Watermark typos:** The real corpus has 5 files with
  `https://lura.phz/]`; the replica emits the standard `lura.ph/]` header.
- **Output equivalence:** All 28 replica protected artifacts (4 base + 20
  variants + 4 print samples) run under the patched Luau VM and match their
  direct-source outputs byte-for-byte; all have exact 3-line layouts and unique
  VM/wrapper hashes, and both real corpus top-level entry forms are exercised.
  Real corpus files were compared statically only.

## What is exact, and what is not

**Exact (canonical mode):**

- Outer shell: header, prefix, middle, tail, and final loader line.
- Decoded VM source (48,084 B) and its placement in blob1.
- Section 1 and preamble bytes.
- Section-2 flag, main index, 21 base constants, and the flat-main optional
  table.
- Constant tags and negated-integer encoding.
- Instruction word encoding (kinds 5/0/1/4/2), upvalue descriptors, section
  offset counts.
- Pack format: LZ range coder, shuffled base85, `LPH>` junk prefix, `]=]`
  retry rule.

**Not byte-identical / deliberate differences:**

- **Compressed blob text.** The replica LZ encoder produces valid streams that
  decode to the same bytes but chooses different matches than the original
  encoder (~13% larger for the VM blob, ~7% for the container blob).
- **blob2 content**, because the replica compiles a different program than the
  real sample's loader stub.
- **Optional table for multi-proto outputs** (empty instead of the template's
  9 entries).
- **Protected layers.** Source-level CFF flattening (branch/repeat/guarded
  dispatchers), polymorphic VM renaming/shuffling, hidden in-blob anti-tamper,
  anti-dump cleanup, randomized container counts, a per-build randomized loader
  wrapper (direct/wrap/helper shapes and the real corpus `return(function...)`
  / `return({...}):M()(...)` top-level entry forms, without `loadstring`), and
  3-line squishing are replica protection-stack features not present in the
  canonical real sample shell.
- **Other corpus variants** (different VM, container grammar, shell, zstd
  wrappers, or LZ codec).

## Conclusion

For the canonical flavor, the replica is 1:1 at the levels that matter for
interchangeability: the artifact is executed by the **original loader shell
and canonical VM**, the shell bytes are exact, the VM payload decodes to the
exact same source, and the container format matches field-for-field and
round-trips the original container byte-for-byte. The remaining real-corpus
differences are the original compressor's match choices, other sample
variants, and the replica's added protection layers.

Reproduce the corpus scan and canonical comparison:

```sh
lua5.4 replica/luraph.lua input.lua output.lua
lua5.4 replica/selftest.lua
python3 replica/tools/survey.py --artifact replica/examples/demo.protected.lua
```
