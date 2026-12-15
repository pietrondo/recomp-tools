# recomp-tools

Small diagnostics for recompilation work. The PE and x86 tools use only
the Rust standard library; the PNG tool uses the `png` crate.

## Tools

### disasm

```
cargo run --offline --bin disasm -- <file.exe> <address> <count>
```

Prints up to `<count>` x86-32 instructions starting at `<address>` (a
virtual address, with or without `0x`). When an operand points into the
import table of the PE file, the imported function name is shown at the
end of the line. Bytes the decoder does not recognise are printed as
`db 0xNN`.

Example:

```
cargo run --offline --bin disasm -- program.exe 0x10001000 20
```

### callers

```
cargo run --offline --bin callers -- <file.exe> <address>
```

Scans the code sections for relative `call` (E8) and `jmp` (E9)
instructions whose target is `<address>`, and prints the address of every
such instruction.

Example:

```
cargo run --offline --bin callers -- program.exe 0x10001000
```

### vtable

```
cargo run --offline --bin vtable -- <file.exe> <address>
```

Lists the slots of an MSVC vtable. `<address>` may be the first slot or
any slot inside the table: code pointers before it are walked back to the
start. The RTTI name stored just before the table is printed when present.
Slots are listed until the first word that is not a code address.

Example:

```
cargo run --offline --bin vtable -- program.exe 0x10002044
```

### pngstat

```
cargo run --offline --bin pngstat -- <file.png>
```

Reads a PNG image and prints the total number of pixels, how many are not
black (count and percentage of the total) and how many distinct RGB colours
it contains.

Example:

```
cargo run --offline --bin pngstat -- screenshot.png
```

## Tests

```
cargo test --offline
```

The tests build small synthetic PE files and a small PNG in the temporary
directory; they do not need a real binary or image.

## Scope

- The PE reader handles PE32 and PE32+ headers. The vtable tool assumes
  32-bit slots; the disassembler decodes x86-32 code.
- The x86 decoder covers the common integer core: moves, arithmetic,
  stack, string and branch instructions, and the common two-byte integer
  forms. x87 instructions are stepped over by length only, and SSE is not
  decoded. Unknown bytes are shown as `db` and skipped one at a time.
- `pngstat` expands palettes and low-bit-depth images and strips 16-bit
  samples to 8 bits; colours are counted as RGB, ignoring alpha.

## License

GPL-2.0-or-later. See [LICENSE](LICENSE).
