# The Max 2.x/3.x binary patcher format (`pmax`)

Reverse-engineered for `autopsy` in September 2026, verified byte-for-byte against a 619-file
corpus. **We know of no other public description of this format** — Cycling '74 never documented it,
Max 4 and later refuse to open these files, and only Max 3 can convert them (manually, one file at
a time, on period hardware). A 1990s Max artwork whose patches survive only in this form is
therefore unreadable without either a working 68k Mac or a walker like this one.

Published here so other collections can reuse it; contributions of corrections are welcome.

## Why it matters for conservation

The patch IS the artwork: object graph, state machine, the names the artist chose. In a 1994
surveillance installation the state vocabulary — `idle`, `scanning`, `choosing`, `target`, `locked`,
`firing`, `verifying`, `hit`, `lost`, `zeroing` — is readable directly from the token stream, as are
the authored externals (`VNSII`, `headtracker`, `pantilt`, `limit`) the piece cannot run without.

## Identification

| where | value |
|---|---|
| magic | `02 00 00 00` `70 6d 61 78` (`"pmax"` at offset 4) |
| Mac type/creator | `maxb` / `max2` |
| extension | usually **none** — AmigaDOS-style bare names are the norm on these Mac disks |

Dispatch by magic. An extension-driven pipeline misses every one of them.

## The stream

The binary form is a **tokenised version of the `max v2;` text format**. Same statements, same
vocabulary; only the encoding differs.

```
02 00 00 00 'pmax'   header
a0                   statement terminator ('#N …' / '#P …' lines)
id >= 0x71           SYMBOL — see below
0x50..0x6f           inline small int, value = byte - 0x50
0x11 <b>             int, 1-byte payload
0x12 <b> <b>         int, 2-byte payload, little-endian, SIGNED
0x14 <b> <b> <b> <b> int, 4-byte payload, little-endian, signed (e.g. a box's font word)
0x16 <b>             int, 1-byte payload (font id)
0x24 <b> <b> <b> <b> float, 4-byte little-endian IEEE 754
0xc0..0xc9           abstraction argument #0..#9
0x00                 padding, skip
```

### Symbols

Symbol ids run consecutively from `0x71`. The **first** mention of a symbol carries its
NUL-terminated name (sometimes behind a `0x01` flag byte); every later use is the bare id.

```
id <= 0x7f            one byte
id  > 0x7f            escape pair: 0x31/0x32/0x33 + ((id - 0x70) & 0xff)
```

Ids start ABOVE the inline-int range (`0x50..0x6f`) on purpose — that is what makes the stream
unambiguous without a length prefix.

### Worked example

The Max tutorial patch `1. Saying "Hello!"`, 120 bytes, decodes exactly to its known text form:

```
02 00 00 00 'pmax'
00 71 "v2\0"                                   → max v2;
a0 72 "#N\0" 73 "vpatcher\0" 11 6d 11 4f 12 fe 01 11 d3
                                               → #N vpatcher 109 79 510 211;
a0 74 "#P\0" 75 "newex\0" 11 27 11 51 11 31 14 0a 00 16 00 76 "print\0"
                                               → #P newex 39 81 49 1441802 print;
a0 74 77 "message\0" 11 27 11 25 11 32 14 0a 00 16 00 78 "Hello!\0"
                                               → #P message 39 37 50 1441802 Hello!;
a0 74 79 "connect\0" 50 50 51 50                → #P connect 0 0 1 0;
a0 74 7a "pop\0" a0                             → #P pop;
```

Note `74` standing in for `#P` from its second use onward, and `50 50 51 50` decoding to
`0 0 1 0` — the inline-int offset. `14 0a 00 16 00` is ONE 4-byte value, the box's font word
`0x0016000a` (font 22, size 10), which Max's own text writer prints as the composite `1441802`
(`196617` = `0x00030009`, font 3 size 9, is the common one).

### Corrections (October 2026)

The first version of this description read `0x12` unsigned, `0x14` as two bytes, and did not know
`0x24` or `0xc0..0xc9`. Effects found on a real artwork: `limit -200 200` decoded as `limit 65336 200`,
`limit -800 500` as `limit 64736 500`, `* 63.661976` as `*`, and an abstraction's `#1` as nothing. Each
correction was checked against the bytes of real patches; the tokenizer now walks a 1195-statement
artwork patch with zero uninterpreted bytes.

### Connection indices

In `#P connect a b c d` (from box `a` outlet `b` to box `c` inlet `d`), boxes are numbered **per
patcher in reverse order of appearance**: the last box before the `connect` lines is index 0. A nested
`#N vpatcher … #P pop` block counts as one box (the `#P newobj … p name` after the `pop`); comments are
boxes; `#N comlet`, `#X add`, `#N coll`/`#T`, `#N vpreset`/`#X append` annotate the neighbouring box and
are not boxes.

## Statement grammar

Statement heads seen across the corpus: `#N`, `#P`, `#K`, `#X`, `#T`, `#B`.

| statement | meaning |
|---|---|
| `#N vpatcher x y x y` | opens a (sub)patcher; the outermost one is the patch itself |
| `#P newex x y w font CLASS args…` | object box — the first symbol after the geometry is the class |
| `#P message / comment / comlet …` | the trailing symbols are DATA, not a class |
| `#P number / toggle / button / …` | a UI box; the type IS the class |
| `#P connect / fasten / hidden connect` | a patchline |
| `#P pop` | closes a vpatcher |

## Coverage and limits

Measured over 619 binary patches (Max 3 example collections, help files, RTC-lib, KayObjects, plus
the artwork itself):

- **98.5 %** of statements parse with a valid head
- **88.7 %** of files walk cleanly through to `#P pop`
- 100 % yield a usable object inventory

The remaining files resynchronise late; a walker should report that honestly (we mark such a walk
`partial` with the count of uninterpreted bytes) rather than present a truncated inventory as
complete. Tags beyond those listed above may exist in patches we have not seen.

## Reference implementation

`src/autopsy/static/tools/max_patch.py` — `_pmax_statements()` (tokeniser), `_parse_pmax()`
(statements → object/patchline inventory). Pure Python, bounded, parse-never-execute. The text form
(`max v2;`) is handled by `_parse_mxt()` in the same module and feeds the same downstream findings.
