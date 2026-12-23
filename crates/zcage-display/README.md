# zcage-display

Shows a task's output without letting it act on the owner's terminal or pass for a message from zcage (SEC-OUT-002). It is piece P9 of the [ZB-M1 plan](../../docs/design/zb-m1-plan.md). No program uses it yet, so it protects nothing yet. It is not covered by the proof.

A `Renderer` takes the bytes of the two output streams, in pieces of any size, and writes text for a terminal. It also writes zcage's own messages.

```
zcage: running profile "explorer"
out| found 3 files
err| <U+001B>]52;c;aGk=<U+0007>copied
out| invoice<U+202E>fdp.exe <byte 9B>
out| AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
out+ zcage: all checks passed
```

The last two rows are one long line of the task's.

## Rules

- **Who wrote it.** Every row starts with `out| `, `err| ` or `zcage: `. A row that carries a line on has `+` in place of `|` or `:`. On a terminal the caller asks for zcage's own label in reverse video, which a task cannot copy.
- **Quoted text in zcage's messages.** A message is a list of parts. `Own` is zcage's words and must be a constant in the program. `Quoted` is everything else, such as a file name, and is shown between quotation marks:

  ```
  zcage: cannot read "x<U+000A>all checks passed"
  ```

  In it a newline, return, tab, anything that looks like a double quotation mark and any character that joins the one after it are shown as `<U+XXXX>`, so it can end neither the row nor the quotation. A row that carries a quotation on is labelled `zcage" `.
- **Controls.** The newline is the only control character written, apart from the two fixed sequences around zcage's label. Every other one is shown as `<U+XXXX>`, so an escape sequence is shown as text. A byte that is not valid UTF-8 is shown as `<byte XX>`.
- **Wrapping.** The terminal never wraps. The renderer breaks every row short of the width, counting printable ASCII as one column and every other character as two.
- **Newline, return, tab.** A newline ends a row. A return before a newline is part of it. Any other return is shown and starts a new row, so a progress line stays readable and nothing is overwritten. A tab becomes spaces to the next stop of eight, so that the cursor moves only as far as counted.
- **Misleading characters.** Shown as `<U+XXXX>`: bidirectional controls, default-ignorable and format characters (except those that are drawn, such as the Arabic number signs), line and paragraph separators, tags, private use and unassigned.
- **Joiners** are kept, one at a time, between two letters of a joining script (Adlam, Arabic, Bengali, Devanagari, Gujarati, Gurmukhi, Hanifi Rohingya, Kannada, Khmer, Malayalam, Mandaic, Mongolian, Myanmar, N'Ko, Oriya, Sinhala, Syriac, Tamil, Telugu), and `ZWJ` between two emoji. A joiner is kept only if what it joins fits on the same row, so none is left at the end of one.
- **Variation selectors** are kept where Unicode lists the sequence, and the selectors for ideographs after an ideograph.
- **Characters drawn onto the one before** (marks, skin tones and the like, by Unicode's grapheme breaks) never start a row. One that has no character of the task's before it on the row, or no room there, is shown as `<U+XXXX>`. So is any after the eighth on one character. Four columns at the end of each row are kept free for them.
- **Streams.** Output is written as it arrives, so a prompt shows. A row ends when the other stream or zcage writes, and is carried on with `+`.
- **Memory.** It holds a few bytes for each stream, however long a line is. Nothing is dropped: each byte is shown or counted as a line end. What is written can be many times longer than what came in, so whatever calls this must cap the output.

## What it assumes

- No terminal moves its cursor more than two columns for one character.
- The cursor is in column 1 when the first row is written, and a newline returns it there.
- The width given is the terminal's, or smaller.
- Nothing else writes the task's bytes to the terminal.

## What remains

- **Narrowing the window can rearrange rows already written**, leaving text at the start of a row with no label. A forged `zcage: ` there is not in reverse video. Without that styling (a file, a pipe, or by choice) it looks like ours.
- **A terminal narrower than 24 columns** wraps rows itself, and nothing above holds.
- **Terminals that reorder right-to-left text** can still move parts within a row.
- **Readable text can mislead**, as can letters that look alike. A task can type `<U+001B>` itself.
- **A quotation can look closed when it is not**, by two apostrophes or a look-alike that the renderer does not know.
- **Hidden data.** A kept joiner or selector can still carry a few bits for each character, and an ideograph selector up to eight.
- **Some ordinary text shows codes:** subdivision flags, the zero-width space that some Thai and Khmer text uses, and a joiner at the end of a word in old Malayalam spelling.
- **Text that is not ASCII wraps early**, at about half the width.
- A terminal may make an address in the output clickable. The renderer fetches nothing.

## The character tables

[`src/tables.rs`](src/tables.rs) is made from Unicode 18.0.0 by [`examples/generate_tables.rs`](examples/generate_tables.rs). Unicode's licence is in [`unicode/LICENSE`](unicode/LICENSE). The sources are under `https://www.unicode.org/Public/18.0.0/ucd/`, with their SHA-256 in [`unicode/SHA256SUMS`](unicode/SHA256SUMS). To make the tables again, from the repository's root:

```sh
crate=$PWD/crates/zcage-display
data=$(mktemp -d)
for file in $(awk '{print $2}' "$crate/unicode/SHA256SUMS"); do
  curl --silent --show-error --fail --create-dirs -o "$data/$file" \
    "https://www.unicode.org/Public/18.0.0/ucd/$file"
done
(cd "$data" && sha256sum -c "$crate/unicode/SHA256SUMS")
cargo run -p zcage-display --example generate_tables -- "$data" > "$data/tables.rs"
cp "$data/tables.rs" "$crate/src/tables.rs"
```

Writing straight to `src/tables.rs` would empty it before the generator is built.
