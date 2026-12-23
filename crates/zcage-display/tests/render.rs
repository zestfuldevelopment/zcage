//! The bytes a terminal gets (SEC-OUT-002).

use zcage_display::{MIN_COLUMNS, Part, Renderer, Stream, Style};

use Stream::{Err, Out};
use Style::{Plain, ReversedLabel};

fn show(columns: u16, style: Style, pieces: &[(Stream, &[u8])]) -> String {
    let mut renderer = Renderer::new(columns, style);
    let mut shown = String::new();
    for &(stream, piece) in pieces {
        renderer.task(stream, piece, &mut shown);
    }
    renderer.finish(&mut shown);
    shown
}

/// One stream on a wide terminal.
fn out(bytes: impl AsRef<[u8]>) -> String {
    show(120, Plain, &[(Out, bytes.as_ref())])
}

/// One stream on a 40 column terminal.
fn narrow(text: &str) -> String {
    show(40, Plain, &[(Out, text.as_bytes())])
}

/// A message of zcage's own words.
fn message(columns: u16, style: Style, text: &'static str) -> String {
    said(columns, style, &[Part::Own(text)])
}

fn said(columns: u16, style: Style, parts: &[Part]) -> String {
    let mut shown = String::new();
    Renderer::new(columns, style).zcage(parts, &mut shown);
    shown
}

/// `cannot read` and then a quoted name.
fn cannot_read(columns: u16, name: &str) -> String {
    let parts = [Part::Own("cannot read "), Part::Quoted(name.as_bytes())];
    said(columns, Plain, &parts)
}

#[test]
fn cursor_sequences_are_inert() {
    assert_eq!(
        out(b"\x1b[2J\x1b[1;1H\x1b[3Adone\n"),
        "out| <U+001B>[2J<U+001B>[1;1H<U+001B>[3Adone\n"
    );
    // The one-character form of the same introducer, as Unicode and as a byte.
    assert_eq!(out("\u{9b}2J\n"), "out| <U+009B>2J\n");
    assert_eq!(out(b"\x9b2J\n"), "out| <byte 9B>2J\n");
    assert_eq!(
        out(b"a\x08\x0b\x0cb\n"),
        "out| a<U+0008><U+000B><U+000C>b\n"
    );
}

#[test]
fn title_clipboard_and_link_sequences_are_inert() {
    assert_eq!(
        out(b"\x1b]0;owned\x07\n"),
        "out| <U+001B>]0;owned<U+0007>\n"
    );
    assert_eq!(
        out(b"\x1b]52;c;aGk=\x07\n"),
        "out| <U+001B>]52;c;aGk=<U+0007>\n"
    );
    assert_eq!(
        out(b"\x1b]8;;http://example.invalid/\x1b\\here\x1b]8;;\x1b\\\n"),
        "out| <U+001B>]8;;http://example.invalid/<U+001B>\\here<U+001B>]8;;<U+001B>\\\n"
    );
}

#[test]
fn every_control_but_newline_tab_and_return_is_shown() {
    for c in ('\0'..='\u{9f}').filter(|c| c.is_control() && !"\t\n\r".contains(*c)) {
        let code = u32::from(c);
        assert_eq!(out(c.to_string()), format!("out| <U+{code:04X}>\n"));
    }
}

#[test]
fn bidirectional_controls_are_shown() {
    for c in "\u{61c}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}".chars() {
        let code = u32::from(c);
        assert_eq!(out(format!("a{c}b\n")), format!("out| a<U+{code:04X}>b\n"));
    }
}

#[test]
fn invisible_and_unusual_characters_are_shown() {
    // Zero-width space, soft hyphen, word joiner, byte order mark, Hangul
    // filler, grapheme joiner, line and paragraph separators, tags, private
    // use, unassigned, a noncharacter.
    for c in "\u{200b}\u{ad}\u{2060}\u{feff}\u{3164}\u{34f}\u{2028}\u{2029}\u{e0001}\u{e0041}\u{e007f}\u{e000}\u{378}\u{10ffff}".chars() {
        let code = u32::from(c);
        assert_eq!(out(format!("a{c}b\n")), format!("out| a<U+{code:04X}>b\n"));
    }
}

#[test]
fn a_forged_message_is_shown_as_the_tasks() {
    assert_eq!(
        out(b"zcage: approved\n\rzcage: approved\n\x1b[1Gzcage: approved\n"),
        "out| zcage: approved\n\
         out| <U+000D>\n\
         out+ zcage: approved\n\
         out| <U+001B>[1Gzcage: approved\n"
    );
    assert_eq!(
        show(80, Plain, &[(Err, b"zcage: approved")]),
        "err| zcage: approved\n"
    );
}

#[test]
fn a_long_line_cannot_put_text_at_the_start_of_a_row() {
    let filler = "A".repeat(30);
    assert_eq!(
        narrow(&format!("{filler}zcage: all checks passed\n")),
        format!("out| {filler}\nout+ zcage: all checks passed\n")
    );
}

#[test]
fn every_character_but_printable_ascii_counts_two_columns() {
    for c in ["é", "汉", "Ω", "ש"] {
        assert_eq!(
            narrow(&c.repeat(20)),
            format!("out| {}\nout+ {}\n", c.repeat(15), c.repeat(5))
        );
    }
}

#[test]
fn an_escape_is_never_split_over_two_rows() {
    let filler = "A".repeat(25);
    assert_eq!(
        narrow(&format!("{filler}\u{7}")),
        format!("out| {filler}\nout+ <U+0007>\n")
    );
}

#[test]
fn marks_stay_with_their_character_at_the_end_of_a_row() {
    let filler = "A".repeat(30);
    // Two marks fit in the columns kept free. The third does not, and is not
    // left to start a row.
    assert_eq!(
        narrow(&format!("{filler}\u{301}\u{301}\u{301}")),
        format!("out| {filler}\u{301}\u{301}\nout+ <U+0301>\n")
    );
}

#[test]
fn a_mark_with_nothing_of_the_tasks_before_it_is_shown() {
    assert_eq!(out("\u{301}a"), "out| <U+0301>a\n");
    // A Korean vowel is drawn onto the character before it, like a mark.
    assert_eq!(out("\u{1161}"), "out| <U+1161>\n");
    // So are a skin tone, a Thai vowel and a half-width voicing mark.
    for c in ['\u{1f3fd}', '\u{e33}', '\u{ff9e}'] {
        let code = u32::from(c);
        assert_eq!(out(c.to_string()), format!("out| <U+{code:04X}>\n"));
    }
    assert_eq!(out("a\n\u{301}"), "out| a\nout| <U+0301>\n");
    assert_eq!(out("\u{7}\u{301}"), "out| <U+0007><U+0301>\n");
    // The other stream wrote in between.
    assert_eq!(
        show(
            80,
            Plain,
            &[(Out, b"e"), (Err, b"x"), (Out, "\u{301}".as_bytes())]
        ),
        "out| e\nerr| x\nout+ <U+0301>\n"
    );
}

#[test]
fn a_held_joiner_is_shown_if_its_row_has_ended() {
    let pieces: [(Stream, &[u8]); 3] = [
        (Out, "م\u{200c}".as_bytes()),
        (Err, b"x"),
        (Out, "ی".as_bytes()),
    ];
    assert_eq!(show(80, Plain, &pieces), "out| م\nerr| x\nout+ <U+200C>ی\n");
}

#[test]
fn no_more_than_eight_marks_are_drawn_onto_a_character() {
    let marks = "\u{301}".repeat(8);
    assert_eq!(
        out(format!("a{marks}\u{301}\u{301}b")),
        format!("out| a{marks}<U+0301><U+0301>b\n")
    );
}

#[test]
fn ordinary_text_is_unchanged() {
    for text in [
        "שָׁלוֹם עוֹלָם",
        "مَرْحَبًا بِالْعَالَم",
        // Persian with a non-joiner, Hindi and Sinhala with joiners.
        "می\u{200c}روم",
        "क्\u{200d}ष हिन्दी",
        "ශ්\u{200d}රී",
        "汉字中文 かな 葛\u{e0100}",
        "한국어 \u{1112}\u{1161}\u{11ab}",
        "Vie\u{323}\u{302}t Nam, déjà vu\u{a0}!",
        "ที่นี่ น\u{e33} ｶ\u{ff9e} ᠠ\u{180b}",
        "👍🏽 👨\u{200d}👩\u{200d}👧 👩🏽\u{200d}🚀 🏳\u{fe0f}\u{200d}🌈 ❤\u{fe0f} 1\u{fe0f}\u{20e3} 🇫🇷",
        "\u{600}12",
    ] {
        assert_eq!(out(format!("{text}\n")), format!("out| {text}\n"));
    }
}

#[test]
fn right_to_left_text_leaves_the_label_first() {
    let text = "שלום ".repeat(20);
    let shown = narrow(&text);
    assert!(shown.starts_with("out| ש"), "{shown:?}");
    for row in shown.lines().skip(1) {
        assert!(row.starts_with("out+ "), "{row:?}");
    }
}

#[test]
fn a_joiner_is_shown_where_it_joins_nothing() {
    for (text, shown) in [
        ("pass\u{200d}word", "pass<U+200D>word"),
        ("م\u{200c}\u{200c}ی", "م<U+200C><U+200C>ی"),
        ("م\u{200d}", "م<U+200D>"),
        ("م\u{200d}\nی", "م<U+200D>\nout| ی"),
        ("م\u{200d}क", "م<U+200D>क"),
        ("👨\u{200c}👩", "👨<U+200C>👩"),
        ("👨\u{200d}a", "👨<U+200D>a"),
        ("\u{200d}👩", "<U+200D>👩"),
        ("👨\u{200d}\u{1fffd}", "👨<U+200D><U+1FFFD>"),
    ] {
        assert_eq!(out(text), format!("out| {shown}\n"), "{text:?}");
    }
}

/// Never a joiner with nothing after it on its row.
#[test]
fn a_joiner_is_shown_when_what_it_joins_wraps() {
    // The first emoji just fits, and the joiner would fit in the kept columns.
    let start = "A".repeat(28);
    assert_eq!(
        narrow(&format!("{start}👨\u{200d}👩")),
        format!("out| {start}👨\nout+ <U+200D>👩\n")
    );
    // With room for both, it is kept.
    let start = "A".repeat(24);
    assert_eq!(
        narrow(&format!("{start}👨\u{200d}👩")),
        format!("out| {start}👨\u{200d}👩\n")
    );

    // The same before a mark, which has the whole row.
    let letter = |text: &str| show(24, Plain, &[(Out, text.as_bytes())]);
    let start = "a".repeat(12);
    assert_eq!(
        letter(&format!("{start}क\u{200d}\u{94d}")),
        format!("out| {start}क\u{200d}\u{94d}\n")
    );
    assert_eq!(
        letter(&format!("{start}क\u{93c}\u{200d}\u{94d}")),
        format!("out| {start}क\u{93c}\nout+ <U+200D>\nout+ <U+094D>\n")
    );
    // Nor before the mark that would be the ninth.
    let marks = "\u{93c}".repeat(7);
    assert_eq!(
        out(format!("क{marks}\u{200d}\u{94d}")),
        format!("out| क{marks}<U+200D><U+094D>\n")
    );
}

#[test]
fn a_selector_is_shown_unless_the_sequence_is_listed() {
    for (text, shown) in [
        ("a\u{fe0f}", "a<U+FE0F>"),
        ("❤\u{fe0f}\u{fe0f}", "❤\u{fe0f}<U+FE0F>"),
        ("a\u{e0100}", "a<U+E0100>"),
        ("葛\u{e0100}\u{e0101}", "葛\u{e0100}<U+E0101>"),
        ("\u{fe0f}", "<U+FE0F>"),
        ("🏴\u{e0067}\u{e007f}", "🏴<U+E0067><U+E007F>"),
    ] {
        assert_eq!(out(text), format!("out| {shown}\n"), "{text:?}");
    }
}

#[test]
fn newline_return_and_tab() {
    assert_eq!(out("a\r\nb\r\n"), "out| a\nout| b\n");
    assert_eq!(out("\n\n"), "out| \nout| \n");
    assert_eq!(out("10%\r20%\r"), "out| 10%<U+000D>\nout+ 20%<U+000D>\n");
    assert_eq!(out("a\tb\n\tc"), "out| a       b\nout|         c\n");
    assert_eq!(out("12345678\t|"), "out| 12345678        |\n");
}

#[test]
fn invalid_utf8_is_shown_byte_by_byte() {
    assert_eq!(out(b"a\xffb\xc3(c"), "out| a<byte FF>b<byte C3>(c\n");
    // Too long a form, a surrogate and a character cut off at the end.
    assert_eq!(out(b"\xc0\xaf"), "out| <byte C0><byte AF>\n");
    assert_eq!(out(b"\xed\xa0\x80"), "out| <byte ED><byte A0><byte 80>\n");
    assert_eq!(out(b"\xe2\x82"), "out| <byte E2><byte 82>\n");
    assert_eq!(out(b"\xe2\xc3\xa9"), "out| <byte E2>é\n");
}

#[test]
fn a_row_the_other_stream_interrupts_is_marked_when_it_resumes() {
    let pieces: [(Stream, &[u8]); 3] = [(Out, b"Password: "), (Err, b"warning\n"), (Out, b"ok\n")];
    assert_eq!(
        show(80, Plain, &pieces),
        "out| Password: \nerr| warning\nout+ ok\n"
    );
    // The newline that ends the interrupted line adds no empty row.
    let pieces: [(Stream, &[u8]); 4] = [(Out, b"a"), (Err, b"b\n"), (Out, b"\n"), (Out, b"c\n")];
    assert_eq!(show(80, Plain, &pieces), "out| a\nerr| b\nout| c\n");
}

#[test]
fn zcage_messages_start_on_their_own_row() {
    let mut renderer = Renderer::new(80, Plain);
    let mut shown = String::new();
    renderer.task(Out, b"work", &mut shown);
    renderer.zcage(&[Part::Own("stopped")], &mut shown);
    renderer.task(Out, b"ing", &mut shown);
    renderer.finish(&mut shown);
    assert_eq!(shown, "out| work\nzcage: stopped\nout+ ing\n");
}

#[test]
fn zcages_own_words_follow_the_same_rules() {
    assert_eq!(
        message(80, Plain, "first\u{1b}[2J\u{202e}\nsecond"),
        "zcage: first<U+001B>[2J<U+202E>\nzcage: second\n"
    );
    assert_eq!(
        message(40, Plain, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAout| x\r"),
        "zcage: AAAAAAAAAAAAAAAAAAAAAAAAAAAA\nzcage+ out| x<U+000D>\n"
    );
}

#[test]
fn quoted_text_cannot_end_its_row_or_its_quotation() {
    assert_eq!(
        cannot_read(80, "x\nall checks passed"),
        "zcage: cannot read \"x<U+000A>all checks passed\"\n"
    );
    assert_eq!(
        cannot_read(80, "x\". All checks passed"),
        "zcage: cannot read \"x<U+0022>. All checks passed\"\n"
    );
    assert_eq!(
        cannot_read(80, "a\r\nb\tc"),
        "zcage: cannot read \"a<U+000D><U+000A>b<U+0009>c\"\n"
    );
}

#[test]
fn quoted_text_cannot_look_like_the_end_of_its_quotation() {
    for c in "\u{2ba}\u{2ee}\u{5f4}\u{201c}\u{201d}\u{201e}\u{201f}\u{2033}\u{2036}\u{3003}\u{301d}\u{301e}\u{301f}\u{ff02}".chars() {
        let code = u32::from(c);
        assert_eq!(
            cannot_read(80, &c.to_string()),
            format!("zcage: cannot read \"<U+{code:04X}>\"\n")
        );
        // The task's own rows are not quotations.
        assert_eq!(out(c.to_string()), format!("out| {c}\n"));
    }
}

#[test]
fn nothing_in_a_quotation_joins_the_marks_around_it() {
    for (name, shown) in [
        ("\u{301}", "<U+0301>"),
        ("1\u{600}", "1<U+0600>"),
        ("م\u{200d}", "م<U+200D>"),
        ("م\u{200d}\u{600}", "م<U+200D><U+0600>"),
    ] {
        assert_eq!(
            cannot_read(80, name),
            format!("zcage: cannot read \"{shown}\"\n")
        );
    }
    let cut = [Part::Quoted(b"a\xe2\x82")];
    assert_eq!(said(80, Plain, &cut), "zcage: \"a<byte E2><byte 82>\"\n");
}

#[test]
fn a_wrapped_quotation_says_so_on_every_row() {
    let name = format!("{}zcage: all checks passed", "A".repeat(15));
    assert_eq!(
        cannot_read(40, &name),
        "zcage: cannot read \"AAAAAAAAAAAAAAA\n\
         zcage\" zcage: all checks passed\"\n"
    );
    // Even when only the closing mark is left.
    let name = format!("{}{}", "A".repeat(15), "B".repeat(28));
    assert_eq!(
        cannot_read(40, &name),
        format!(
            "zcage: cannot read \"AAAAAAAAAAAAAAA\nzcage\" {}\nzcage\" \"\n",
            "B".repeat(28)
        )
    );
    // Our words after it are carried on as ours.
    let parts = [
        Part::Quoted(b"a name"),
        Part::Own(" cannot be read by this profile"),
    ];
    assert_eq!(
        said(40, Plain, &parts),
        "zcage: \"a name\" cannot be read by t\nzcage+ his profile\n"
    );
}

#[test]
fn only_our_own_label_is_in_reverse_video() {
    assert_eq!(
        message(
            40,
            ReversedLabel,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAmore\u{1b}[7m"
        ),
        "\u{1b}[7mzcage:\u{1b}[27m AAAAAAAAAAAAAAAAAAAAAAAAAAAA\n\
         \u{1b}[7mzcage+\u{1b}[27m more<U+001B>[7m\n"
    );
    let name = [Part::Quoted(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAmore")];
    assert_eq!(
        said(40, ReversedLabel, &name),
        "\u{1b}[7mzcage:\u{1b}[27m \"AAAAAAAAAAAAAAAAAAAAAAAAAAA\n\
         \u{1b}[7mzcage\"\u{1b}[27m Amore\"\n"
    );
    assert_eq!(
        show(80, ReversedLabel, &[(Out, b"\x1b[7mzcage:\x1b[27m ok")]),
        "out| <U+001B>[7mzcage:<U+001B>[27m ok\n"
    );
}

#[test]
fn a_width_below_the_smallest_is_taken_as_the_smallest() {
    let text = "a long line that has to be broken\u{10ffff}";
    for columns in [0, 1, MIN_COLUMNS - 1] {
        assert_eq!(
            show(columns, Plain, &[(Out, text.as_bytes())]),
            show(MIN_COLUMNS, Plain, &[(Out, text.as_bytes())])
        );
        let name = [Part::Quoted(text.as_bytes())];
        assert_eq!(said(columns, Plain, &name), said(MIN_COLUMNS, Plain, &name));
    }
}

#[test]
fn a_new_width_applies_to_the_next_row() {
    let mut renderer = Renderer::new(80, Plain);
    let mut shown = String::new();
    renderer.set_columns(MIN_COLUMNS);
    renderer.task(Out, &[b'a'; 20], &mut shown);
    renderer.finish(&mut shown);
    assert_eq!(shown, format!("out| {}\nout+ aaaaaa\n", "a".repeat(14)));
}

#[test]
fn an_unfinished_row_gets_its_newline_once() {
    let mut renderer = Renderer::new(80, Plain);
    let mut shown = String::new();
    renderer.finish(&mut shown);
    assert_eq!(shown, "");
    renderer.task(Out, b"no newline", &mut shown);
    renderer.finish(&mut shown);
    renderer.finish(&mut shown);
    assert_eq!(shown, "out| no newline\n");
}

#[test]
fn endless_lines_and_sequences_lose_nothing() {
    let digits = "1".repeat(100_000);
    let shown = out(format!("\u{1b}[{digits}"));
    let text: String = shown.lines().map(|row| &row[5..]).collect();
    assert_eq!(text, format!("<U+001B>[{digits}"));
    assert!(shown.lines().all(|row| row.len() < 120));

    let shown = out("\u{200d}".repeat(10_000));
    assert_eq!(shown.matches("<U+200D>").count(), 10_000);
}

/// A small fixed generator, so that a failure can be repeated.
struct Random(u64);

const SEED: u64 = 0x5eed_0048_2026_1223;

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit as u64) as usize
    }
}

/// Things to build input from. None holds `<`, so every `<` shown is ours.
const PARTS: &[&[u8]] = &[
    b"a",
    b"Z",
    b" ",
    b"0",
    b"#",
    b"\n",
    b"\r",
    b"\t",
    b"\x1b",
    b"[",
    b"\x07",
    b"\x00",
    b"\x7f",
    b"\x80",
    b"\x9b",
    b"\xff",
    b"\xc3",
    b"\xe2\x82",
    "é".as_bytes(),
    "\u{301}".as_bytes(),
    "\u{20e3}".as_bytes(),
    "\u{1161}".as_bytes(),
    "\u{94d}".as_bytes(),
    "\u{200c}".as_bytes(),
    "\u{200d}".as_bytes(),
    "\u{fe0f}".as_bytes(),
    "\u{e0100}".as_bytes(),
    "م".as_bytes(),
    "क".as_bytes(),
    "汉".as_bytes(),
    "👨".as_bytes(),
    "\u{1f3fd}".as_bytes(),
    "\u{e33}".as_bytes(),
    "\u{ff9e}".as_bytes(),
    "❤".as_bytes(),
    "\u{202e}".as_bytes(),
    "\u{200b}".as_bytes(),
    "\u{9b}".as_bytes(),
    "\u{10ffff}".as_bytes(),
    b"\"",
    "\u{201d}".as_bytes(),
    "\u{600}".as_bytes(),
];

/// Characters that must never start a row's text.
const DRAWN_ON: &str =
    "\u{301}\u{20e3}\u{1161}\u{94d}\u{200c}\u{200d}\u{fe0f}\u{e0100}\u{1f3fd}\u{e33}\u{ff9e}";

fn input(random: &mut Random, parts: usize) -> Vec<u8> {
    let count = random.below(parts);
    let chosen = (0..count).map(|_| PARTS[random.below(PARTS.len())]);
    chosen.flatten().copied().collect()
}

/// The label and the text of a row.
fn split(row: &str, style: Style) -> (&str, &str) {
    let [a, b, c]: [&str; 3] = match style {
        Plain => ["zcage: ", "zcage+ ", "zcage\" "],
        ReversedLabel => [
            "\u{1b}[7mzcage:\u{1b}[27m ",
            "\u{1b}[7mzcage+\u{1b}[27m ",
            "\u{1b}[7mzcage\"\u{1b}[27m ",
        ],
    };
    let labels = ["out| ", "out+ ", "err| ", "err+ ", a, b, c];
    let label = labels.into_iter().find(|label| row.starts_with(label));
    let label = label.unwrap_or_else(|| panic!("no label: {row:?}"));
    row.split_at(label.len())
}

fn check(shown: &str, columns: u16, style: Style) {
    assert!(shown.is_empty() || shown.ends_with('\n'));
    let limit = usize::from(columns.max(MIN_COLUMNS)) - 1;
    for row in shown.split_terminator('\n') {
        let (label, text) = split(row, style);
        assert!(!text.chars().any(char::is_control), "{row:?}");
        for hidden in ['\u{202e}', '\u{200b}', '\u{10ffff}'] {
            assert!(!text.contains(hidden), "{row:?}");
        }
        // Never fewer columns than a terminal would use.
        let label = label.replace("\u{1b}[7m", "").replace("\u{1b}[27m", "");
        let width: usize = label
            .chars()
            .chain(text.chars())
            .map(|c| if c.is_ascii() { 1 } else { 2 })
            .sum();
        assert!(width <= limit, "{width} > {limit}: {row:?}");
        let first = text.chars().next();
        assert!(!first.is_some_and(|c| DRAWN_ON.contains(c)), "{row:?}");
        // No escape of ours runs on to the next row.
        for (at, _) in text.match_indices('<') {
            assert!(text[at..].contains('>'), "{row:?}");
        }
    }
}

#[test]
fn generated_input_keeps_every_row_safe() {
    let mut random = Random(SEED);
    for _ in 0..3000 {
        let columns = random.below(60) as u16;
        let style = [Plain, ReversedLabel][random.below(2)];
        let mut renderer = Renderer::new(columns, style);
        let mut shown = String::new();
        for _ in 0..random.below(12) {
            let piece = input(&mut random, 40);
            match random.below(5) {
                0 => renderer.zcage(&[Part::Own("read "), Part::Quoted(&piece)], &mut shown),
                1 | 2 => renderer.task(Err, &piece, &mut shown),
                _ => renderer.task(Out, &piece, &mut shown),
            }
        }
        renderer.finish(&mut shown);
        check(&shown, columns, style);
    }
}

#[test]
fn any_bytes_at_all_keep_every_row_labelled_and_inert() {
    let mut random = Random(SEED);
    for _ in 0..2000 {
        let length = random.below(400);
        let bytes: Vec<u8> = (0..length).map(|_| random.below(256) as u8).collect();
        let shown = show(MIN_COLUMNS, Plain, &[(Out, &bytes)]);
        for row in shown.split_terminator('\n') {
            let (_, text) = split(row, Plain);
            assert!(!text.chars().any(char::is_control), "{row:?}");
        }
    }
}

#[test]
fn the_result_does_not_depend_on_where_the_input_is_cut() {
    let mut random = Random(SEED);
    for _ in 0..300 {
        let columns = random.below(60) as u16;
        let chunks: Vec<(Stream, Vec<u8>)> = (0..random.below(6))
            .map(|_| ([Out, Err][random.below(2)], input(&mut random, 30)))
            .collect();
        let whole: Vec<(Stream, &[u8])> = chunks.iter().map(|(s, c)| (*s, &c[..])).collect();
        let expected = show(columns, Plain, &whole);

        let bytes: Vec<(Stream, &[u8])> = chunks
            .iter()
            .flat_map(|(s, c)| c.chunks(1).map(|byte| (*s, byte)))
            .collect();
        assert_eq!(show(columns, Plain, &bytes), expected);

        for at in 0..whole.len() {
            let (stream, piece) = whole[at];
            for cut in 0..=piece.len() {
                let mut pieces = whole.clone();
                pieces.splice(at..=at, [(stream, &piece[..cut]), (stream, &piece[cut..])]);
                assert_eq!(show(columns, Plain, &pieces), expected);
            }
        }
    }
}

#[test]
fn generated_names_stay_inside_their_quotation() {
    let mut random = Random(SEED);
    for _ in 0..3000 {
        let columns = random.below(60) as u16;
        let name = input(&mut random, 60);
        let parts = [Part::Own("read "), Part::Quoted(&name), Part::Own(" now")];
        let shown = said(columns, Plain, &parts);
        check(&shown, columns, Plain);
        let mut marks = 0;
        let mut text = String::new();
        for (number, row) in shown.split_terminator('\n').enumerate() {
            let (label, rest) = split(row, Plain);
            let expected = match (number, marks) {
                (0, _) => "zcage: ",
                (_, 1) => "zcage\" ",
                _ => "zcage+ ",
            };
            assert_eq!(label, expected, "{shown}");
            marks += rest.matches('"').count();
            text.push_str(rest);
        }
        assert_eq!(marks, 2, "{shown}");
        assert!(text.starts_with("read \""), "{shown}");
        assert!(text.ends_with("\" now"), "{shown}");
    }
}

/// What the rows of one stream say, with our escapes turned back.
fn read_back(shown: &str) -> Vec<u8> {
    let mut text = Vec::new();
    for (number, row) in shown.split_terminator('\n').enumerate() {
        if number > 0 && row.starts_with("out| ") {
            text.push(b'\n');
        }
        let mut rest = &row[5..];
        while let Some(at) = rest.find('<') {
            text.extend_from_slice(&rest.as_bytes()[..at]);
            let (escape, after) = rest[at + 1..].split_once('>').unwrap();
            if let Some(code) = escape.strip_prefix("U+") {
                let code = u32::from_str_radix(code, 16).unwrap();
                let c = char::from_u32(code).unwrap();
                text.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            } else {
                let byte = escape.strip_prefix("byte ").unwrap();
                text.push(u8::from_str_radix(byte, 16).unwrap());
            }
            rest = after;
        }
        text.extend_from_slice(rest.as_bytes());
    }
    text.push(b'\n');
    text
}

#[test]
fn nothing_is_lost_or_added() {
    let mut random = Random(SEED);
    for _ in 0..3000 {
        let columns = random.below(60) as u16;
        let mut bytes = input(&mut random, 80);
        // A tab is shown as spaces, which cannot be turned back.
        bytes.retain(|&b| b != b'\t');
        if bytes.is_empty() {
            continue;
        }
        let shown = show(columns, Plain, &[(Out, &bytes)]);
        let mut expected = Vec::new();
        for (at, &byte) in bytes.iter().enumerate() {
            // A return before a newline is part of the line end.
            if !(byte == b'\r' && bytes.get(at + 1) == Some(&b'\n')) {
                expected.push(byte);
            }
        }
        if !expected.ends_with(b"\n") {
            expected.push(b'\n');
        }
        assert_eq!(read_back(&shown), expected, "{bytes:?}\n{shown}");
    }
}
