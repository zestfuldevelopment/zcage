//! Shows a task's output without letting it act on the owner's terminal or pass
//! for a message from zcage (SEC-OUT-002).
//!
//! A [`Renderer`] takes the bytes of the task's two output streams, in pieces of
//! any size, and writes text for a terminal. The only control character it takes
//! from nowhere but itself is the newline. It breaks every row itself, so the
//! terminal never wraps one, and every row starts with a label that says who
//! wrote it. The README beside this crate says what it does not protect against.
//!
//! It assumes that the cursor is in column 1 when the first row is written and
//! that a newline returns it there.
#![forbid(unsafe_code)]

mod classes;
mod tables;

use classes::{
    hidden, joining_script, like_a_quotation_mark, mark, pictographic, prepends, variation,
    variation_selector,
};
use std::fmt::Write;

/// The narrowest terminal that rows are made for. A narrower one wraps them
/// itself, without labels, and nothing here holds.
pub const MIN_COLUMNS: u16 = 24;

/// Columns kept free at the end of a row, so that the marks of the last
/// character stay with it.
const RESERVE: usize = 4;

/// The most marks, joiners and selectors on one character.
const MAX_MARKS: u8 = 8;

const TAB_STOP: usize = 8;

const REVERSE_ON: &str = "\x1b[7m";
const REVERSE_OFF: &str = "\x1b[27m";

const ZWNJ: char = '\u{200c}';
const ZWJ: char = '\u{200d}';

/// One of the task's output streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Out,
    Err,
}

/// A piece of a message from zcage.
///
/// Only a constant in the program can be [`Own`](Part::Own), so text that
/// arrives while it runs has to be quoted:
///
/// ```
/// use zcage_display::Part;
/// let name = String::from("notes");
/// let message = [Part::Own("cannot read "), Part::Quoted(name.as_bytes())];
/// ```
///
/// ```compile_fail,E0597
/// use zcage_display::Part;
/// let name = String::from("notes");
/// let message = [Part::Own(&name)];
/// ```
#[derive(Clone, Copy, Debug)]
pub enum Part<'a> {
    /// zcage's own words. A newline in them starts a new row of the message.
    Own(&'static str),
    /// Text that zcage did not write, such as a file name. It is shown between
    /// quotation marks, and nothing in it can end them or the row.
    Quoted(&'a [u8]),
}

/// How zcage's own label is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    /// Text only, for a file or a pipe.
    Plain,
    /// In reverse video, for a terminal. A task cannot copy that, so a forged
    /// label still differs after the terminal rearranges its rows.
    ReversedLabel,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Out,
    Err,
    Zcage,
}

/// The next thing a source sent.
#[derive(Clone, Copy)]
enum Unit {
    Char(char),
    /// A byte that is not part of valid UTF-8.
    Byte(u8),
}

/// Turns output into rows. It holds a few bytes for each stream, however long a
/// line or a sequence is.
pub struct Renderer {
    screen: Screen,
    out: Pending,
    err: Pending,
}

impl Renderer {
    /// `columns` is the terminal's width.
    pub fn new(columns: u16, style: Style) -> Renderer {
        let mut renderer = Renderer {
            screen: Screen {
                columns: 0,
                style,
                row: None,
            },
            out: Pending::new(Source::Out),
            err: Pending::new(Source::Err),
        };
        renderer.set_columns(columns);
        renderer
    }

    /// Rows written from now on are for this width.
    pub fn set_columns(&mut self, columns: u16) {
        self.screen.columns = usize::from(columns.max(MIN_COLUMNS));
    }

    /// Takes the next piece of one stream and adds what can be shown to `shown`.
    pub fn task(&mut self, stream: Stream, piece: &[u8], shown: &mut String) {
        let pending = match stream {
            Stream::Out => &mut self.out,
            Stream::Err => &mut self.err,
        };
        for &byte in piece {
            pending.byte(&mut self.screen, byte, shown);
        }
    }

    /// Writes a message from zcage, on rows of its own.
    pub fn zcage(&mut self, message: &[Part], shown: &mut String) {
        let screen = &mut self.screen;
        let mut pending = Pending::new(Source::Zcage);
        for part in message {
            match *part {
                Part::Own(text) => {
                    for c in text.chars() {
                        pending.unit(screen, Unit::Char(c), shown);
                    }
                }
                Part::Quoted(text) => pending.quote(screen, text, shown),
            }
        }
        pending.finish(screen, shown);
    }

    /// Shows what is still held for both streams and ends the last row. Call it
    /// when the task's streams have closed.
    pub fn finish(&mut self, shown: &mut String) {
        self.out.finish(&mut self.screen, shown);
        self.err.finish(&mut self.screen, shown);
    }
}

/// What one source has sent that cannot be written yet.
struct Pending {
    source: Source,
    utf8: [u8; 4],
    length: usize,
    /// A carriage return, until it is known whether a newline follows.
    cr: bool,
    /// A joiner, until the character after it is known.
    joiner: Option<char>,
    /// Inside quotation marks.
    quoted: bool,
    /// A line of this source has a row and no newline yet.
    in_line: bool,
}

impl Pending {
    fn new(source: Source) -> Pending {
        Pending {
            source,
            utf8: [0; 4],
            length: 0,
            cr: false,
            joiner: None,
            quoted: false,
            in_line: false,
        }
    }

    fn byte(&mut self, screen: &mut Screen, byte: u8, shown: &mut String) {
        self.utf8[self.length] = byte;
        self.length += 1;
        match std::str::from_utf8(&self.utf8[..self.length]) {
            Ok(text) => {
                let c = text.chars().next();
                self.length = 0;
                if let Some(c) = c {
                    self.unit(screen, Unit::Char(c), shown);
                }
            }
            // The start of a character, so far.
            Err(e) if e.error_len().is_none() => {}
            Err(_) if self.length == 1 => {
                self.length = 0;
                self.unit(screen, Unit::Byte(byte), shown);
            }
            // This byte cut a character short. It may start the next one.
            Err(_) => {
                self.length -= 1;
                self.cut_short(screen, shown);
                self.byte(screen, byte, shown);
            }
        }
    }

    fn cut_short(&mut self, screen: &mut Screen, shown: &mut String) {
        let (bytes, length) = (self.utf8, self.length);
        self.length = 0;
        for &byte in &bytes[..length] {
            self.unit(screen, Unit::Byte(byte), shown);
        }
    }

    fn unit(&mut self, screen: &mut Screen, unit: Unit, shown: &mut String) {
        if let Some(joiner) = self.joiner.take() {
            let joins = match unit {
                // In a quotation a prepending character is shown as its code.
                Unit::Char(next) if !(self.quoted && prepends(next)) => {
                    screen.joins(self.source, joiner, next)
                }
                _ => false,
            };
            if !(joins && screen.attach(self.source, joiner, shown)) {
                self.code_point(screen, joiner, shown);
            }
        }
        if std::mem::take(&mut self.cr) && !matches!(unit, Unit::Char('\n')) {
            self.code_point(screen, '\r', shown);
            screen.end_row(shown);
        }
        match unit {
            Unit::Byte(byte) => self.escape(screen, &format!("<byte {byte:02X}>"), shown),
            // What would end a quotation or its row, or join the mark that ends it.
            Unit::Char(c)
                if self.quoted
                    && (matches!(c, '\n' | '\r' | '\t')
                        || like_a_quotation_mark(c)
                        || prepends(c)) =>
            {
                self.code_point(screen, c, shown);
            }
            Unit::Char('\n') => self.newline(screen, shown),
            Unit::Char('\r') => self.cr = true,
            Unit::Char('\t') => self.tab(screen, shown),
            Unit::Char(c) => self.character(screen, c, shown),
        }
    }

    fn character(&mut self, screen: &mut Screen, c: char, shown: &mut String) {
        if c == ZWJ || c == ZWNJ {
            self.joiner = Some(c);
        } else if variation_selector(c) {
            let listed = screen
                .cluster(self.source)
                .is_some_and(|cluster| variation(cluster.last, c));
            if !(listed && screen.attach(self.source, c, shown)) {
                self.code_point(screen, c, shown);
            }
        } else if hidden(c) {
            self.code_point(screen, c, shown);
        } else if mark(c) {
            if !screen.attach(self.source, c, shown) {
                self.code_point(screen, c, shown);
            }
        } else {
            self.base(screen, c, shown);
        }
    }

    /// A character that others can be drawn onto.
    fn base(&mut self, screen: &mut Screen, c: char, shown: &mut String) {
        let width = width(c);
        let row = screen.room(self, width, shown);
        shown.push(c);
        row.column += width;
        row.cluster = Some(Cluster {
            base: c,
            last: c,
            marks: 0,
        });
    }

    /// Text of ours in place of something that is not written. It is never split
    /// over two rows, and nothing is drawn onto it.
    fn escape(&mut self, screen: &mut Screen, text: &str, shown: &mut String) {
        let row = screen.room(self, text.len(), shown);
        shown.push_str(text);
        row.column += text.len();
        row.cluster = None;
    }

    fn code_point(&mut self, screen: &mut Screen, c: char, shown: &mut String) {
        self.escape(screen, &format!("<U+{:04X}>", u32::from(c)), shown);
    }

    fn newline(&mut self, screen: &mut Screen, shown: &mut String) {
        if screen.row_of(self.source) {
            screen.end_row(shown);
        } else if !self.in_line {
            // An empty line.
            screen.open(self, shown);
            screen.end_row(shown);
        }
        // Otherwise another source has already ended the row.
        self.in_line = false;
    }

    /// Spaces to the next stop, so that the cursor moves only as far as counted.
    fn tab(&mut self, screen: &mut Screen, shown: &mut String) {
        let content = screen.content(self.source);
        for _ in 0..TAB_STOP - content % TAB_STOP {
            self.base(screen, ' ', shown);
        }
    }

    fn quote(&mut self, screen: &mut Screen, text: &[u8], shown: &mut String) {
        self.show_held(screen, shown);
        // The marks are ours, and nothing is drawn onto them.
        self.escape(screen, "\"", shown);
        self.quoted = true;
        for &byte in text {
            self.byte(screen, byte, shown);
        }
        self.show_held(screen, shown);
        self.escape(screen, "\"", shown);
        self.quoted = false;
    }

    /// Shows what is waiting for more input that will not come.
    fn show_held(&mut self, screen: &mut Screen, shown: &mut String) {
        self.cut_short(screen, shown);
        if let Some(joiner) = self.joiner.take() {
            self.code_point(screen, joiner, shown);
        }
        if std::mem::take(&mut self.cr) {
            self.code_point(screen, '\r', shown);
        }
    }

    fn finish(&mut self, screen: &mut Screen, shown: &mut String) {
        self.show_held(screen, shown);
        if screen.row_of(self.source) {
            screen.end_row(shown);
        }
        self.in_line = false;
    }
}

/// The columns a character may take. No terminal gives one more than two, so
/// counting two for all but printable ASCII never counts too few.
fn width(c: char) -> usize {
    if matches!(c, ' '..='~') { 1 } else { 2 }
}

/// The row being written, which has a label and no newline yet.
struct Row {
    source: Source,
    column: usize,
    label: usize,
    /// The character that the next mark would be drawn onto.
    cluster: Option<Cluster>,
}

#[derive(Clone, Copy)]
struct Cluster {
    base: char,
    /// The last character written: the base or something drawn onto it.
    last: char,
    marks: u8,
}

struct Screen {
    columns: usize,
    style: Style,
    row: Option<Row>,
}

impl Screen {
    /// The last column is never written, so that no terminal wraps.
    fn limit(&self) -> usize {
        self.columns - 1
    }

    fn row_of(&self, source: Source) -> bool {
        self.row.as_ref().is_some_and(|row| row.source == source)
    }

    fn cluster(&self, source: Source) -> Option<Cluster> {
        let row = self.row.as_ref().filter(|row| row.source == source)?;
        row.cluster
    }

    /// How far into its row's text this source is.
    fn content(&self, source: Source) -> usize {
        let row = self.row.as_ref().filter(|row| row.source == source);
        row.map_or(0, |row| row.column - row.label)
    }

    fn end_row(&mut self, shown: &mut String) {
        if self.row.take().is_some() {
            shown.push('\n');
        }
    }

    /// Starts a row, ending any other first.
    fn open(&mut self, pending: &mut Pending, shown: &mut String) -> &mut Row {
        self.end_row(shown);
        let mark = if pending.in_line { '+' } else { '|' };
        let start = shown.len();
        match pending.source {
            Source::Out => write!(shown, "out{mark} "),
            Source::Err => write!(shown, "err{mark} "),
            Source::Zcage => {
                // A row that carries a quotation on says so in its label.
                let mark = match (pending.quoted, pending.in_line) {
                    (true, _) => '"',
                    (false, true) => '+',
                    (false, false) => ':',
                };
                match self.style {
                    Style::Plain => write!(shown, "zcage{mark} "),
                    Style::ReversedLabel => {
                        write!(shown, "{REVERSE_ON}zcage{mark}{REVERSE_OFF} ")
                    }
                }
            }
        }
        .expect("writing to a string");
        let mut label = shown.len() - start;
        if pending.source == Source::Zcage && self.style == Style::ReversedLabel {
            label -= REVERSE_ON.len() + REVERSE_OFF.len();
        }
        pending.in_line = true;
        self.row.insert(Row {
            source: pending.source,
            column: label,
            label,
            cluster: None,
        })
    }

    /// The row to put `width` more columns of this source on. A new one is
    /// started if there is no room or the row is another source's.
    fn room(&mut self, pending: &mut Pending, width: usize, shown: &mut String) -> &mut Row {
        let limit = self.limit() - RESERVE;
        let fits = self
            .row
            .as_ref()
            .is_some_and(|row| row.source == pending.source && row.column + width <= limit);
        if fits {
            self.row.as_mut().expect("checked")
        } else {
            self.open(pending, shown)
        }
    }

    /// Draws `c` onto the character before it, if that character is on this
    /// source's row and there is room. Says whether it did.
    fn attach(&mut self, source: Source, c: char, shown: &mut String) -> bool {
        let limit = self.limit();
        let Some(row) = self.row.as_mut().filter(|row| row.source == source) else {
            return false;
        };
        let Some(cluster) = row.cluster.as_mut() else {
            return false;
        };
        if cluster.marks == MAX_MARKS || row.column + width(c) > limit {
            return false;
        }
        cluster.marks += 1;
        cluster.last = c;
        row.column += width(c);
        shown.push(c);
        true
    }

    /// Whether to draw a joiner between this source's last character and `next`:
    /// it changes how they are drawn, as between letters of one joining script or
    /// two emoji, and `next` fits on the row after it.
    fn joins(&self, source: Source, joiner: char, next: char) -> bool {
        let Some(row) = self.row.as_ref().filter(|row| row.source == source) else {
            return false;
        };
        let Some(cluster) = row.cluster else {
            return false;
        };
        // What `attach` and `room` will ask of the two.
        let end = row.column + width(joiner) + width(next);
        let fits = if mark(next) {
            cluster.marks + 2 <= MAX_MARKS && end <= self.limit()
        } else {
            end <= self.limit() - RESERVE
        };
        if !fits || hidden(next) {
            return false;
        }
        let script = joining_script(cluster.base);
        let letters = script.is_some() && script == joining_script(next);
        let emoji = joiner == ZWJ && pictographic(cluster.base) && pictographic(next);
        letters || emoji
    }
}
