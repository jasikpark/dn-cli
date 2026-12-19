use std::io::IsTerminal;

use serde_json::Value;
use unicode_width::UnicodeWidthChar;

use crate::api::next_cursor;

/// Minimum width a multi-word column may shrink to before a narrow table
/// switches to stacked cards, so text columns don't collapse into slivers.
const MIN_WRAPPED_COL: usize = 12;

/// Minimum value width before prose wraps inside a detail or card line; comma
/// lists still split one item per line at any narrower width.
const MIN_DETAIL_WRAP_WIDTH: usize = 8;

/// Which face a command shows: the human tables and prose (adapted to a
/// narrow terminal when stdout is a TTY), `--plain` (unwrapped, one record
/// per line for scripts), or `--json` (the JSON envelope a script parses).
/// Every command takes one so the choice is visible at the call site instead
/// of riding along as bare booleans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputMode {
    Human,
    Plain,
    Json,
}

impl OutputMode {
    /// The mode `--json` and `--plain` select.
    pub fn from_flags(json: bool, plain: bool) -> Self {
        if json {
            Self::Json
        } else if plain {
            Self::Plain
        } else {
            Self::Human
        }
    }

    /// Show one API response both ways: the pretty JSON itself under
    /// `--json`, otherwise whatever `human` prints for it. `human` runs only
    /// in human or plain mode, so it may do extra lookups (a role's name) that
    /// `--json` callers never pay for. When the `--json` payload isn't the
    /// value the human view is built from, `match` on the mode instead.
    pub fn emit(
        self,
        value: &Value,
        human: impl FnOnce(&Value) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        match self {
            Self::Json => print_json(value),
            Self::Human | Self::Plain => human(value),
        }
    }

    /// Render a table for this output mode: adapted to the terminal width in
    /// `Human` mode when stdout is a TTY, unwrapped one-record-per-line under
    /// `--plain` or when stdout is piped.
    pub fn render_table(self, headers: &[&str], rows: &[Vec<String>]) -> String {
        render_table_to_width(headers, rows, self.layout_width())
    }

    /// Render `label: value` lines for this output mode: wrapped to the
    /// terminal width in `Human` mode when stdout is a TTY, unwrapped under
    /// `--plain` or when stdout is piped.
    pub fn render_details(self, rows: &[(&str, String)]) -> String {
        render_details_to_width(rows, self.layout_width())
    }

    /// The column budget to fit human layouts to, or `None` when output stays
    /// unwrapped (`--plain`, or stdout is not a terminal).
    fn layout_width(self) -> Option<usize> {
        match self {
            Self::Human => terminal_width(),
            Self::Plain | Self::Json => None,
        }
    }
}

/// The width of stdout in columns when stdout is an interactive terminal,
/// or `None` when stdout is piped or its width can't be queried.
fn terminal_width() -> Option<usize> {
    if !std::io::stdout().is_terminal() {
        return None;
    }
    console::Term::stdout()
        .size_checked()
        .map(|(_, cols)| usize::from(cols))
        .filter(|&cols| cols > 0)
}

pub fn print_json(value: &Value) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Print a `{ data, metadata }` list envelope: pretty JSON for `--json`,
/// otherwise `empty` when `data` has no rows, else the table `rows` builds.
pub fn print_list(
    res: &Value,
    output: OutputMode,
    empty: &str,
    headers: &[&str],
    rows: impl FnOnce(&[Value]) -> Vec<Vec<String>>,
) -> anyhow::Result<()> {
    output.emit(res, |res| {
        let data = res
            .get("data")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        let args: Vec<String> = std::env::args_os()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let hints = page_hints(res.get("metadata").unwrap_or(&Value::Null), &args);
        if !data.is_empty() {
            print!("{}", output.render_table(headers, &rows(data)));
        } else if hints.is_empty() {
            println!("{empty}");
        }
        for line in hints {
            eprintln!("{line}");
        }
        Ok(())
    })
}

/// The command that fetches each neighbouring page, one line each, for
/// stderr: the table on stdout stays clean to pipe. `args` is this call's
/// command line, program name first. `--json` carries the same cursors in
/// `metadata`.
fn page_hints(metadata: &Value, args: &[String]) -> Vec<String> {
    let mut hints = Vec::new();
    if let Some(c) = next_cursor(Some(metadata)) {
        hints.push(format!("next page: {}", rerun_with_cursor(args, &c)));
    }
    let prev = str_field(metadata, "prevCursor");
    if metadata["hasPrevPage"] == true && !prev.is_empty() {
        hints.push(format!("previous page: {}", rerun_with_cursor(args, prev)));
    }
    hints
}

/// The command line `args` with any `--cursor` replaced by `cursor`, quoted
/// for a POSIX shell so the line pastes as-is. The program name is kept as
/// invoked, so a `cargo run` build hints at itself rather than an installed
/// `dn`.
fn rerun_with_cursor(args: &[String], cursor: &str) -> String {
    let (program, args) = args
        .split_first()
        .map_or(("dn", &[][..]), |(p, a)| (p.as_str(), a));
    let mut words = vec![shell_quote(program)];
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--cursor" {
            args.next();
        } else if !arg.starts_with("--cursor=") {
            words.push(shell_quote(arg));
        }
    }
    words.push(format!("--cursor={}", shell_quote(cursor)));
    sanitize_for_display(&words.join(" "))
}

/// `s` as one shell word: bare when every character is inert, otherwise
/// single-quoted. A leading `=` is quoted because zsh expands `=cmd` to a path.
fn shell_quote(s: &str) -> String {
    let inert = |c: char| c.is_ascii_alphanumeric() || "-_./:=@%+,".contains(c);
    if !s.is_empty() && !s.starts_with('=') && s.chars().all(inert) {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// The `data` object of a single-resource response such as `GET /v2/hosts/{id}`,
/// failing when it is missing or not an object. `kind` names the resource in
/// the error.
pub fn data_object<'a>(res: &'a Value, kind: &str) -> anyhow::Result<&'a Value> {
    res.get("data")
        .filter(|d| d.is_object())
        .ok_or_else(|| anyhow::anyhow!("unexpected response: missing {kind} data"))
}

/// A string field, empty when absent or not a string.
pub fn str_field<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or_default()
}

/// An unsigned integer field as text, empty when absent.
pub fn count_field(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_u64)
        .map(|n| n.to_string())
        .unwrap_or_default()
}

/// The strings in an array field, joined with ", ".
pub fn joined_field(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

/// `s` with control characters and hidden format characters replaced by
/// spaces, so API-supplied text can't move the cursor, recolour the terminal,
/// or display as a different name (`web\u{202E}dorp` reads as "webprod").
pub fn sanitize_for_display(s: &str) -> String {
    s.chars()
        .map(|c| if is_unsafe_for_display(c) { ' ' } else { c })
        .collect()
}

/// Whether `sanitize_for_display` replaces `c`.
fn is_unsafe_for_display(c: char) -> bool {
    c.is_control() || is_hidden_format(c)
}

/// Invisible format characters that reorder or hide the text around them:
/// bidi embeddings, overrides, isolates and marks, and zero-width spaces.
/// ZWJ and ZWNJ (U+200D, U+200C) stay, since emoji sequences and several
/// scripts need them.
fn is_hidden_format(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Display width the way wcwidth-family terminals count it: one char at a
/// time, so a variation selector adds nothing and `☁️` (U+2601 U+FE0F) is one
/// column. `UnicodeWidthStr::width` applies Unicode emoji presentation instead
/// and calls that sequence two columns; Ghostty, Kitty and iTerm2 draw it that
/// way, while Alacritty (and Zed's terminal built on it), Terminal.app,
/// xterm.js and tmux draw one cell. No measure aligns on both sides; this one
/// matches the wcwidth side.
fn display_width(s: &str) -> usize {
    s.chars().filter_map(UnicodeWidthChar::width).sum()
}

/// Render rows as a left-aligned column table with a header row, padding each
/// column to its widest cell. Columns are separated by two spaces; the final
/// column is never padded (no trailing whitespace). Guaranteed one record per
/// line with no wrapping or truncation.
///
/// Widths are measured in terminal display columns (see [`display_width`]),
/// so wide glyphs (emoji, CJK) and combining marks align — a host named
/// `caleb-macbook-pro 💻` lines up with its plain-ASCII neighbours. Generic
/// over column count so every list command shares it.
#[cfg(test)]
pub fn render_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    render_table_to_width(headers, rows, None)
}

/// Render rows as a table, adapting when `max_width` is `Some(limit)` and the
/// natural single-line table is wider than `limit`:
///
/// 1. Split comma-separated list cells (IPs, CIDRs, tags) onto separate lines,
///    starting with the column that saves the most width.
/// 2. Word-wrap remaining multi-word cells (never splitting an individual token
///    such as an ID, IP, or CIDR, and never shrinking a wrapped column below
///    [`MIN_WRAPPED_COL`]).
/// 3. If the minimum unbroken column widths still exceed `limit`, fall back to
///    stacked `HEADER:  value` cards separated by blank lines.
pub fn render_table_to_width(
    headers: &[&str],
    rows: &[Vec<String>],
    max_width: Option<usize>,
) -> String {
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|row| row.iter().map(|c| sanitize_for_display(c)).collect())
        .collect();
    let mut widths: Vec<usize> = headers.iter().map(|h| display_width(h)).collect();
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                *w = (*w).max(display_width(cell));
            }
        }
    }

    let sep_total = headers.len().saturating_sub(1) * 2;
    let natural_total = widths.iter().sum::<usize>() + sep_total;
    let Some(limit) = max_width.filter(|&limit| natural_total > limit) else {
        let mut out = String::new();
        push_row(&mut out, headers, &widths);
        for row in rows {
            let cells: Vec<&str> = row.iter().map(String::as_str).collect();
            push_row(&mut out, &cells, &widths);
        }
        return out;
    };

    // Stage 1: split comma-list columns, largest width saving first, until the
    // table fits.
    let cols = headers.len();
    let mut split_col = vec![false; cols];
    let split_widths: Vec<usize> = (0..cols)
        .map(|c| {
            let mut w = display_width(headers[c]);
            for row in &rows {
                if let Some(cell) = row.get(c) {
                    if is_comma_list(cell) {
                        for item in cell.split(", ") {
                            w = w.max(display_width(item));
                        }
                    } else {
                        w = w.max(display_width(cell));
                    }
                }
            }
            w
        })
        .collect();

    let mut total = natural_total;
    while total > limit {
        let best = (0..cols)
            .filter(|&c| !split_col[c] && widths[c] > split_widths[c])
            .max_by_key(|&c| (widths[c] - split_widths[c], widths[c]));
        let Some(c) = best else {
            break;
        };
        total -= widths[c] - split_widths[c];
        widths[c] = split_widths[c];
        split_col[c] = true;
    }

    let cell_items: Vec<Vec<Vec<&str>>> = rows
        .iter()
        .map(|row| {
            (0..cols)
                .map(|c| match row.get(c).map(String::as_str) {
                    Some(cell) if split_col[c] && is_comma_list(cell) => cell.split(", ").collect(),
                    Some(cell) => vec![cell],
                    None => vec![""],
                })
                .collect()
        })
        .collect();

    // Stage 2: compute the narrowest unbroken width per column (headers, single
    // words/IDs/IPs, and the readability floor for columns that wrap).
    let min_widths: Vec<usize> = (0..cols)
        .map(|c| {
            let header_w = display_width(headers[c]);
            let mut word_min = header_w;
            for row in &cell_items {
                for item in &row[c] {
                    for word in item.split_whitespace() {
                        word_min = word_min.max(display_width(word));
                    }
                }
            }
            word_min.max(MIN_WRAPPED_COL.min(widths[c]))
        })
        .collect();

    let min_total = min_widths.iter().sum::<usize>() + sep_total;
    if min_total > limit {
        // Stage 3: unbroken minimums still exceed `limit` — stack as cards.
        return render_cards(headers, &rows, limit);
    }

    let mut excess = total.saturating_sub(limit);
    while excess > 0 {
        let Some(c) = (0..cols)
            .filter(|&c| widths[c] > min_widths[c])
            .max_by_key(|&c| widths[c])
        else {
            break;
        };
        widths[c] -= 1;
        excess -= 1;
    }

    let wrapped_rows: Vec<Vec<Vec<String>>> = cell_items
        .iter()
        .map(|row| {
            row.iter()
                .enumerate()
                .map(|(c, items)| {
                    let mut lines = Vec::new();
                    for item in items {
                        lines.extend(wrap_item(item, widths[c]));
                    }
                    lines
                })
                .collect()
        })
        .collect();

    // Tighten column widths to the actual wrapped lines so word-wrapped
    // columns don't leave unused padding gaps.
    let mut actual_widths: Vec<usize> = headers.iter().map(|h| display_width(h)).collect();
    for row in &wrapped_rows {
        for (c, lines) in row.iter().enumerate() {
            for line in lines {
                actual_widths[c] = actual_widths[c].max(display_width(line));
            }
        }
    }

    let mut out = String::new();
    push_row_trimmed(&mut out, headers, &actual_widths);
    for row in &wrapped_rows {
        let height = row.iter().map(Vec::len).max().unwrap_or(1).max(1);
        for line_idx in 0..height {
            let cells: Vec<&str> = row
                .iter()
                .map(|lines| lines.get(line_idx).map_or("", String::as_str))
                .collect();
            push_row_trimmed(&mut out, &cells, &actual_widths);
        }
    }
    out
}

/// Render `label: value` lines with every value starting in the same column,
/// never wrapping. Rows whose value is empty are left out, so callers pass
/// optional fields unconditionally. Values are sanitized like table cells.
#[cfg(test)]
pub fn render_details(rows: &[(&str, String)]) -> String {
    render_details_to_width(rows, None)
}

/// Render `label: value` lines, wrapping overflowing values (splitting comma
/// lists first, then wrapping at word boundaries with a hanging indent) when
/// `max_width` is `Some`.
pub fn render_details_to_width(rows: &[(&str, String)], max_width: Option<usize>) -> String {
    let rows: Vec<(&str, String)> = rows
        .iter()
        .map(|(label, v)| (*label, sanitize_for_display(v)))
        .filter(|(_, v)| !v.trim().is_empty())
        .collect();
    let label_width = rows
        .iter()
        .filter(|(label, _)| !label.trim().is_empty())
        .map(|(label, _)| display_width(label))
        .max()
        .unwrap_or(0);
    let mut out = String::new();
    for (label, value) in rows {
        push_detail_line(&mut out, label, &value, label_width, max_width);
    }
    out
}

/// Render sanitized table rows as stacked `HEADER:  value` cards separated by
/// blank lines, with every card's values aligned in the same column. A column
/// with an empty header (such as `auth list`'s `*` default marker) has no label
/// to stand on, so its value trails the card's first labelled value.
fn render_cards(headers: &[&str], rows: &[Vec<String>], max_width: usize) -> String {
    let label_width = headers
        .iter()
        .enumerate()
        .filter(|&(c, h)| {
            !h.trim().is_empty()
                && rows
                    .iter()
                    .any(|r| r.get(c).is_some_and(|v| !v.trim().is_empty()))
        })
        .map(|(_, h)| display_width(h))
        .max()
        .unwrap_or(0);

    let mut out = String::new();
    let mut emitted_card = false;
    for row in rows {
        let cells: Vec<(&str, &str)> = headers
            .iter()
            .enumerate()
            .map(|(c, &header)| (header, row.get(c).map_or("", String::as_str)))
            .filter(|(_, value)| !value.trim().is_empty())
            .collect();
        let unlabelled: Vec<&str> = cells
            .iter()
            .filter(|(header, _)| header.trim().is_empty())
            .map(|&(_, value)| value)
            .collect();
        let mut card = String::new();
        let mut first_labelled = true;
        for &(header, value) in cells.iter().filter(|(h, _)| !h.trim().is_empty()) {
            if first_labelled && !unlabelled.is_empty() {
                let value = format!("{value}  {}", unlabelled.join("  "));
                push_detail_line(&mut card, header, &value, label_width, Some(max_width));
            } else {
                push_detail_line(&mut card, header, value, label_width, Some(max_width));
            }
            first_labelled = false;
        }
        if first_labelled && !unlabelled.is_empty() {
            card.push_str(&unlabelled.join("  "));
            card.push('\n');
        }
        if !card.is_empty() {
            if emitted_card {
                out.push('\n');
            }
            out.push_str(&card);
            emitted_card = true;
        }
    }
    out
}

fn push_detail_line(
    out: &mut String,
    label: &str,
    value: &str,
    label_width: usize,
    max_width: Option<usize>,
) {
    if label.trim().is_empty() {
        out.push_str(value);
        out.push('\n');
        return;
    }
    let pad = label_width.saturating_sub(display_width(label));
    // "{label}:{pad}  " is `label_width` plus the colon and two spaces.
    let prefix_w = label_width + 3;
    let Some(limit) = max_width.filter(|&limit| prefix_w + display_width(value) > limit) else {
        out.push_str(&format!("{label}:{}  {value}\n", " ".repeat(pad)));
        return;
    };
    let avail = limit.saturating_sub(prefix_w);
    let lines = wrap_detail_value(value, avail);
    let indent = " ".repeat(prefix_w);
    for (i, line) in lines.iter().enumerate() {
        if i == 0 {
            out.push_str(&format!("{label}:{}  {line}\n", " ".repeat(pad)));
        } else {
            out.push_str(&format!("{indent}{line}\n"));
        }
    }
}

fn wrap_detail_value(value: &str, avail: usize) -> Vec<String> {
    if is_comma_list(value) {
        let mut lines = Vec::new();
        for item in value.split(", ") {
            if avail >= MIN_DETAIL_WRAP_WIDTH {
                lines.extend(wrap_item(item, avail));
            } else {
                lines.push(item.to_string());
            }
        }
        lines
    } else if avail >= MIN_DETAIL_WRAP_WIDTH {
        wrap_item(value, avail)
    } else {
        vec![value.to_string()]
    }
}

/// Whether `cell` is a comma-separated list of compact tokens such as IPs,
/// CIDRs (optionally with a parenthetical note like `(not installed)`), or
/// tags — rather than prose that happens to contain a comma.
fn is_comma_list(cell: &str) -> bool {
    if !cell.contains(", ") {
        return false;
    }
    cell.split(", ").all(|item| {
        !item.is_empty()
            && match item.split_once(" (") {
                Some((head, tail)) => {
                    !head.is_empty()
                        && !head.chars().any(char::is_whitespace)
                        && tail.ends_with(')')
                }
                None => !item.chars().any(char::is_whitespace),
            }
    })
}

/// Word-wrap `item` to fit within `max_width` display columns without breaking
/// any individual whitespace-delimited word. Spacing between words on the same
/// line is kept as written; the run of spaces at a line break is dropped.
fn wrap_item(item: &str, max_width: usize) -> Vec<String> {
    if display_width(item) <= max_width {
        return vec![item.to_string()];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    let mut current_w = 0;
    let mut rest = item;
    while !rest.is_empty() {
        let gap_end = rest
            .find(|c: char| !c.is_whitespace())
            .unwrap_or(rest.len());
        let (gap, after_gap) = rest.split_at(gap_end);
        if after_gap.is_empty() {
            break;
        }
        let word_end = after_gap
            .find(char::is_whitespace)
            .unwrap_or(after_gap.len());
        let (word, after_word) = after_gap.split_at(word_end);
        rest = after_word;
        let word_w = display_width(word);
        let gap_w = display_width(gap);
        if current.is_empty() {
            current.push_str(word);
            current_w = word_w;
        } else if current_w + gap_w + word_w <= max_width {
            current.push_str(gap);
            current.push_str(word);
            current_w += gap_w + word_w;
        } else {
            lines.push(std::mem::replace(&mut current, word.to_string()));
            current_w = word_w;
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

/// Append one padded row (newline-terminated) to `out`. The last cell is
/// emitted without trailing padding.
fn push_row(out: &mut String, cells: &[&str], widths: &[usize]) {
    let last = cells.len().saturating_sub(1);
    for (i, &cell) in cells.iter().enumerate() {
        out.push_str(cell);
        if i != last {
            let pad = widths
                .get(i)
                .copied()
                .unwrap_or(0)
                .saturating_sub(display_width(cell));
            out.push_str(&" ".repeat(pad));
            out.push_str("  ");
        }
    }
    out.push('\n');
}

/// Append one visual line of a wrapped table, omitting padding for trailing
/// empty columns so continuation lines never end in whitespace.
fn push_row_trimmed(out: &mut String, cells: &[&str], widths: &[usize]) {
    let Some(last) = cells.iter().rposition(|c| !c.is_empty()) else {
        out.push('\n');
        return;
    };
    push_row(out, &cells[..=last], widths);
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use serde_json::json;

    use super::*;

    #[test]
    fn from_flags_selects_json_then_plain_then_human() {
        assert_eq!(OutputMode::from_flags(false, false), OutputMode::Human);
        assert_eq!(OutputMode::from_flags(false, true), OutputMode::Plain);
        assert_eq!(OutputMode::from_flags(true, false), OutputMode::Json);
        assert_eq!(OutputMode::from_flags(true, true), OutputMode::Json);
    }

    #[test]
    fn emit_runs_the_human_view_in_human_and_plain_modes() {
        let value = json!({"data": []});
        for (mode, expect_human) in [
            (OutputMode::Human, true),
            (OutputMode::Plain, true),
            (OutputMode::Json, false),
        ] {
            let ran = Cell::new(false);
            let result = mode.emit(&value, |seen| {
                assert_eq!(seen, &value);
                ran.set(true);
                Ok(())
            });
            assert!(result.is_ok(), "{mode:?}");
            assert_eq!(ran.get(), expect_human, "{mode:?}");
        }
    }

    #[test]
    fn emit_surfaces_the_human_views_error() {
        for mode in [OutputMode::Human, OutputMode::Plain] {
            let err = mode
                .emit(&Value::Null, |_| Err(anyhow::anyhow!("render failed")))
                .unwrap_err();
            assert_eq!(err.to_string(), "render failed");
        }
        assert!(
            OutputMode::Json
                .emit(&Value::Null, |_| unreachable!())
                .is_ok()
        );
    }

    #[test]
    fn page_hints_name_each_neighbouring_page() {
        let args = ["dn", "role", "list"].map(String::from);
        let both = json!({"hasNextPage": true, "nextCursor": "n1",
                          "hasPrevPage": true, "prevCursor": "p1"});
        assert_eq!(
            page_hints(&both, &args),
            [
                "next page: dn role list --cursor=n1",
                "previous page: dn role list --cursor=p1"
            ]
        );
        let last = json!({"hasNextPage": false, "nextCursor": "",
                          "hasPrevPage": true, "prevCursor": "p1"});
        assert_eq!(
            page_hints(&last, &args),
            ["previous page: dn role list --cursor=p1"]
        );
        let flagged_but_empty = json!({"hasNextPage": true, "nextCursor": ""});
        assert!(page_hints(&flagged_but_empty, &args).is_empty());
        assert!(page_hints(&Value::Null, &args).is_empty());
        // The same fallback field the internal page walk accepts.
        let legacy = json!({"hasNextPage": true, "cursor": "c1"});
        assert_eq!(
            page_hints(&legacy, &args),
            ["next page: dn role list --cursor=c1"]
        );
    }

    #[test]
    fn rerun_with_cursor_replaces_every_earlier_cursor() {
        let args: Vec<String> = [
            "dn",
            "--profile",
            "work",
            "audit-log",
            "list",
            "--cursor",
            "a",
            "--target-type",
            "host",
            "--cursor=-b",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(
            rerun_with_cursor(&args, "-c"),
            "dn --profile work audit-log list --target-type host --cursor=-c"
        );
    }

    #[test]
    fn rerun_with_cursor_falls_back_to_dn_without_a_program_name() {
        assert_eq!(rerun_with_cursor(&[], "c"), "dn --cursor=c");
    }

    #[test]
    fn rerun_with_cursor_quotes_what_a_shell_would_split_or_expand() {
        let args: Vec<String> = [
            "/tmp/my bin/dn",
            "host",
            "search",
            "it's a $HOME",
            "=ls",
            "",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(
            rerun_with_cursor(&args, "x y\nz"),
            r#"'/tmp/my bin/dn' host search 'it'\''s a $HOME' '=ls' '' --cursor='x y z'"#
        );
    }

    #[test]
    fn render_details_aligns_values_and_skips_empty_rows() {
        let rows = [
            ("ID", "host-FBNRAHQYQLWXWMCY7L4XP46ZXI".to_string()),
            ("Role", String::new()),
            ("IP addresses", "10.0.0.1".to_string()),
            ("Tags", "  ".to_string()),
            ("Client", "\x1b".to_string()),
        ];
        assert_eq!(
            render_details(&rows),
            "ID:            host-FBNRAHQYQLWXWMCY7L4XP46ZXI\nIP addresses:  10.0.0.1\n"
        );
    }

    #[test]
    fn render_details_sanitizes_values() {
        let rows = [("Name", "evil\x1b[2Jname".to_string())];
        assert_eq!(render_details(&rows), "Name:  evil [2Jname\n");
    }

    #[test]
    fn data_object_rejects_missing_or_non_object_data() {
        let ok = serde_json::json!({"data": {"id": "host-FBNRAHQYQLWXWMCY7L4XP46ZXI"}});
        assert_eq!(
            data_object(&ok, "host").unwrap()["id"],
            "host-FBNRAHQYQLWXWMCY7L4XP46ZXI"
        );
        for bad in [
            serde_json::json!({}),
            serde_json::json!({"data": []}),
            serde_json::json!({"data": null}),
        ] {
            let err = data_object(&bad, "host").unwrap_err().to_string();
            assert_eq!(err, "unexpected response: missing host data");
        }
    }

    #[test]
    fn render_table_aligns_columns_no_trailing_space() {
        let rows = vec![
            vec!["h1".to_string(), "web".to_string(), "10.0.0.1".to_string()],
            vec![
                "h2".to_string(),
                "longer-name".to_string(),
                "10.0.0.2".to_string(),
            ],
        ];
        let out = render_table(&["ID", "NAME", "IP"], &rows);
        assert_eq!(
            out,
            "ID  NAME         IP\n\
             h1  web          10.0.0.1\n\
             h2  longer-name  10.0.0.2\n"
        );
        // Last column is never padded.
        assert!(out.lines().all(|l| !l.ends_with(' ')));
    }

    #[test]
    fn render_table_aligns_wide_glyphs_by_display_width() {
        // 💻 is one char but two display columns; a naive char/byte count would
        // misalign the row after it. The final column must start at the same
        // *display* offset on every line.
        let rows = vec![
            vec!["a".to_string(), "laptop 💻".to_string(), "x".to_string()],
            vec!["b".to_string(), "pc".to_string(), "y".to_string()],
        ];
        let out = render_table(&["ID", "NAME", "C"], &rows);
        let last_col_offsets: Vec<usize> = out
            .lines()
            .map(|line| display_width(line) - 1) // every last cell here is 1 column wide
            .collect();
        assert!(
            last_col_offsets.windows(2).all(|w| w[0] == w[1]),
            "last column misaligned across rows: {last_col_offsets:?}"
        );
    }

    #[test]
    fn render_table_counts_vs16_emoji_as_one_column() {
        // ☁️ is U+2601 followed by VARIATION SELECTOR-16. wcwidth-family
        // terminals draw it in one cell, so the row must be padded as if the
        // name were seven columns wide, not eight.
        let rows = vec![
            vec![
                "a".to_string(),
                "Cloud \u{2601}\u{fe0f}".to_string(),
                "x".to_string(),
            ],
            vec!["b".to_string(), "Net".to_string(), "y".to_string()],
        ];
        let out = render_table(&["ID", "NAME", "C"], &rows);
        assert_eq!(
            out,
            "ID  NAME     C\n\
             a   Cloud \u{2601}\u{fe0f}  x\n\
             b   Net      y\n"
        );
    }

    mod sanitize {
        use proptest::prelude::*;
        use proptest::strategy::ValueTree;
        use proptest::test_runner::TestRunner;

        use super::*;

        /// Text the way an API response can deliver it: any character, with
        /// C0/C1 controls, wide glyphs, a variation selector and a combining
        /// mark weighted in so every run meets them. (`"\\PC*"` alone never
        /// generates a control character: `\PC` means "not in category C".)
        fn api_text() -> impl Strategy<Value = String> {
            let ch = prop_oneof![
                4 => any::<char>(),
                2 => prop::char::range('\0', '\x1f'),
                1 => prop::char::range('\x7f', '\u{9f}'),
                1 => prop::sample::select(vec!['💻', '中', '\u{2601}', '\u{fe0f}', '\u{301}']),
                1 => prop::sample::select(vec!['\u{202E}', '\u{2067}', '\u{200B}', '\u{FEFF}', '\u{200D}']),
            ];
            prop::collection::vec(ch, 0..24).prop_map(String::from_iter)
        }

        #[test]
        fn a_bidi_override_cannot_disguise_a_name() {
            assert_eq!(sanitize_for_display("web\u{202E}dorp"), "web dorp");
            assert_eq!(sanitize_for_display("\u{2067}gw-1\u{2069}"), " gw-1 ");
            assert_eq!(sanitize_for_display("db\u{200B}1"), "db 1");
        }

        #[test]
        fn every_hidden_format_character_is_replaced() {
            let hidden = [
                '\u{061C}', '\u{200B}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}',
                '\u{202D}', '\u{202E}', '\u{2060}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
                '\u{FEFF}',
            ];
            for c in hidden {
                let s = format!("a{c}b");
                assert_eq!(sanitize_for_display(&s), "a b", "U+{:04X}", c as u32);
            }
            for c in ['\u{200C}', '\u{200D}'] {
                let s = format!("a{c}b");
                assert_eq!(sanitize_for_display(&s), s, "U+{:04X}", c as u32);
            }
        }

        #[test]
        fn zwj_emoji_sequences_are_kept() {
            let family = "👨\u{200D}👩\u{200D}👧";
            assert_eq!(sanitize_for_display(family), family);
        }

        #[test]
        fn the_generator_reaches_control_characters() {
            let mut runner = TestRunner::deterministic();
            let strategy = api_text();
            let with_control = (0..1000)
                .map(|_| strategy.new_tree(&mut runner).unwrap().current())
                .filter(|s| s.chars().any(char::is_control))
                .count();
            assert!(
                with_control > 500,
                "only {with_control}/1000 had a control character"
            );
        }

        proptest! {
            #[test]
            fn no_unsafe_chars_survive(s in api_text()) {
                let out = sanitize_for_display(&s);
                prop_assert!(
                    !out.chars().any(is_unsafe_for_display),
                    "control or hidden format character in output: {:?}", out
                );
            }

            #[test]
            fn non_control_chars_are_preserved(s in "[^\\p{Cc}\\p{Cf}]*") {
                prop_assert_eq!(sanitize_for_display(&s), s);
            }

            #[test]
            fn only_unsafe_chars_change(s in api_text()) {
                let out = sanitize_for_display(&s);
                prop_assert_eq!(out.chars().count(), s.chars().count());
                for (before, after) in s.chars().zip(out.chars()) {
                    let expected = if is_unsafe_for_display(before) { ' ' } else { before };
                    prop_assert_eq!(after, expected);
                }
            }

            #[test]
            fn table_rows_stay_aligned(
                (headers, rows) in (1usize..5).prop_flat_map(|cols| (
                    prop::collection::vec("[A-Z ]{1,8}", cols),
                    prop::collection::vec(prop::collection::vec(api_text(), cols), 1..6),
                )),
            ) {
                let header_refs: Vec<&str> = headers.iter().map(String::as_str).collect();
                let out = render_table(&header_refs, &rows);
                let lines: Vec<&str> = out.lines().collect();
                prop_assert_eq!(lines.len(), rows.len() + 1, "a cell broke a row: {:?}", out);

                // The last column starts at the same display column on every line.
                let last_cells = std::iter::once(headers.last().unwrap().clone())
                    .chain(rows.iter().map(|r| sanitize_for_display(r.last().unwrap())));
                let starts: Vec<usize> = lines
                    .iter()
                    .zip(last_cells)
                    .map(|(line, last)| display_width(line) - display_width(&last))
                    .collect();
                prop_assert!(
                    starts.windows(2).all(|w| w[0] == w[1]),
                    "last column starts at {:?} in {:?}", starts, out
                );
            }

            #[test]
            fn width_adapted_tables_never_emit_unsafe_chars_or_drop_words(
                (headers, rows) in (1usize..5).prop_flat_map(|cols| (
                    prop::collection::vec("[A-Z]{2,8}", cols),
                    prop::collection::vec(prop::collection::vec(api_text(), cols), 1..5),
                )),
                width in 10usize..120,
            ) {
                let header_refs: Vec<&str> = headers.iter().map(String::as_str).collect();
                let out = render_table_to_width(&header_refs, &rows, Some(width));
                // No control or hidden format characters survive (newlines are row separators).
                prop_assert!(
                    !out.chars().any(|c| c != '\n' && is_unsafe_for_display(c)),
                    "unsafe char in output: {:?}", out
                );
                // Every non-empty whitespace-delimited token from every sanitized cell
                // appears intact (except a trailing comma removed when a comma list splits).
                for row in &rows {
                    for cell in row {
                        let clean = sanitize_for_display(cell);
                        for word in clean.split_whitespace() {
                            let bare = word.strip_suffix(',').unwrap_or(word);
                            prop_assert!(
                                out.contains(bare),
                                "lost token {:?} from {:?} at width {}:\n{}",
                                bare, clean, width, out
                            );
                        }
                    }
                }
                // When rendered as a wrapped table (first line starts with the first header
                // without a colon), every line fits within `width`.
                let first_line = out.lines().next().unwrap_or("");
                let is_table = first_line.starts_with(&headers[0])
                    && !first_line.starts_with(&format!("{}:", headers[0]));
                if is_table {
                    for line in out.lines() {
                        prop_assert!(
                            display_width(line) <= width,
                            "table line wider than {} ({}): {:?}\n{}",
                            width, display_width(line), line, out
                        );
                    }
                }
            }
        }
    }

    mod narrow {
        use super::*;

        #[test]
        fn cards_put_an_unlabelled_column_beside_the_first_labelled_value() {
            let headers = ["", "PROFILE", "API URL", "KEY"];
            let rows = vec![
                vec![
                    "*".to_string(),
                    "default".to_string(),
                    "https://api.defined.net".to_string(),
                    "keyring".to_string(),
                ],
                vec![
                    String::new(),
                    "staging-profile".to_string(),
                    "https://api.staging.example.com".to_string(),
                    "op://Vault/Item/credential".to_string(),
                ],
            ];
            assert_eq!(
                render_table_to_width(&headers, &rows, Some(40)),
                "PROFILE:  default  *\n\
                 API URL:  https://api.defined.net\n\
                 KEY:      keyring\n\
                 \n\
                 PROFILE:  staging-profile\n\
                 API URL:  https://api.staging.example.com\n\
                 KEY:      op://Vault/Item/credential\n"
            );
        }

        #[test]
        fn wrapping_keeps_spacing_within_a_line() {
            assert_eq!(
                wrap_item("Office,  Lab   and   other stuff", 16),
                ["Office,  Lab", "and   other", "stuff"]
            );
        }

        fn host_rows() -> Vec<Vec<String>> {
            vec![
                vec![
                    "host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI".to_string(),
                    "Build Server".to_string(),
                    "100.100.0.12, fd00:c0:c0:2966:d3bf:a55d:49a0:6f18".to_string(),
                    String::new(),
                ],
                vec![
                    "host-M6TLA3VZQ2NXKC7EWJR5PBYHFO".to_string(),
                    "Pixel Phone".to_string(),
                    "100.100.0.39".to_string(),
                    "yes".to_string(),
                ],
            ]
        }

        #[test]
        fn none_and_wide_match_unwrapped_table() {
            let headers = ["ID", "NAME", "IP ADDRESSES", "EPHEMERAL"];
            let rows = host_rows();
            let plain = render_table(&headers, &rows);
            assert_eq!(render_table_to_width(&headers, &rows, None), plain);
            assert_eq!(render_table_to_width(&headers, &rows, Some(200)), plain);
        }

        #[test]
        fn splits_comma_lists_before_wrapping_or_cards() {
            let headers = ["ID", "NAME", "IP ADDRESSES", "EPHEMERAL"];
            let rows = host_rows();
            // Natural width is 107; splitting IP ADDRESSES brings it to 93.
            let out = render_table_to_width(&headers, &rows, Some(100));
            assert_eq!(
                out,
                "ID                               NAME          IP ADDRESSES                         EPHEMERAL\n\
                 host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI  Build Server  100.100.0.12\n\
                 \x20                                              fd00:c0:c0:2966:d3bf:a55d:49a0:6f18\n\
                 host-M6TLA3VZQ2NXKC7EWJR5PBYHFO  Pixel Phone   100.100.0.39                         yes\n"
            );
            assert!(out.lines().all(|l| display_width(l) <= 100));
            assert!(out.lines().all(|l| !l.ends_with(' ')));
        }

        #[test]
        fn splits_only_the_comma_list_column_needed_to_fit() {
            let headers = ["ID", "TAGS", "CIDRS"];
            let rows = vec![vec![
                "dnjoin-P3RCTXN5LVFGBMJNYF2QHKWDOA".to_string(),
                "env:ci, team:ops".to_string(),
                "100.100.0.0/22, fd00:c0:c0::/80".to_string(),
            ]];
            // Natural: 33 + 2 + 16 + 2 + 31 = 84.
            // Splitting only CIDRS saves 16 -> 68 <= 70; TAGS stays on one line.
            let out = render_table_to_width(&headers, &rows, Some(70));
            assert!(out.contains("env:ci, team:ops"), "{out}");
            assert!(out.contains("100.100.0.0/22\n"), "{out}");
            assert!(out.contains("fd00:c0:c0::/80\n"), "{out}");
            assert!(out.lines().all(|l| display_width(l) <= 70));
        }

        #[test]
        fn wraps_prose_descriptions_at_word_boundaries_keeping_commas_and_ids() {
            let headers = ["ID", "NAME", "RULES", "HOSTS", "DESCRIPTION"];
            let rows = vec![vec![
                "role-MCXBVCRC56AF3ZNM57X7BO5JKE".to_string(),
                "Web servers".to_string(),
                "2".to_string(),
                "3".to_string(),
                "Allow SSH, HTTP, and HTTPS from office".to_string(),
            ]];
            let out = render_table_to_width(&headers, &rows, Some(80));
            assert_eq!(
                out,
                "ID                               NAME         RULES  HOSTS  DESCRIPTION\n\
                 role-MCXBVCRC56AF3ZNM57X7BO5JKE  Web servers  2      3      Allow SSH, HTTP, and\n\
                 \x20                                                           HTTPS from office\n"
            );
            assert!(out.lines().all(|l| display_width(l) <= 80));
        }

        #[test]
        fn falls_back_to_stacked_cards_when_unbroken_columns_exceed_width() {
            let headers = ["ID", "NAME", "IP ADDRESSES", "EPHEMERAL"];
            let rows = host_rows();
            // At 80 cols, ID (31) + NAME (12) + IPv6 (35) + EPHEMERAL (9) + seps (6) = 93 > 80.
            let out = render_table_to_width(&headers, &rows, Some(80));
            assert_eq!(
                out,
                "ID:            host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI\n\
                 NAME:          Build Server\n\
                 IP ADDRESSES:  100.100.0.12, fd00:c0:c0:2966:d3bf:a55d:49a0:6f18\n\
                 \n\
                 ID:            host-M6TLA3VZQ2NXKC7EWJR5PBYHFO\n\
                 NAME:          Pixel Phone\n\
                 IP ADDRESSES:  100.100.0.39\n\
                 EPHEMERAL:     yes\n"
            );
        }

        #[test]
        fn stacked_cards_wrap_comma_lists_when_terminal_is_very_narrow() {
            let headers = ["ID", "NAME", "IP ADDRESSES", "EPHEMERAL"];
            let rows = host_rows();
            let out = render_table_to_width(&headers, &rows, Some(55));
            assert_eq!(
                out,
                "ID:            host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI\n\
                 NAME:          Build Server\n\
                 IP ADDRESSES:  100.100.0.12\n\
                 \x20              fd00:c0:c0:2966:d3bf:a55d:49a0:6f18\n\
                 \n\
                 ID:            host-M6TLA3VZQ2NXKC7EWJR5PBYHFO\n\
                 NAME:          Pixel Phone\n\
                 IP ADDRESSES:  100.100.0.39\n\
                 EPHEMERAL:     yes\n"
            );
        }

        #[test]
        fn route_cidrs_with_not_installed_note_are_treated_as_comma_list() {
            assert!(is_comma_list(
                "192.168.14.0/26, 10.9.0.0/16 (not installed)"
            ));
            assert!(!is_comma_list("Allow SSH, HTTP, and HTTPS from office"));
            assert!(!is_comma_list(
                "All hosts tagged \"env:prod\", \"site:hou\""
            ));
            assert!(!is_comma_list("single-item"));
            assert!(!is_comma_list("a, "));
            assert!(!is_comma_list(", b"));
        }

        #[test]
        fn render_details_to_width_wraps_comma_lists_and_prose_with_hanging_indent() {
            let rows = [
                ("ID", "host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI".to_string()),
                (
                    "IP addresses",
                    "100.100.0.12, fd00:c0:c0:2966:d3bf:a55d:49a0:6f18".to_string(),
                ),
                (
                    "Description",
                    "Primary build runner for nightly releases".to_string(),
                ),
            ];
            let out = render_details_to_width(&rows, Some(52));
            assert_eq!(
                out,
                "ID:            host-KQ4ZB7MXRWEPNA2C5TJ3YVHLDI\n\
                 IP addresses:  100.100.0.12\n\
                 \x20              fd00:c0:c0:2966:d3bf:a55d:49a0:6f18\n\
                 Description:   Primary build runner for nightly\n\
                 \x20              releases\n"
            );
            // Unwrapped (`None`) keeps every field on a single line.
            let plain = render_details_to_width(&rows, None);
            assert_eq!(plain.lines().count(), 3);
        }
    }
}
