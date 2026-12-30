//! The tables that the CLI's list commands print, and the characters it does not print from a record.

use std::fmt::Write as _;

use serde_json::Value;

/// How a column shows its field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Show {
    /// text as it is, a list with spaces between its items, and `yes` or `no`
    Plain,
    /// Unix seconds, as a date and time in UTC
    Time,
}

/// A column: its heading, the field of each record it shows, and how.
pub type Column = (&'static str, &'static str, Show);

/// `items` as a table with a heading, one line for each and no newline after the last. A field that a record does not
/// have is `-`.
pub fn table(items: &[Value], columns: &[Column]) -> String {
    let headings = columns.iter().map(|(heading, ..)| (*heading).to_string()).collect();
    let rows =
        items.iter().map(|item| columns.iter().map(|(_, field, show)| cell(field_of(item, field), *show)).collect());
    let lines: Vec<Vec<String>> = std::iter::once(headings).chain(rows).collect();
    let widths: Vec<usize> = (0..columns.len())
        .map(|i| lines.iter().map(|line| line[i].chars().count()).max().unwrap_or_default())
        .collect();
    let text = lines.iter().map(|line| {
        let padded: Vec<String> = line.iter().zip(&widths).map(|(text, width)| format!("{text:<width$}")).collect();
        padded.join("  ").trim_end().to_string()
    });
    text.collect::<Vec<_>>().join("\n")
}

/// The field called `name`, where `created_by.name` is a field of the record in `created_by`.
fn field_of<'a>(item: &'a Value, name: &str) -> &'a Value {
    name.split('.').fold(item, |value, part| &value[part])
}

/// One field as text.
fn cell(value: &Value, show: Show) -> String {
    let text = match (value, show) {
        (Value::Number(n), Show::Time) => n.as_i64().map_or_else(|| n.to_string(), utc),
        (Value::String(s), _) => printable(s),
        (Value::Bool(b), _) => if *b { "yes" } else { "no" }.to_string(),
        (Value::Array(items), _) => items.iter().map(|i| cell(i, show)).collect::<Vec<_>>().join(" "),
        (Value::Null, _) => String::new(),
        (other, _) => printable(&other.to_string()),
    };
    if text.is_empty() { "-".into() } else { text }
}

/// Whether a terminal acts on `c` instead of showing it: a control character, or one that is invisible or changes the
/// direction of the text around it.
fn acts(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{61c}' | '\u{feff}')
        || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}')
}

/// `text` with U+FFFD in place of each character that a terminal acts on. Anyone can register a client with any name,
/// so without this a name could rewrite the lines above it.
pub fn printable(text: &str) -> String {
    text.chars().map(|c| if acts(c) { '\u{fffd}' } else { c }).collect()
}

/// Like [`printable`] for text of several lines: a newline and a tab stay.
pub fn printable_lines(text: &str) -> String {
    text.chars().map(|c| if acts(c) && !matches!(c, '\n' | '\t') { '\u{fffd}' } else { c }).collect()
}

/// `value` as indented JSON. The characters that a terminal acts on are escaped, which `serde_json` does only for some
/// of them. They occur only in strings, so the JSON has the same value.
pub fn json(value: &impl serde::Serialize) -> String {
    let text = serde_json::to_string_pretty(value).unwrap_or_default();
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if acts(c) && c != '\n' {
            // each is in the Basic Multilingual Plane, so one escape of four digits holds it
            let _ = write!(out, "\\u{:04x}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// Unix seconds as `2026-12-29 21:53 UTC`.
fn utc(at: i64) -> String {
    let (days, seconds) = (at.div_euclid(86_400), at.rem_euclid(86_400));
    let (year, month, day) = date(days);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02} UTC", seconds / 3600, seconds % 3600 / 60)
}

/// The year, month and day that is `days` days after 1970-01-01, in the Gregorian calendar.
///
/// It counts in years that start on March 1, so that a leap day is the last day of its year, and in eras of 400 years,
/// which all have 146,097 days. This is `civil_from_days` of Howard Hinnant's "chrono-Compatible Low-Level Date
/// Algorithms".
fn date(days: i64) -> (i64, i64, i64) {
    // days since 0000-03-01
    let days = days.saturating_add(719_468);
    let (era, day_of_era) = (days.div_euclid(146_097), days.rem_euclid(146_097));
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    // 0 is March
    let month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    (year_of_era + era * 400 + i64::from(month <= 2), month, day)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn columns_are_aligned() {
        let items = [
            json!({"id": "a", "name": "Zoë", "on": true, "at": 0, "tags": ["x", "y"]}),
            json!({"id": "bbbb", "name": null, "on": false, "tags": []}),
        ];
        let columns = [
            ("ID", "id", Show::Plain),
            ("NAME", "name", Show::Plain),
            ("ON", "on", Show::Plain),
            ("AT", "at", Show::Time),
            ("TAGS", "tags", Show::Plain),
        ];
        let want = "ID    NAME  ON   AT                    TAGS\n\
                    a     Zoë   yes  1970-01-01 00:00 UTC  x y\n\
                    bbbb  -     no   -                     -";
        assert_eq!(table(&items, &columns), want);
        assert_eq!(table(&[], &columns[..2]), "ID  NAME");
    }

    #[test]
    fn times() {
        for (at, want) in [
            (0, "1970-01-01 00:00 UTC"),
            (-1, "1969-12-31 23:59 UTC"),
            (951_782_399, "2000-02-28 23:59 UTC"),
            (951_782_400, "2000-02-29 00:00 UTC"),
            (951_868_800, "2000-03-01 00:00 UTC"),
            (1_709_164_800, "2024-02-29 00:00 UTC"),
            (1_735_689_599, "2024-12-31 23:59 UTC"),
            (1_735_689_600, "2025-01-01 00:00 UTC"),
            (4_107_542_400, "2100-03-01 00:00 UTC"),
        ] {
            assert_eq!(utc(at), want, "{at}");
        }
    }

    /// A name cannot move the cursor, start a line or reverse the text, in a table or in JSON.
    #[test]
    fn a_record_cannot_control_the_terminal() {
        let name = "a\u{1b}[2J\r\n\u{9b}1A\u{7f}\u{202e}b\u{200b}";
        let item = json!({"name": name});
        let shown = table(std::slice::from_ref(&item), &[("NAME", "name", Show::Plain)]);
        assert_eq!(shown, "NAME\na\u{fffd}[2J\u{fffd}\u{fffd}\u{fffd}1A\u{fffd}\u{fffd}b\u{fffd}");
        let text = json(&item);
        assert!(text.chars().all(|c| c == '\n' || !acts(c)), "{text:?}");
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), item);
    }
}
