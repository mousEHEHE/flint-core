//! Finds the words the user wants coloured in the visible terminal text.

use std::ops::Range;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::shell::TermSnapshot;
use crate::term_emulator::{pattern_builder, BadPattern};

pub const MAX_RULES: usize = 20;
pub const MAX_PATTERN_CHARS: usize = 200;
const MAX_COMPILED_BYTES: usize = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HighlightColor {
    Red,
    Yellow,
    Green,
    Blue,
    Magenta,
    Cyan,
}

impl HighlightColor {
    pub const ALL: [Self; 6] = [
        Self::Red,
        Self::Yellow,
        Self::Green,
        Self::Blue,
        Self::Magenta,
        Self::Cyan,
    ];

    /// Its place among the terminal's 16 colours.
    pub fn ansi_index(self) -> u8 {
        match self {
            Self::Red => 1,
            Self::Green => 2,
            Self::Yellow => 3,
            Self::Blue => 4,
            Self::Magenta => 5,
            Self::Cyan => 6,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HighlightRule {
    pub pattern: String,
    pub color: HighlightColor,
}

impl HighlightRule {
    pub fn has_valid_length(&self) -> bool {
        (1..=MAX_PATTERN_CHARS).contains(&self.pattern.chars().count())
    }

    pub fn compile(&self) -> Result<Regex, BadPattern> {
        if !self.has_valid_length() {
            return Err(BadPattern);
        }
        pattern_builder(&self.pattern)
            .size_limit(MAX_COMPILED_BYTES)
            .build()
            .map_err(|_| BadPattern)
    }
}

#[derive(Debug, PartialEq)]
pub struct HighlightRange {
    /// Cells counted along the rows from the top left, so a wrapped match is one range.
    pub cells: Range<usize>,
    pub color: HighlightColor,
}

pub struct Highlighter(Vec<(Regex, HighlightColor)>);

impl Highlighter {
    /// A rule that does not compile is left out.
    pub fn new(rules: &[HighlightRule]) -> Self {
        let compiled = rules
            .iter()
            .take(MAX_RULES)
            .filter_map(|rule| Some((rule.compile().ok()?, rule.color)));
        Self(compiled.collect())
    }

    /// Where two ranges overlap, the later one counts. Nothing on the alternate screen.
    pub fn ranges(&self, snapshot: &TermSnapshot) -> Vec<HighlightRange> {
        let mut ranges = Vec::new();
        if self.0.is_empty() || snapshot.alt_screen {
            return ranges;
        }
        let columns = usize::from(snapshot.cols);
        let mut text = String::new();
        // One cell per byte, as the patterns count in bytes.
        let mut cells: Vec<usize> = Vec::new();
        for (row, row_cells) in snapshot.cells.iter().enumerate() {
            for (column, cell) in row_cells.iter().enumerate() {
                if cell.wide_char_spacer || cell.is_leading_spacer {
                    continue;
                }
                cell.push_to(&mut text);
                cells.resize(text.len(), row * columns + column);
            }
            let is_wrapped = snapshot.is_row_wrapped.get(row) == Some(&true);
            if is_wrapped && row + 1 < snapshot.cells.len() {
                continue;
            }
            self.find_in_line(&text, &cells, snapshot, &mut ranges);
            text.clear();
            cells.clear();
        }
        ranges
    }

    fn find_in_line(
        &self,
        text: &str,
        cells: &[usize],
        snapshot: &TermSnapshot,
        ranges: &mut Vec<HighlightRange>,
    ) {
        let columns = usize::from(snapshot.cols);
        // Without the blank rest of the row, so that `$` is the end of its text.
        let text = text.trim_end_matches(' ');
        for (pattern, color) in &self.0 {
            for found in pattern.find_iter(text).filter(|found| !found.is_empty()) {
                let last = cells[found.end() - 1];
                let is_wide = snapshot.cells[last / columns][last % columns].wide_char;
                ranges.push(HighlightRange {
                    cells: cells[found.start()]..last + 1 + usize::from(is_wide),
                    color: *color,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::term_emulator::TermEmulator;
    use HighlightColor::*;

    fn rule(pattern: &str, color: HighlightColor) -> HighlightRule {
        HighlightRule {
            pattern: pattern.into(),
            color,
        }
    }

    /// What the rules colour in `output` on a screen of 4 rows of 10 cells.
    fn found(rules: &[HighlightRule], output: &str) -> Vec<(Range<usize>, HighlightColor)> {
        let mut emulator = TermEmulator::new(4, 10);
        emulator.advance(output.as_bytes());
        Highlighter::new(rules)
            .ranges(&emulator.snapshot())
            .into_iter()
            .map(|range| (range.cells, range.color))
            .collect()
    }

    #[test]
    fn a_word_is_found_on_its_row_and_across_a_wrap() {
        let rules = [rule(r"\berror\b", Red)];
        assert_eq!(found(&rules, "a\r\nan error"), [(13..18, Red)]);
        assert_eq!(found(&rules, "1234567 error x"), [(8..13, Red)]);
        // Two lines, not one that was wrapped.
        assert!(found(&rules, "1234567 er\r\nror").is_empty());
        assert!(found(&rules, "errors").is_empty());
        assert_eq!(found(&[rule("d$", Red)], "dd"), [(1..2, Red)]);
    }

    #[test]
    fn wide_characters_and_marks_keep_the_columns() {
        assert_eq!(found(&[rule("ok", Green)], "日本 ok"), [(5..7, Green)]);
        assert_eq!(found(&[rule("本", Green)], "日本 ok"), [(2..4, Green)]);
        assert_eq!(found(&[rule("ok", Green)], "и\u{306} ok"), [(2..4, Green)]);
        assert_eq!(found(&[rule("и", Green)], "и\u{306} ok"), [(0..1, Green)]);
        // The second character does not fit, which leaves a blank cell before the wrap.
        assert_eq!(
            found(&[rule("日本", Green)], "1234567日本"),
            [(7..12, Green)]
        );
    }

    #[test]
    fn a_later_rule_comes_after_the_one_it_overlaps() {
        assert_eq!(
            found(&[rule("not ok", Red), rule("ok", Green)], "not ok"),
            [(0..6, Red), (4..6, Green)]
        );
    }

    #[test]
    fn case_counts_only_in_a_pattern_with_capitals() {
        assert_eq!(found(&[rule("error", Red)], "ERROR"), [(0..5, Red)]);
        assert_eq!(found(&[rule(r"\Serror", Red)], "xERROR"), [(0..6, Red)]);
        assert!(found(&[rule("Error", Red)], "error").is_empty());
    }

    #[test]
    fn bad_rules_and_rules_over_the_limits_are_left_out() {
        for pattern in ["", "a(", &"a".repeat(MAX_PATTERN_CHARS + 1), r"\w{9999}"] {
            assert_eq!(rule(pattern, Red).compile().err(), Some(BadPattern));
        }
        assert!(rule(&"я".repeat(MAX_PATTERN_CHARS), Red).compile().is_ok());
        assert_eq!(
            found(&[rule("a(", Red), rule("ok", Green)], "ok"),
            [(0..2, Green)]
        );
        let mut rules = vec![rule("x", Red); MAX_RULES];
        rules.push(rule("ok", Green));
        assert!(found(&rules, "ok").is_empty());
        // A pattern that also matches nothing neither hangs nor colours a cell.
        assert_eq!(found(&[rule("o*", Red)], "ok"), [(0..1, Red)]);
    }

    #[test]
    fn the_alternate_screen_is_left_alone() {
        let rules = [rule("ok", Green)];
        assert!(found(&rules, "\x1b[?1049hok").is_empty());
        assert_eq!(found(&rules, "\x1b[?1049hx\x1b[?1049lok").len(), 1);
    }
}
