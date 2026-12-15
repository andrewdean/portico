//! Zero-dependency YAML 1.2 subset parser lowering directly into [`JsonValue`].
//!
//! Designed for ODCS v3.x (`kind: DataContract`) and ODPS v1.x (`kind: DataProduct`)
//! documents with fail-closed rejection of YAML anchors (`&`), aliases (`*`), and
//! custom tags (`!`) to prevent billion-laughs entity expansion attacks.

use std::collections::BTreeMap;
use std::fmt;

use crate::json::{JsonParseError, JsonValue};

/// Error returned when parsing a YAML (or JSON) document fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YamlError {
    /// Lexical or structural syntax error.
    Syntax {
        /// 1-based source line number.
        line: usize,
        /// 1-based source column number.
        col: usize,
        /// Human-readable syntax diagnostic.
        message: String,
    },
    /// Rejected YAML construct such as anchors (`&`), aliases (`*`), or custom tags (`!`).
    UnsupportedConstruct {
        /// 1-based source line number.
        line: usize,
        /// Explanation of the rejected construct.
        message: String,
    },
}

impl fmt::Display for YamlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { line, col, message } => {
                write!(f, "YAML syntax error at line {line}, col {col}: {message}")
            }
            Self::UnsupportedConstruct { line, message } => {
                write!(f, "unsupported YAML construct at line {line}: {message}")
            }
        }
    }
}

impl std::error::Error for YamlError {}

/// Parses a YAML 1.2 subset document directly into a [`JsonValue`].
pub fn parse_yaml(input: &str) -> Result<JsonValue, YamlError> {
    let input = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let lines: Vec<SourceLine<'_>> = input
        .split('\n')
        .enumerate()
        .map(|(idx, raw)| SourceLine {
            line_no: idx + 1,
            text: raw.strip_suffix('\r').unwrap_or(raw),
        })
        .collect();

    let mut parser = YamlParser { lines, pos: 0 };
    parser.parse_document()
}

/// Parses either a JSON document (when trimmed input starts with `{` or `[`)
/// or a YAML 1.2 subset document into a [`JsonValue`].
pub fn parse_yaml_or_json(input: &str) -> Result<JsonValue, YamlError> {
    let trimmed = input.strip_prefix('\u{FEFF}').unwrap_or(input).trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        JsonValue::parse(input).map_err(|err| json_err_to_yaml(input, err))
    } else {
        parse_yaml(input)
    }
}

fn json_err_to_yaml(input: &str, err: JsonParseError) -> YamlError {
    let offset = err.offset.min(input.len());
    let prefix = &input[..offset];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let col = prefix
        .rsplit_once('\n')
        .map_or(prefix.len(), |(_, tail)| tail.len())
        + 1;
    YamlError::Syntax {
        line,
        col,
        message: err.message,
    }
}

#[derive(Debug, Clone, Copy)]
struct SourceLine<'a> {
    line_no: usize,
    text: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockStyle {
    Literal,
    Folded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chomping {
    Clip,
    Strip,
    Keep,
}

struct YamlParser<'a> {
    lines: Vec<SourceLine<'a>>,
    pos: usize,
}

impl<'a> YamlParser<'a> {
    fn parse_document(&mut self) -> Result<JsonValue, YamlError> {
        self.skip_trivia()?;
        if self.pos >= self.lines.len() {
            return Ok(JsonValue::Null);
        }

        // Skip leading `---` document start marker.
        if is_doc_start(self.lines[self.pos].text) {
            let line = self.lines[self.pos];
            let after_marker = line.text[3..].trim_start_matches([' ', '\t']);
            let after_marker = strip_inline_comment(after_marker);
            self.pos += 1;
            if !after_marker.is_empty() {
                check_forbidden_prefix(after_marker, line.line_no)?;
                return Self::parse_inline_scalar_or_flow(after_marker, line.line_no, 4);
            }
            self.skip_trivia()?;
            if self.pos >= self.lines.len() {
                return Ok(JsonValue::Null);
            }
        }

        if is_doc_end(self.lines[self.pos].text) {
            return Ok(JsonValue::Null);
        }

        let indent = self.line_indent(self.pos)?;
        let value = self.parse_block_node(indent)?;

        self.skip_trivia()?;
        if self.pos < self.lines.len() {
            let line = self.lines[self.pos];
            if is_doc_end(line.text) {
                self.pos += 1;
                self.skip_trivia()?;
                if self.pos < self.lines.len() {
                    return Err(YamlError::UnsupportedConstruct {
                        line: self.lines[self.pos].line_no,
                        message: "multi-document YAML streams are not supported".to_owned(),
                    });
                }
            } else if is_doc_start(line.text) {
                return Err(YamlError::UnsupportedConstruct {
                    line: line.line_no,
                    message: "multi-document YAML streams are not supported".to_owned(),
                });
            } else {
                return Err(YamlError::Syntax {
                    line: line.line_no,
                    col: 1,
                    message: "unexpected trailing content after root YAML document".to_owned(),
                });
            }
        }

        Ok(value)
    }

    fn skip_trivia(&mut self) -> Result<(), YamlError> {
        while self.pos < self.lines.len() {
            let line = self.lines[self.pos];
            let trimmed = line.text.trim_start_matches(' ');
            if trimmed.is_empty() || trimmed.starts_with('#') {
                self.pos += 1;
                continue;
            }
            if trimmed.starts_with('\t') {
                let col = line.text.len() - trimmed.len() + 1;
                // Blank or comment line with tabs is still trivia only if empty/comment;
                // tabs before real content are forbidden in YAML indentation.
                let after_tabs = trimmed.trim_start_matches([' ', '\t']);
                if after_tabs.is_empty() || after_tabs.starts_with('#') {
                    self.pos += 1;
                    continue;
                }
                return Err(YamlError::Syntax {
                    line: line.line_no,
                    col,
                    message: "tabs are not allowed for YAML indentation".to_owned(),
                });
            }
            break;
        }
        Ok(())
    }

    fn line_indent(&self, idx: usize) -> Result<usize, YamlError> {
        let line = self.lines[idx];
        let mut count = 0usize;
        for b in line.text.bytes() {
            match b {
                b' ' => count += 1,
                b'\t' => {
                    return Err(YamlError::Syntax {
                        line: line.line_no,
                        col: count + 1,
                        message: "tabs are not allowed for YAML indentation".to_owned(),
                    });
                }
                _ => break,
            }
        }
        Ok(count)
    }

    fn parse_block_node(&mut self, expected_indent: usize) -> Result<JsonValue, YamlError> {
        self.skip_trivia()?;
        if self.pos >= self.lines.len() {
            return Ok(JsonValue::Null);
        }
        let line = self.lines[self.pos];
        if is_doc_end(line.text) || is_doc_start(line.text) {
            return Ok(JsonValue::Null);
        }

        let indent = self.line_indent(self.pos)?;
        if indent < expected_indent {
            return Ok(JsonValue::Null);
        }

        let content = &line.text[indent..];
        check_forbidden_prefix(content, line.line_no)?;

        if is_sequence_item(content) {
            return self.parse_block_sequence(indent);
        }
        if content.starts_with('[') || content.starts_with('{') {
            return self.parse_flow_from_current_line(indent);
        }
        if is_block_scalar_header(content) {
            return self.parse_block_scalar(content, line.line_no, indent.saturating_sub(1));
        }
        if split_mapping_entry(content, line.line_no)?.is_some() {
            return self.parse_block_mapping(indent);
        }

        self.pos += 1;
        self.parse_scalar_with_continuation(content, line.line_no, indent, indent)
    }

    fn parse_block_mapping(&mut self, map_indent: usize) -> Result<JsonValue, YamlError> {
        let mut map = BTreeMap::new();
        loop {
            self.skip_trivia()?;
            if self.pos >= self.lines.len() {
                break;
            }
            let line = self.lines[self.pos];
            if is_doc_end(line.text) || is_doc_start(line.text) {
                break;
            }
            let indent = self.line_indent(self.pos)?;
            if indent < map_indent {
                break;
            }
            if indent > map_indent {
                return Err(YamlError::Syntax {
                    line: line.line_no,
                    col: indent + 1,
                    message: format!(
                        "unexpected indentation {indent} inside mapping at column {map_indent}"
                    ),
                });
            }

            let content = &line.text[indent..];
            if is_sequence_item(content) {
                break;
            }
            check_forbidden_prefix(content, line.line_no)?;

            let Some((raw_key, rest, value_col)) = split_mapping_entry(content, line.line_no)?
            else {
                return Err(YamlError::Syntax {
                    line: line.line_no,
                    col: indent + 1,
                    message: "expected mapping entry 'key: value'".to_owned(),
                });
            };
            let key = parse_mapping_key(raw_key, line.line_no, indent + 1)?;
            self.pos += 1;
            let value = self.parse_mapping_value(rest, line.line_no, indent + value_col, map_indent)?;
            map.insert(key, value);
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_mapping_value(
        &mut self,
        raw_rest: &'a str,
        line_no: usize,
        col_offset: usize,
        parent_indent: usize,
    ) -> Result<JsonValue, YamlError> {
        let trimmed = raw_rest.trim_start_matches([' ', '\t']);
        let leading_ws = raw_rest.len() - trimmed.len();
        let val_col = col_offset + leading_ws;

        if trimmed.is_empty() || trimmed.starts_with('#') {
            return self.parse_nested_child(parent_indent, true);
        }

        check_forbidden_prefix(trimmed, line_no)?;

        if is_block_scalar_header(trimmed) {
            return self.parse_block_scalar(trimmed, line_no, parent_indent);
        }

        if trimmed.starts_with('[') || trimmed.starts_with('{') {
            // Rewind to the line containing the flow collection start so FlowParser can read it cleanly.
            self.pos -= 1;
            return self.parse_flow_from_current_line(val_col);
        }

        self.parse_scalar_with_continuation(trimmed, line_no, val_col, parent_indent)
    }

    fn parse_nested_child(
        &mut self,
        parent_indent: usize,
        allow_same_indent_sequence: bool,
    ) -> Result<JsonValue, YamlError> {
        self.skip_trivia()?;
        if self.pos >= self.lines.len() {
            return Ok(JsonValue::Null);
        }
        let next = self.lines[self.pos];
        if is_doc_end(next.text) || is_doc_start(next.text) {
            return Ok(JsonValue::Null);
        }
        let next_indent = self.line_indent(self.pos)?;
        let next_content = &next.text[next_indent..];
        if next_indent > parent_indent {
            self.parse_block_node(next_indent)
        } else if allow_same_indent_sequence
            && next_indent == parent_indent
            && is_sequence_item(next_content)
        {
            self.parse_block_sequence(next_indent)
        } else {
            Ok(JsonValue::Null)
        }
    }

    fn parse_block_sequence(&mut self, seq_indent: usize) -> Result<JsonValue, YamlError> {
        let mut items = Vec::new();
        loop {
            self.skip_trivia()?;
            if self.pos >= self.lines.len() {
                break;
            }
            let line = self.lines[self.pos];
            if is_doc_end(line.text) || is_doc_start(line.text) {
                break;
            }
            let indent = self.line_indent(self.pos)?;
            if indent < seq_indent {
                break;
            }
            if indent > seq_indent {
                return Err(YamlError::Syntax {
                    line: line.line_no,
                    col: indent + 1,
                    message: format!(
                        "unexpected indentation {indent} inside sequence at column {seq_indent}"
                    ),
                });
            }

            let content = &line.text[indent..];
            if !is_sequence_item(content) {
                break;
            }

            let after_dash = &content[1..];
            let trimmed = after_dash.trim_start_matches(' ');
            if trimmed.starts_with('\t') {
                return Err(YamlError::Syntax {
                    line: line.line_no,
                    col: indent + 2 + (after_dash.len() - trimmed.len()),
                    message: "tabs are not allowed for YAML indentation".to_owned(),
                });
            }

            let item_col = indent + 1 + (after_dash.len() - trimmed.len());
            if trimmed.is_empty() || trimmed.starts_with('#') {
                self.pos += 1;
                let value = self.parse_nested_child(seq_indent, false)?;
                items.push(value);
                continue;
            }

            check_forbidden_prefix(trimmed, line.line_no)?;

            if is_block_scalar_header(trimmed) {
                self.pos += 1;
                let scalar = self.parse_block_scalar(trimmed, line.line_no, seq_indent)?;
                items.push(scalar);
                continue;
            }

            if trimmed.starts_with('[') || trimmed.starts_with('{') {
                let flow = self.parse_flow_from_current_line(item_col)?;
                items.push(flow);
                continue;
            }

            if is_sequence_item(trimmed) {
                // Compact nested sequence: `- - inner`
                let nested = self.parse_compact_nested_sequence(trimmed, line.line_no, item_col)?;
                items.push(nested);
                continue;
            }

            if let Some((raw_key, rest, rel_val_col)) = split_mapping_entry(trimmed, line.line_no)? {
                let first_key = parse_mapping_key(raw_key, line.line_no, item_col + 1)?;
                self.pos += 1;
                let first_val =
                    self.parse_mapping_value(rest, line.line_no, item_col + rel_val_col, item_col)?;

                let mut map = BTreeMap::new();
                map.insert(first_key, first_val);

                // Parse any remaining keys aligned at `item_col`.
                loop {
                    self.skip_trivia()?;
                    if self.pos >= self.lines.len() {
                        break;
                    }
                    let next_line = self.lines[self.pos];
                    if is_doc_end(next_line.text) || is_doc_start(next_line.text) {
                        break;
                    }
                    let next_indent = self.line_indent(self.pos)?;
                    if next_indent < item_col {
                        break;
                    }
                    if next_indent > item_col {
                        return Err(YamlError::Syntax {
                            line: next_line.line_no,
                            col: next_indent + 1,
                            message: format!(
                                "unexpected indentation {next_indent} inside sequence mapping at column {item_col}"
                            ),
                        });
                    }
                    let next_content = &next_line.text[next_indent..];
                    if is_sequence_item(next_content) {
                        break;
                    }
                    check_forbidden_prefix(next_content, next_line.line_no)?;
                    let Some((rk, rv, rcol)) = split_mapping_entry(next_content, next_line.line_no)?
                    else {
                        return Err(YamlError::Syntax {
                            line: next_line.line_no,
                            col: next_indent + 1,
                            message: "expected mapping entry inside sequence object".to_owned(),
                        });
                    };
                    let k = parse_mapping_key(rk, next_line.line_no, next_indent + 1)?;
                    self.pos += 1;
                    let v = self.parse_mapping_value(
                        rv,
                        next_line.line_no,
                        next_indent + rcol,
                        item_col,
                    )?;
                    map.insert(k, v);
                }

                items.push(JsonValue::Object(map));
                continue;
            }

            self.pos += 1;
            let scalar =
                self.parse_scalar_with_continuation(trimmed, line.line_no, item_col, seq_indent)?;
            items.push(scalar);
        }

        Ok(JsonValue::Array(items))
    }

    fn parse_compact_nested_sequence(
        &mut self,
        first_slice: &'a str,
        line_no: usize,
        nested_indent: usize,
    ) -> Result<JsonValue, YamlError> {
        let mut inner = Vec::new();
        let after_dash = &first_slice[1..];
        let trimmed = after_dash.trim_start_matches(' ');
        let item_col = nested_indent + 1 + (after_dash.len() - trimmed.len());
        if trimmed.is_empty() || trimmed.starts_with('#') {
            self.pos += 1;
            inner.push(self.parse_nested_child(nested_indent, false)?);
        } else {
            check_forbidden_prefix(trimmed, line_no)?;
            if is_sequence_item(trimmed) {
                let deeper = self.parse_compact_nested_sequence(trimmed, line_no, item_col)?;
                inner.push(deeper);
            } else if trimmed.starts_with('[') || trimmed.starts_with('{') {
                let flow = self.parse_flow_from_current_line(item_col)?;
                inner.push(flow);
            } else {
                self.pos += 1;
                inner.push(self.parse_scalar_with_continuation(
                    trimmed,
                    line_no,
                    item_col,
                    nested_indent,
                )?);
            }
        }

        // Collect subsequent lines aligned at `nested_indent`.
        self.skip_trivia()?;
        if self.pos < self.lines.len() {
            let next_indent = self.line_indent(self.pos)?;
            if next_indent == nested_indent && is_sequence_item(&self.lines[self.pos].text[next_indent..]) {
                if let JsonValue::Array(mut rest) = self.parse_block_sequence(nested_indent)? {
                    inner.append(&mut rest);
                }
            }
        }
        Ok(JsonValue::Array(inner))
    }

    fn parse_block_scalar(
        &mut self,
        header: &str,
        header_line: usize,
        parent_indent: usize,
    ) -> Result<JsonValue, YamlError> {
        let (style, chomping, explicit_indent) = parse_block_header(header, header_line)?;

        let mut raw_lines: Vec<SourceLine<'a>> = Vec::new();
        let mut detected_indent: Option<usize> = explicit_indent.map(|d| parent_indent + d);

        while self.pos < self.lines.len() {
            let line = self.lines[self.pos];
            if is_doc_end(line.text) || is_doc_start(line.text) {
                break;
            }
            let spaces = count_leading_spaces(line.text);
            let is_blank = line.text[spaces..].is_empty();

            if is_blank {
                raw_lines.push(line);
                self.pos += 1;
                continue;
            }

            if let Some(target_indent) = detected_indent {
                if spaces < target_indent {
                    break;
                }
            } else {
                if spaces <= parent_indent {
                    break;
                }
                detected_indent = Some(spaces);
            }

            raw_lines.push(line);
            self.pos += 1;
        }

        let Some(content_indent) = detected_indent else {
            let text = match chomping {
                Chomping::Keep => "\n".repeat(raw_lines.len()),
                Chomping::Clip | Chomping::Strip => String::new(),
            };
            return Ok(JsonValue::String(text));
        };

        // Strip trailing blank lines before chomping calculation.
        let mut trailing_blanks = 0usize;
        while raw_lines
            .last()
            .is_some_and(|l| l.text.trim_start_matches(' ').is_empty())
        {
            raw_lines.pop();
            trailing_blanks += 1;
        }

        let stripped: Vec<&str> = raw_lines
            .iter()
            .map(|l| {
                if l.text.len() <= content_indent {
                    ""
                } else {
                    &l.text[content_indent..]
                }
            })
            .collect();

        let mut out = match style {
            BlockStyle::Literal => stripped.join("\n"),
            BlockStyle::Folded => fold_block_lines(&stripped),
        };

        match chomping {
            Chomping::Strip => {}
            Chomping::Clip => {
                if !stripped.is_empty() {
                    out.push('\n');
                }
            }
            Chomping::Keep => {
                if !stripped.is_empty() {
                    out.push('\n');
                }
                for _ in 0..trailing_blanks {
                    out.push('\n');
                }
            }
        }

        Ok(JsonValue::String(out))
    }

    fn parse_scalar_with_continuation(
        &mut self,
        raw: &str,
        line_no: usize,
        col: usize,
        parent_indent: usize,
    ) -> Result<JsonValue, YamlError> {
        let trimmed = raw.trim_start();
        if trimmed.starts_with('"') {
            let s = parse_double_quoted_line(trimmed, line_no, col)?;
            return Ok(JsonValue::String(s));
        }
        if trimmed.starts_with('\'') {
            let s = parse_single_quoted_line(trimmed, line_no, col)?;
            return Ok(JsonValue::String(s));
        }

        let first = strip_inline_comment(trimmed).trim_end();
        let mut combined = first.to_owned();
        let mut had_continuation = false;

        // Fold subsequent indented plain-scalar continuation lines.
        let mut pending_blanks = 0usize;
        while self.pos < self.lines.len() {
            let next = self.lines[self.pos];
            if is_doc_end(next.text) || is_doc_start(next.text) {
                break;
            }
            let next_trimmed = next.text.trim_start_matches(' ');
            if next_trimmed.is_empty() {
                pending_blanks += 1;
                self.pos += 1;
                continue;
            }
            if next_trimmed.starts_with('#') {
                break;
            }
            let next_indent = self.line_indent(self.pos)?;
            if next_indent <= parent_indent {
                break;
            }
            let next_content = &next.text[next_indent..];
            if is_sequence_item(next_content) || split_mapping_entry(next_content, next.line_no)?.is_some() {
                break;
            }
            let clean = strip_inline_comment(next_content).trim_end();
            if pending_blanks > 0 {
                for _ in 0..pending_blanks {
                    combined.push('\n');
                }
                pending_blanks = 0;
            } else {
                combined.push(' ');
            }
            combined.push_str(clean);
            had_continuation = true;
            self.pos += 1;
        }

        if had_continuation {
            Ok(JsonValue::String(combined))
        } else {
            Ok(parse_plain_scalar(&combined))
        }
    }

    fn parse_inline_scalar_or_flow(
        content: &str,
        line_no: usize,
        col: usize,
    ) -> Result<JsonValue, YamlError> {
        if content.starts_with('[') || content.starts_with('{') {
            let mut flow = FlowParser::from_single_slice(content, line_no, col);
            let value = flow.parse_value()?;
            flow.expect_end_of_flow()?;
            return Ok(value);
        }
        if content.starts_with('"') {
            return parse_double_quoted_line(content, line_no, col).map(JsonValue::String);
        }
        if content.starts_with('\'') {
            return parse_single_quoted_line(content, line_no, col).map(JsonValue::String);
        }
        Ok(parse_plain_scalar(content))
    }

    fn parse_flow_from_current_line(&mut self, start_col: usize) -> Result<JsonValue, YamlError> {
        let mut flow = FlowParser {
            lines: &self.lines,
            line_idx: self.pos,
            col: start_col,
        };
        let value = flow.parse_value()?;
        flow.expect_trailing_trivia_on_line()?;
        self.pos = flow.line_idx + 1;
        Ok(value)
    }
}

fn fold_block_lines(lines: &[&str]) -> String {
    let mut out = String::new();
    let mut prev_was_more_indented = false;
    let mut blank_run = 0usize;

    for (idx, line) in lines.iter().enumerate() {
        if line.is_empty() {
            blank_run += 1;
            continue;
        }
        let is_more_indented = line.starts_with(' ') || line.starts_with('\t');
        if idx > 0 && !out.is_empty() {
            if blank_run > 0 {
                if prev_was_more_indented || is_more_indented {
                    for _ in 0..=blank_run {
                        out.push('\n');
                    }
                } else {
                    for _ in 0..blank_run {
                        out.push('\n');
                    }
                }
            } else if prev_was_more_indented || is_more_indented {
                out.push('\n');
            } else {
                out.push(' ');
            }
        }
        blank_run = 0;
        out.push_str(line);
        prev_was_more_indented = is_more_indented;
    }

    out
}

fn count_leading_spaces(s: &str) -> usize {
    s.bytes().take_while(|&b| b == b' ').count()
}

fn is_doc_start(line: &str) -> bool {
    if let Some(rest) = line.strip_prefix("---") {
        rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t')
    } else {
        false
    }
}

fn is_doc_end(line: &str) -> bool {
    if let Some(rest) = line.strip_prefix("...") {
        let trimmed = rest.trim_start_matches([' ', '\t']);
        trimmed.is_empty() || trimmed.starts_with('#')
    } else {
        false
    }
}

fn is_sequence_item(content: &str) -> bool {
    if let Some(rest) = content.strip_prefix('-') {
        rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t')
    } else {
        false
    }
}

fn is_block_scalar_header(content: &str) -> bool {
    let Some(first) = content.as_bytes().first().copied() else {
        return false;
    };
    if !matches!(first, b'|' | b'>') {
        return false;
    }
    let rest = &content[1..];
    let after_indicators = rest.trim_start_matches(|c: char| matches!(c, '-' | '+' | '1'..='9'));
    let trimmed = after_indicators.trim_start_matches([' ', '\t']);
    trimmed.is_empty() || trimmed.starts_with('#')
}

fn parse_block_header(
    header: &str,
    line_no: usize,
) -> Result<(BlockStyle, Chomping, Option<usize>), YamlError> {
    let style = match header.as_bytes().first().copied() {
        Some(b'|') => BlockStyle::Literal,
        Some(b'>') => BlockStyle::Folded,
        _ => {
            return Err(YamlError::Syntax {
                line: line_no,
                col: 1,
                message: "expected '|' or '>' block scalar header".to_owned(),
            });
        }
    };

    let mut chomping = Chomping::Clip;
    let mut explicit_indent = None;
    let mut saw_chomp = false;
    let mut idx = 1usize;
    let bytes = header.as_bytes();
    while idx < bytes.len() {
        match bytes[idx] {
            b'-' if !saw_chomp => {
                chomping = Chomping::Strip;
                saw_chomp = true;
                idx += 1;
            }
            b'+' if !saw_chomp => {
                chomping = Chomping::Keep;
                saw_chomp = true;
                idx += 1;
            }
            b'1'..=b'9' if explicit_indent.is_none() => {
                explicit_indent = Some(usize::from(bytes[idx] - b'0'));
                idx += 1;
            }
            b' ' | b'\t' => {
                let tail = header[idx..].trim_start_matches([' ', '\t']);
                if tail.is_empty() || tail.starts_with('#') {
                    break;
                }
                return Err(YamlError::Syntax {
                    line: line_no,
                    col: idx + 1,
                    message: format!("unexpected trailing characters in block scalar header: '{tail}'"),
                });
            }
            other => {
                return Err(YamlError::Syntax {
                    line: line_no,
                    col: idx + 1,
                    message: format!(
                        "invalid character '{}' in block scalar header",
                        other as char
                    ),
                });
            }
        }
    }

    Ok((style, chomping, explicit_indent))
}

fn check_forbidden_prefix(s: &str, line_no: usize) -> Result<(), YamlError> {
    let trimmed = s.trim_start();
    if let Some(first) = trimmed.as_bytes().first().copied() {
        match first {
            b'&' => {
                return Err(YamlError::UnsupportedConstruct {
                    line: line_no,
                    message: "YAML anchors (&) are not supported".to_owned(),
                });
            }
            b'*' => {
                return Err(YamlError::UnsupportedConstruct {
                    line: line_no,
                    message: "YAML aliases (*) are not supported".to_owned(),
                });
            }
            b'!' => {
                return Err(YamlError::UnsupportedConstruct {
                    line: line_no,
                    message: "YAML custom tags (!) are not supported".to_owned(),
                });
            }
            _ => {}
        }
    }
    Ok(())
}

/// Splits a block line into `(raw_key, raw_rest, value_start_offset)` if it is a mapping entry.
fn split_mapping_entry(
    content: &str,
    line_no: usize,
) -> Result<Option<(&str, &str, usize)>, YamlError> {
    let bytes = content.as_bytes();
    if bytes.is_empty() {
        return Ok(None);
    }

    // Quoted key: `"..." : ...` or `'...' : ...`
    if bytes[0] == b'"' {
        let Some(end) = find_double_quote_end(content) else {
            return Err(YamlError::Syntax {
                line: line_no,
                col: 1,
                message: "unterminated double-quoted string".to_owned(),
            });
        };
        let after = &content[end..];
        let ws = after.len() - after.trim_start_matches([' ', '\t']).len();
        let after_ws = &after[ws..];
        if let Some(rest) = after_ws.strip_prefix(':') {
            if rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t') {
                return Ok(Some((&content[..end], rest, end + ws + 1)));
            }
        }
        return Ok(None);
    }

    if bytes[0] == b'\'' {
        let Some(end) = find_single_quote_end(content) else {
            return Err(YamlError::Syntax {
                line: line_no,
                col: 1,
                message: "unterminated single-quoted string".to_owned(),
            });
        };
        let after = &content[end..];
        let ws = after.len() - after.trim_start_matches([' ', '\t']).len();
        let after_ws = &after[ws..];
        if let Some(rest) = after_ws.strip_prefix(':') {
            if rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t') {
                return Ok(Some((&content[..end], rest, end + ws + 1)));
            }
        }
        return Ok(None);
    }

    // Plain key: scan until `:` followed by whitespace or EOL, outside quotes/flow brackets/comments.
    let mut i = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b'#' if i == 0 || matches!(bytes[i - 1], b' ' | b'\t') => break,
            b':' if bracket_depth == 0 && brace_depth == 0 => {
                let next = bytes.get(i + 1).copied();
                if next.is_none() || matches!(next, Some(b' ' | b'\t')) {
                    let raw_key = content[..i].trim_end();
                    if raw_key.is_empty() {
                        return Err(YamlError::Syntax {
                            line: line_no,
                            col: i + 1,
                            message: "empty mapping key before ':'".to_owned(),
                        });
                    }
                    return Ok(Some((raw_key, &content[i + 1..], i + 1)));
                }
            }
            _ => {}
        }
        i += 1;
    }

    Ok(None)
}

fn parse_mapping_key(raw_key: &str, line_no: usize, col: usize) -> Result<String, YamlError> {
    let trimmed = raw_key.trim();
    check_forbidden_prefix(trimmed, line_no)?;
    if trimmed.starts_with('"') {
        parse_double_quoted_line(trimmed, line_no, col)
    } else if trimmed.starts_with('\'') {
        parse_single_quoted_line(trimmed, line_no, col)
    } else {
        Ok(trimmed.to_owned())
    }
}

fn strip_inline_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'#' if i == 0 || matches!(bytes[i - 1], b' ' | b'\t') => {
                return s[..i].trim_end();
            }
            _ => {}
        }
        i += 1;
    }
    s.trim_end()
}

fn find_double_quote_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 1usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

fn find_single_quote_end(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = 1usize;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            if bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn parse_double_quoted_line(s: &str, line_no: usize, col: usize) -> Result<String, YamlError> {
    let (decoded, consumed) = decode_double_quoted(s, line_no, col)?;
    let tail = s[consumed..].trim_start_matches([' ', '\t']);
    if !tail.is_empty() && !tail.starts_with('#') {
        return Err(YamlError::Syntax {
            line: line_no,
            col: col + consumed,
            message: format!("unexpected trailing characters after double-quoted string: '{tail}'"),
        });
    }
    Ok(decoded)
}

fn parse_single_quoted_line(s: &str, line_no: usize, col: usize) -> Result<String, YamlError> {
    let (decoded, consumed) = decode_single_quoted(s, line_no, col)?;
    let tail = s[consumed..].trim_start_matches([' ', '\t']);
    if !tail.is_empty() && !tail.starts_with('#') {
        return Err(YamlError::Syntax {
            line: line_no,
            col: col + consumed,
            message: format!("unexpected trailing characters after single-quoted string: '{tail}'"),
        });
    }
    Ok(decoded)
}

fn decode_double_quoted(s: &str, line_no: usize, col: usize) -> Result<(String, usize), YamlError> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'"') {
        return Err(YamlError::Syntax {
            line: line_no,
            col,
            message: "expected '\"'".to_owned(),
        });
    }
    let mut out = String::new();
    let mut i = 1usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Ok((out, i + 1)),
            b'\\' => {
                i += 1;
                let Some(&esc) = bytes.get(i) else {
                    return Err(YamlError::Syntax {
                        line: line_no,
                        col: col + i,
                        message: "unterminated escape sequence in double-quoted string".to_owned(),
                    });
                };
                i += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'0' => out.push('\0'),
                    b'a' => out.push('\u{07}'),
                    b'b' => out.push('\u{08}'),
                    b't' => out.push('\t'),
                    b'n' => out.push('\n'),
                    b'v' => out.push('\u{0B}'),
                    b'f' => out.push('\u{0C}'),
                    b'r' => out.push('\r'),
                    b'e' => out.push('\u{1B}'),
                    b' ' => out.push(' '),
                    b'u' => {
                        let hex = s.get(i..i + 4).ok_or_else(|| YamlError::Syntax {
                            line: line_no,
                            col: col + i,
                            message: "truncated \\uXXXX escape sequence".to_owned(),
                        })?;
                        let code = u32::from_str_radix(hex, 16).map_err(|_| YamlError::Syntax {
                            line: line_no,
                            col: col + i,
                            message: format!("invalid unicode escape '\\u{hex}'"),
                        })?;
                        i += 4;
                        let ch = char::from_u32(code).ok_or_else(|| YamlError::Syntax {
                            line: line_no,
                            col: col + i,
                            message: format!("invalid unicode scalar U+{code:04X}"),
                        })?;
                        out.push(ch);
                    }
                    other => {
                        return Err(YamlError::Syntax {
                            line: line_no,
                            col: col + i,
                            message: format!("unsupported escape sequence '\\{}'", other as char),
                        });
                    }
                }
            }
            _ => {
                let ch = s[i..].chars().next().ok_or_else(|| YamlError::Syntax {
                    line: line_no,
                    col: col + i,
                    message: "invalid UTF-8".to_owned(),
                })?;
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    Err(YamlError::Syntax {
        line: line_no,
        col,
        message: "unterminated double-quoted string".to_owned(),
    })
}

fn decode_single_quoted(s: &str, line_no: usize, col: usize) -> Result<(String, usize), YamlError> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'\'') {
        return Err(YamlError::Syntax {
            line: line_no,
            col,
            message: "expected \"'\"".to_owned(),
        });
    }
    let mut out = String::new();
    let mut i = 1usize;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            if bytes.get(i + 1) == Some(&b'\'') {
                out.push('\'');
                i += 2;
                continue;
            }
            return Ok((out, i + 1));
        }
        let ch = s[i..].chars().next().ok_or_else(|| YamlError::Syntax {
            line: line_no,
            col: col + i,
            message: "invalid UTF-8".to_owned(),
        })?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Err(YamlError::Syntax {
        line: line_no,
        col,
        message: "unterminated single-quoted string".to_owned(),
    })
}

/// Parses an unquoted scalar according to the YAML 1.2 Core Schema.
fn parse_plain_scalar(raw: &str) -> JsonValue {
    let s = raw.trim();
    match s {
        "" | "null" | "Null" | "NULL" | "~" => return JsonValue::Null,
        "true" | "True" | "TRUE" => return JsonValue::Bool(true),
        "false" | "False" | "FALSE" => return JsonValue::Bool(false),
        _ => {}
    }

    if let Some(hex) = s.strip_prefix("0x") {
        if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            if let Ok(v) = i64::from_str_radix(hex, 16) {
                #[allow(clippy::cast_precision_loss)]
                return JsonValue::Number(v as f64);
            }
        }
    }

    if let Some(oct) = s.strip_prefix("0o") {
        if !oct.is_empty() && oct.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            if let Ok(v) = i64::from_str_radix(oct, 8) {
                #[allow(clippy::cast_precision_loss)]
                return JsonValue::Number(v as f64);
            }
        }
    }

    if is_yaml_int(s) {
        if let Ok(v) = s.parse::<i64>() {
            #[allow(clippy::cast_precision_loss)]
            return JsonValue::Number(v as f64);
        }
    }

    if is_yaml_float(s) {
        if let Ok(v) = s.parse::<f64>() {
            if v.is_finite() {
                return JsonValue::Number(v);
            }
        }
    }

    JsonValue::String(s.to_owned())
}

fn is_yaml_int(s: &str) -> bool {
    let rest = s.strip_prefix(['+', '-']).unwrap_or(s);
    if rest.is_empty() {
        return false;
    }
    if rest.len() > 1 && rest.starts_with('0') {
        // Avoid coercing zero-padded codes like "00123" into numbers.
        return false;
    }
    rest.bytes().all(|b| b.is_ascii_digit())
}

fn is_yaml_float(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut i = usize::from(matches!(bytes[0], b'+' | b'-'));
    let mut digits_before = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        digits_before += 1;
        i += 1;
    }
    let mut saw_dot = false;
    let mut digits_after = 0usize;
    if i < bytes.len() && bytes[i] == b'.' {
        saw_dot = true;
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            digits_after += 1;
            i += 1;
        }
    }
    if digits_before == 0 && digits_after == 0 {
        return false;
    }
    let mut saw_exp = false;
    if i < bytes.len() && matches!(bytes[i], b'e' | b'E') {
        saw_exp = true;
        i += 1;
        if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
            i += 1;
        }
        let mut exp_digits = 0usize;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            exp_digits += 1;
            i += 1;
        }
        if exp_digits == 0 {
            return false;
        }
    }
    i == bytes.len() && (saw_dot || saw_exp)
}

// ---------------------------------------------------------------------------
// Multi-line Flow Collection Parser (`[...]` and `{...}`)
// ---------------------------------------------------------------------------

struct FlowParser<'a, 'b> {
    lines: &'b [SourceLine<'a>],
    line_idx: usize,
    col: usize,
}

impl<'a> FlowParser<'a, '_> {
    fn from_single_slice(slice: &'a str, line_no: usize, col: usize) -> SingleFlowParser<'a> {
        SingleFlowParser {
            line: SourceLine {
                line_no,
                text: slice,
            },
            col_offset: col,
        }
    }

    fn current_line_no(&self) -> usize {
        self.lines
            .get(self.line_idx)
            .or_else(|| self.lines.last())
            .map_or(1, |l| l.line_no)
    }

    fn peek(&self) -> Option<u8> {
        self.lines
            .get(self.line_idx)
            .and_then(|l| l.text.as_bytes().get(self.col).copied())
    }

    fn remaining_on_line(&self) -> &'a str {
        self.lines
            .get(self.line_idx)
            .map_or("", |l| &l.text[self.col.min(l.text.len())..])
    }

    fn skip_ws_and_comments(&mut self) {
        loop {
            let Some(line) = self.lines.get(self.line_idx) else {
                return;
            };
            let bytes = line.text.as_bytes();
            while self.col < bytes.len() && matches!(bytes[self.col], b' ' | b'\t') {
                self.col += 1;
            }
            if self.col >= bytes.len() || bytes[self.col] == b'#' {
                if self.line_idx + 1 < self.lines.len() {
                    self.line_idx += 1;
                    self.col = 0;
                    continue;
                }
                self.col = bytes.len();
                return;
            }
            return;
        }
    }

    fn expect_trailing_trivia_on_line(&self) -> Result<(), YamlError> {
        let rest = self.remaining_on_line().trim_start_matches([' ', '\t']);
        if rest.is_empty() || rest.starts_with('#') {
            Ok(())
        } else {
            Err(YamlError::Syntax {
                line: self.current_line_no(),
                col: self.col + 1,
                message: format!("unexpected trailing characters after flow collection: '{rest}'"),
            })
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, YamlError> {
        self.skip_ws_and_comments();
        let line_no = self.current_line_no();
        let Some(b) = self.peek() else {
            return Err(YamlError::Syntax {
                line: line_no,
                col: self.col + 1,
                message: "unexpected end of input inside flow collection".to_owned(),
            });
        };

        match b {
            b'&' => Err(YamlError::UnsupportedConstruct {
                line: line_no,
                message: "YAML anchors (&) are not supported".to_owned(),
            }),
            b'*' => Err(YamlError::UnsupportedConstruct {
                line: line_no,
                message: "YAML aliases (*) are not supported".to_owned(),
            }),
            b'!' => Err(YamlError::UnsupportedConstruct {
                line: line_no,
                message: "YAML custom tags (!) are not supported".to_owned(),
            }),
            b'[' => self.parse_flow_seq(),
            b'{' => self.parse_flow_map(),
            b'"' => {
                let (s, consumed) = decode_double_quoted(self.remaining_on_line(), line_no, self.col + 1)?;
                self.col += consumed;
                Ok(JsonValue::String(s))
            }
            b'\'' => {
                let (s, consumed) = decode_single_quoted(self.remaining_on_line(), line_no, self.col + 1)?;
                self.col += consumed;
                Ok(JsonValue::String(s))
            }
            _ => Ok(parse_plain_scalar(&self.parse_flow_plain_scalar(false))),
        }
    }

    fn parse_flow_seq(&mut self) -> Result<JsonValue, YamlError> {
        self.col += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.col += 1;
                return Ok(JsonValue::Array(items));
            }
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => {
                    self.col += 1;
                }
                Some(b']') => {
                    self.col += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(YamlError::Syntax {
                        line: self.current_line_no(),
                        col: self.col + 1,
                        message: "expected ',' or ']' in flow sequence".to_owned(),
                    });
                }
            }
        }
    }

    fn parse_flow_map(&mut self) -> Result<JsonValue, YamlError> {
        self.col += 1; // '{'
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b'}') {
                self.col += 1;
                return Ok(JsonValue::Object(map));
            }
            let key = self.parse_flow_key()?;
            self.skip_ws_and_comments();
            if self.peek() != Some(b':') {
                return Err(YamlError::Syntax {
                    line: self.current_line_no(),
                    col: self.col + 1,
                    message: "expected ':' after key in flow mapping".to_owned(),
                });
            }
            self.col += 1;
            self.skip_ws_and_comments();
            let value = if matches!(self.peek(), Some(b',' | b'}')) {
                JsonValue::Null
            } else {
                self.parse_value()?
            };
            map.insert(key, value);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => {
                    self.col += 1;
                }
                Some(b'}') => {
                    self.col += 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    return Err(YamlError::Syntax {
                        line: self.current_line_no(),
                        col: self.col + 1,
                        message: "expected ',' or '}' in flow mapping".to_owned(),
                    });
                }
            }
        }
    }

    fn parse_flow_key(&mut self) -> Result<String, YamlError> {
        self.skip_ws_and_comments();
        let line_no = self.current_line_no();
        let Some(b) = self.peek() else {
            return Err(YamlError::Syntax {
                line: line_no,
                col: self.col + 1,
                message: "unexpected end of input while reading flow mapping key".to_owned(),
            });
        };
        match b {
            b'&' => Err(YamlError::UnsupportedConstruct {
                line: line_no,
                message: "YAML anchors (&) are not supported".to_owned(),
            }),
            b'*' => Err(YamlError::UnsupportedConstruct {
                line: line_no,
                message: "YAML aliases (*) are not supported".to_owned(),
            }),
            b'!' => Err(YamlError::UnsupportedConstruct {
                line: line_no,
                message: "YAML custom tags (!) are not supported".to_owned(),
            }),
            b'"' => {
                let (s, consumed) = decode_double_quoted(self.remaining_on_line(), line_no, self.col + 1)?;
                self.col += consumed;
                Ok(s)
            }
            b'\'' => {
                let (s, consumed) = decode_single_quoted(self.remaining_on_line(), line_no, self.col + 1)?;
                self.col += consumed;
                Ok(s)
            }
            _ => {
                let key = self.parse_flow_plain_scalar(true);
                if key.is_empty() {
                    return Err(YamlError::Syntax {
                        line: line_no,
                        col: self.col + 1,
                        message: "empty key in flow mapping".to_owned(),
                    });
                }
                Ok(key)
            }
        }
    }

    fn parse_flow_plain_scalar(&mut self, stop_at_colon: bool) -> String {
        let rest = self.remaining_on_line();
        let bytes = rest.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if matches!(b, b',' | b']' | b'}' | b'[' | b'{') {
                break;
            }
            if b == b'#' && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t')) {
                break;
            }
            if stop_at_colon && b == b':' {
                let next = bytes.get(i + 1).copied();
                if next.is_none() || matches!(next, Some(b' ' | b'\t' | b',' | b'}' | b']')) {
                    break;
                }
            }
            i += 1;
        }
        self.col += i;
        rest[..i].trim().to_owned()
    }
}

struct SingleFlowParser<'a> {
    line: SourceLine<'a>,
    col_offset: usize,
}

impl SingleFlowParser<'_> {
    fn parse_value(&mut self) -> Result<JsonValue, YamlError> {
        let lines = [self.line];
        let mut inner = FlowParser {
            lines: &lines,
            line_idx: 0,
            col: 0,
        };
        let value = inner.parse_value()?;
        self.col_offset = inner.col;
        Ok(value)
    }

    fn expect_end_of_flow(&self) -> Result<(), YamlError> {
        let rest = self.line.text[self.col_offset.min(self.line.text.len())..]
            .trim_start_matches([' ', '\t']);
        if rest.is_empty() || rest.starts_with('#') {
            Ok(())
        } else {
            Err(YamlError::Syntax {
                line: self.line.line_no,
                col: self.col_offset + 1,
                message: format!("unexpected trailing characters: '{rest}'"),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_block_mappings_sequences_and_nested_objects() {
        let yaml = r#"
---
# ODCS header comment
apiVersion: v3.1.0
kind: DataContract
id: urn:datacontract:capital-markets:trades:v1
version: "1.2.0"
active: true
retries: 3
ratio: 0.995
nullable: null
tilde_null: ~
homepage: https://portal.example.com/contracts/trades#overview
tags:
  - equities
  - finance
schema:
  - name: trades
    physicalName: caspian.trades
    properties:
      - name: trade_id
        logicalType: string
        required: true
      - name: price
        logicalType: number
        required: false
...
"#;

        let val = parse_yaml(yaml).expect("valid YAML");
        let obj = val.as_object().expect("root object");
        assert_eq!(obj["apiVersion"].as_str(), Some("v3.1.0"));
        assert_eq!(obj["kind"].as_str(), Some("DataContract"));
        assert_eq!(
            obj["id"].as_str(),
            Some("urn:datacontract:capital-markets:trades:v1")
        );
        // Quoted version MUST stay a string!
        assert_eq!(obj["version"], JsonValue::String("1.2.0".to_owned()));
        assert_eq!(obj["active"], JsonValue::Bool(true));
        assert_eq!(obj["retries"].as_i64(), Some(3));
        assert_eq!(obj["ratio"].as_f64(), Some(0.995));
        assert_eq!(obj["nullable"], JsonValue::Null);
        assert_eq!(obj["tilde_null"], JsonValue::Null);
        assert_eq!(
            obj["homepage"].as_str(),
            Some("https://portal.example.com/contracts/trades#overview")
        );

        let tags = obj["tags"].as_array().expect("tags array");
        assert_eq!(tags.len(), 2);
        assert_eq!(tags[0].as_str(), Some("equities"));
        assert_eq!(tags[1].as_str(), Some("finance"));

        let schema = obj["schema"].as_array().expect("schema array");
        assert_eq!(schema.len(), 1);
        let props = schema[0].as_object().unwrap()["properties"]
            .as_array()
            .unwrap();
        assert_eq!(props.len(), 2);
        assert_eq!(props[0].as_object().unwrap()["name"].as_str(), Some("trade_id"));
        assert_eq!(props[0].as_object().unwrap()["required"], JsonValue::Bool(true));
    }

    #[test]
    fn parses_literal_and_folded_block_scalars_with_chomping() {
        let yaml = r"
literal_clip: |
  SELECT count(*)
  FROM caspian.trades
  WHERE price <= 0
literal_strip: |-
  line one
  line two
literal_keep: |+
  kept


folded_strip: >-
  First line of
  description.

  Second paragraph.
folded_clip: >
  hello
  world
";

        let val = parse_yaml(yaml).expect("valid block scalars");
        let obj = val.as_object().unwrap();
        assert_eq!(
            obj["literal_clip"].as_str(),
            Some("SELECT count(*)\nFROM caspian.trades\nWHERE price <= 0\n")
        );
        assert_eq!(obj["literal_strip"].as_str(), Some("line one\nline two"));
        assert_eq!(obj["literal_keep"].as_str(), Some("kept\n\n\n"));
        assert_eq!(
            obj["folded_strip"].as_str(),
            Some("First line of description.\nSecond paragraph.")
        );
        assert_eq!(obj["folded_clip"].as_str(), Some("hello world\n"));
    }

    #[test]
    fn parses_flow_collections_and_quoted_scalars() {
        let yaml = r#"
empty_arr: []
empty_obj: {}
flow_arr: [a, "1.0", 'true', 42, false, null]
flow_obj: { a: 1, b: "two\nlines", c: 'it''s ok', nested: [1, 2] }
multiline_flow: [
  "alpha", # inline comment
  "beta",
]
quoted_bool: "true"
quoted_num: '1.0'
unicode_esc: "\u0041\t\n\\"
same_indent_seq:
- first
- second
"#;

        let val = parse_yaml(yaml).expect("valid flow YAML");
        let obj = val.as_object().unwrap();
        assert_eq!(obj["empty_arr"].as_array().unwrap().len(), 0);
        assert_eq!(obj["empty_obj"].as_object().unwrap().len(), 0);

        let arr = obj["flow_arr"].as_array().unwrap();
        assert_eq!(arr[0], JsonValue::String("a".to_owned()));
        assert_eq!(arr[1], JsonValue::String("1.0".to_owned()));
        assert_eq!(arr[2], JsonValue::String("true".to_owned()));
        assert_eq!(arr[3].as_i64(), Some(42));
        assert_eq!(arr[4], JsonValue::Bool(false));
        assert_eq!(arr[5], JsonValue::Null);

        let fo = obj["flow_obj"].as_object().unwrap();
        assert_eq!(fo["a"].as_i64(), Some(1));
        assert_eq!(fo["b"].as_str(), Some("two\nlines"));
        assert_eq!(fo["c"].as_str(), Some("it's ok"));
        assert_eq!(fo["nested"].as_array().unwrap().len(), 2);

        assert_eq!(obj["multiline_flow"].as_array().unwrap().len(), 2);
        assert_eq!(obj["quoted_bool"], JsonValue::String("true".to_owned()));
        assert_eq!(obj["quoted_num"], JsonValue::String("1.0".to_owned()));
        assert_eq!(obj["unicode_esc"].as_str(), Some("A\t\n\\"));
        assert_eq!(obj["same_indent_seq"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn rejects_anchors_aliases_and_custom_tags() {
        let anchor_err = parse_yaml("defaults: &base\n  a: 1\n").unwrap_err();
        assert!(matches!(anchor_err, YamlError::UnsupportedConstruct { .. }));

        let alias_err = parse_yaml("copy: *base\n").unwrap_err();
        assert!(matches!(alias_err, YamlError::UnsupportedConstruct { .. }));

        let tag_err = parse_yaml("val: !custom foo\n").unwrap_err();
        assert!(matches!(tag_err, YamlError::UnsupportedConstruct { .. }));

        let flow_alias_err = parse_yaml("items: [*boom]\n").unwrap_err();
        assert!(matches!(
            flow_alias_err,
            YamlError::UnsupportedConstruct { .. }
        ));
    }

    #[test]
    fn parse_yaml_or_json_handles_both_formats() {
        let json_val = parse_yaml_or_json(r#"{"kind": "DataContract", "version": "1.0.0"}"#)
            .expect("valid JSON");
        assert_eq!(
            json_val.as_object().unwrap()["kind"].as_str(),
            Some("DataContract")
        );

        let yaml_val = parse_yaml_or_json("kind: DataProduct\nversion: \"1.0.0\"\n")
            .expect("valid YAML");
        assert_eq!(
            yaml_val.as_object().unwrap()["kind"].as_str(),
            Some("DataProduct")
        );

        // Invalid JSON surfaces as YamlError::Syntax with line/col.
        let bad_json = parse_yaml_or_json("{\"kind\": }").unwrap_err();
        assert!(matches!(bad_json, YamlError::Syntax { line: 1, .. }));
    }

    #[test]
    fn handles_nested_sequences_quoted_colon_keys_urls_and_tab_errors() {
        let yaml = r#"
"http:header": "value: kept"
'urn:key': urn:datacontract:orders:v2
matrix:
  - - 1
    - 2
  - - 3
    - 4
links:
  - https://example.com/a:b
  - urn:datacontract:foo:bar
wrapped: First line of wrapped
  plain scalar value
"#;
        let val = parse_yaml(yaml).expect("valid edge-case YAML");
        let obj = val.as_object().unwrap();
        assert_eq!(obj["http:header"].as_str(), Some("value: kept"));
        assert_eq!(obj["urn:key"].as_str(), Some("urn:datacontract:orders:v2"));
        let matrix = obj["matrix"].as_array().unwrap();
        assert_eq!(matrix.len(), 2);
        assert_eq!(matrix[0].as_array().unwrap()[1].as_i64(), Some(2));
        assert_eq!(matrix[1].as_array().unwrap()[0].as_i64(), Some(3));
        let links = obj["links"].as_array().unwrap();
        assert_eq!(links[0].as_str(), Some("https://example.com/a:b"));
        assert_eq!(links[1].as_str(), Some("urn:datacontract:foo:bar"));
        assert_eq!(
            obj["wrapped"].as_str(),
            Some("First line of wrapped plain scalar value")
        );

        // Tab indentation must be rejected with Syntax error.
        let tab_err = parse_yaml("root:\n\tchild: 1\n").unwrap_err();
        assert!(matches!(tab_err, YamlError::Syntax { line: 2, .. }));
    }
}
