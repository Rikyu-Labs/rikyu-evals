// WHY: parse the data-only YAML grammar offline without a runtime process or unavailable registry downloads.
use serde_json::{Map, Value};

pub fn parse(text: &str) -> Result<Value, String> {
    let mut lines = Vec::new();
    let mut block_indent = None;
    let mut started = false;
    let mut ended = false;
    for line in text.lines() {
        let indent = line.len() - line.trim_start().len();
        if line[..indent].contains('\t') {
            return Err("YAML: tabs in indentation".into());
        }
        if let Some(parent) = block_indent {
            if indent > parent || line.trim().is_empty() {
                lines.push((
                    if line.trim().is_empty() {
                        parent + 1
                    } else {
                        indent
                    },
                    line[indent..].to_owned(),
                ));
                continue;
            }
            block_indent = None;
        }
        let clean = strip_comment(line).trim_end();
        let value = clean.trim_start();
        if value.is_empty() {
            continue;
        }
        if value == "---" {
            if started {
                return Err("YAML: multiple documents are not supported".into());
            }
            started = true;
            continue;
        }
        if value == "..." {
            ended = true;
            continue;
        }
        if ended {
            return Err("YAML: content after document end".into());
        }
        started = true;
        if pair(value)
            .map(|(_, v)| v)
            .or_else(|| value.strip_prefix("- "))
            .is_some_and(|v| matches!(v, "|" | "|-" | "|+" | ">" | ">-" | ">+"))
        {
            block_indent = Some(indent);
        }
        lines.push((indent, value.to_owned()));
    }
    if lines.is_empty() {
        return Ok(Value::Null);
    }
    if lines[0].1.starts_with(['{', '[']) {
        return scalar(
            &lines
                .iter()
                .map(|(_, s)| s.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
    let mut cursor = 0;
    let root = block(&lines, &mut cursor, lines[0].0, 0)?;
    if cursor != lines.len() {
        return Err("YAML: unexpected indentation or trailing document".into());
    }
    Ok(root)
}
fn strip_comment(line: &str) -> &str {
    let mut quote = None;
    let mut escape = false;
    for (i, c) in line.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if quote == Some('"') && c == '\\' {
            escape = true;
            continue;
        }
        if Some(c) == quote {
            quote = None;
        } else if quote.is_none() && (c == '\'' || c == '"') {
            quote = Some(c);
        } else if quote.is_none()
            && c == '#'
            && (i == 0 || line[..i].ends_with(char::is_whitespace))
        {
            return &line[..i];
        }
    }
    line
}
fn pair(s: &str) -> Option<(&str, &str)> {
    let mut depth = 0;
    let mut quote = None;
    let mut escape = false;
    for (i, c) in s.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if quote == Some('"') && c == '\\' {
            escape = true;
            continue;
        }
        if Some(c) == quote {
            quote = None;
            continue;
        }
        if quote.is_some() {
            continue;
        }
        match c {
            '\'' | '"' => quote = Some(c),
            '[' | '{' => depth += 1,
            ']' | '}' => depth -= 1,
            ':' if depth == 0 && s[i + 1..].chars().next().is_none_or(char::is_whitespace) => {
                return Some((&s[..i], s[i + 1..].trim()));
            }
            _ => (),
        }
    }
    None
}
fn insert(map: &mut Map<String, Value>, key: &str, value: Value) -> Result<(), String> {
    let key = match scalar(key.trim())? {
        Value::String(s) => s,
        _ => return Err("YAML: mapping key must be a string".into()),
    };
    if map.insert(key.clone(), value).is_some() {
        return Err(format!("YAML: duplicate field {key}"));
    }
    Ok(())
}
fn value_at(
    lines: &[(usize, String)],
    cursor: &mut usize,
    indent: usize,
    text: &str,
    depth: usize,
) -> Result<Value, String> {
    if text.is_empty() {
        if *cursor < lines.len()
            && (lines[*cursor].0 > indent
                || lines[*cursor].0 == indent
                    && (lines[*cursor].1 == "-" || lines[*cursor].1.starts_with("- ")))
        {
            block(lines, cursor, lines[*cursor].0, depth + 1)
        } else {
            Ok(Value::Null)
        }
    } else if matches!(text, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
        let start = *cursor;
        while *cursor < lines.len() && lines[*cursor].0 > indent {
            *cursor += 1;
        }
        let content = &lines[start..*cursor];
        let base = content
            .iter()
            .filter(|(_, s)| !s.is_empty())
            .map(|(i, _)| *i)
            .min()
            .unwrap_or(indent + 1);
        let parts: Vec<_> = content
            .iter()
            .map(|(i, s)| {
                if s.is_empty() {
                    String::new()
                } else {
                    format!("{}{s}", " ".repeat(i - base))
                }
            })
            .collect();
        let mut joined = String::new();
        for (n, part) in parts.iter().enumerate() {
            joined.push_str(part);
            let next = parts.get(n + 1);
            if text.starts_with('>')
                && !part.is_empty()
                && next.is_some_and(|s| !s.is_empty() && !s.starts_with(' '))
                && !part.starts_with(' ')
            {
                joined.push(' ');
            } else if text.starts_with('>')
                && part.is_empty()
                && n > 0
                && next.is_some_and(|s| !s.is_empty())
            {
            } else {
                joined.push('\n');
            }
        }
        if text.ends_with('-') {
            joined = joined.trim_end_matches('\n').to_owned();
        } else if !text.ends_with('+') && !joined.is_empty() {
            joined = joined.trim_end_matches('\n').to_owned() + "\n";
        }
        Ok(Value::String(joined))
    } else {
        scalar(text)
    }
}
fn block(
    lines: &[(usize, String)],
    cursor: &mut usize,
    indent: usize,
    depth: usize,
) -> Result<Value, String> {
    if depth >= 64 {
        return Err("YAML: nesting depth exceeded".into());
    }
    let sequence = lines[*cursor].1 == "-" || lines[*cursor].1.starts_with("- ");
    if !sequence && pair(&lines[*cursor].1).is_none() {
        let s = lines[*cursor].1.clone();
        *cursor += 1;
        return scalar(&s);
    }
    let mut list = Vec::new();
    let mut map = Map::new();
    while *cursor < lines.len()
        && lines[*cursor].0 == indent
        && (!sequence || lines[*cursor].1 == "-" || lines[*cursor].1.starts_with("- "))
    {
        let text = lines[*cursor].1.clone();
        *cursor += 1;
        if sequence {
            let rest = text
                .strip_prefix('-')
                .ok_or("YAML: mixed sequence and mapping")?
                .trim_start();
            if let Some(nested) = rest.strip_prefix("- ") {
                let mut nested_lines = vec![(indent + 2, format!("- {nested}"))];
                while *cursor < lines.len() && lines[*cursor].0 > indent {
                    nested_lines.push(lines[*cursor].clone());
                    *cursor += 1;
                }
                list.push(block(&nested_lines, &mut 0, indent + 2, depth + 1)?);
            } else if let Some((key, val)) = pair(rest) {
                let mut item = Map::new();
                insert(
                    &mut item,
                    key,
                    value_at(lines, cursor, indent + 2, val, depth)?,
                )?;
                if *cursor < lines.len() && lines[*cursor].0 > indent {
                    let tail = block(lines, cursor, lines[*cursor].0, depth + 1)?;
                    for (k, v) in tail.as_object().ok_or("YAML: expected sequence mapping")? {
                        insert(&mut item, k, v.clone())?;
                    }
                }
                list.push(Value::Object(item));
            } else {
                list.push(value_at(lines, cursor, indent, rest, depth)?);
            }
        } else {
            let (key, val) = pair(&text).ok_or("YAML: expected key: value")?;
            insert(&mut map, key, value_at(lines, cursor, indent, val, depth)?)?;
        }
    }
    Ok(if sequence {
        Value::Array(list)
    } else {
        Value::Object(map)
    })
}
fn scalar(s: &str) -> Result<Value, String> {
    let s = s.trim();
    if s.starts_with(['{', '[']) {
        let mut p = Flow { text: s, pos: 0 };
        let v = p.value(0)?;
        p.space();
        if p.pos != s.len() {
            return Err("YAML: trailing flow content".into());
        }
        return Ok(v);
    }
    if s.starts_with('"') {
        return serde_json::from_str(s).map_err(|e| format!("YAML string: {e}"));
    }
    if s.starts_with('\'') {
        if !s.ends_with('\'') || s.len() < 2 {
            return Err("YAML: unterminated string".into());
        }
        return Ok(Value::String(s[1..s.len() - 1].replace("''", "'")));
    }
    if s.starts_with(['&', '*', '!']) {
        return Err("YAML: aliases, anchors and tags are not data-contract constructs".into());
    }
    Ok(match s {
        "null" | "Null" | "NULL" | "~" | "" => Value::Null,
        "true" | "True" | "TRUE" => Value::Bool(true),
        "false" | "False" | "FALSE" => Value::Bool(false),
        _ => serde_json::from_str::<Value>(s)
            .ok()
            .filter(Value::is_number)
            .unwrap_or_else(|| Value::String(s.into())),
    })
}
struct Flow<'a> {
    text: &'a str,
    pos: usize,
}
impl Flow<'_> {
    fn space(&mut self) {
        while self.peek().is_some_and(char::is_whitespace) {
            self.bump();
        }
    }
    fn peek(&self) -> Option<char> {
        self.text[self.pos..].chars().next()
    }
    fn bump(&mut self) {
        if let Some(c) = self.peek() {
            self.pos += c.len_utf8();
        }
    }
    fn token(&mut self, key: bool) -> Result<String, String> {
        self.space();
        let start = self.pos;
        if let Some(q @ ('"' | '\'')) = self.peek() {
            self.bump();
            loop {
                let c = self.peek().ok_or("YAML: unterminated flow string")?;
                self.bump();
                if q == '"' && c == '\\' {
                    self.bump();
                } else if c == q {
                    if q == '\'' && self.peek() == Some('\'') {
                        self.bump();
                    } else {
                        break;
                    }
                }
            }
        } else {
            while let Some(c) = self.peek() {
                if matches!(c, ',' | ']' | '}') || (key && c == ':') {
                    break;
                }
                self.bump();
            }
        }
        if start == self.pos {
            return Err("YAML: missing flow value".into());
        }
        Ok(self.text[start..self.pos].trim().into())
    }
    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth >= 64 {
            return Err("YAML: nesting depth exceeded".into());
        }
        self.space();
        match self.peek() {
            Some('[') => {
                self.bump();
                let mut v = Vec::new();
                self.space();
                while self.peek() != Some(']') {
                    v.push(self.value(depth + 1)?);
                    self.space();
                    if self.peek() == Some(',') {
                        self.bump();
                        self.space();
                    } else if self.peek() != Some(']') {
                        return Err("YAML: expected , or ]".into());
                    }
                }
                self.bump();
                Ok(Value::Array(v))
            }
            Some('{') => {
                self.bump();
                let mut v = Map::new();
                self.space();
                while self.peek() != Some('}') {
                    let k = self.token(true)?;
                    self.space();
                    if self.peek() != Some(':') {
                        return Err("YAML: expected :".into());
                    }
                    self.bump();
                    let val = self.value(depth + 1)?;
                    insert(&mut v, &k, val)?;
                    self.space();
                    if self.peek() == Some(',') {
                        self.bump();
                        self.space();
                    } else if self.peek() != Some('}') {
                        return Err("YAML: expected , or }".into());
                    }
                }
                self.bump();
                Ok(Value::Object(v))
            }
            _ => {
                let t = self.token(false)?;
                scalar(&t)
            }
        }
    }
}
