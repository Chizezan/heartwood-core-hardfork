//! The JSON of the files an operator writes or edits. A name given twice in one object is refused:
//! the parser keeps the last, so the file would not say what a reader from the top sees.

use std::collections::BTreeSet;

use serde_json::Value;

/// The value of the JSON text `text`, or why there is none: it is not JSON, or one object gives a
/// name twice.
pub fn parse(text: &str) -> Result<Value, String> {
    let value = serde_json::from_str(text).map_err(|error| error.to_string())?;
    match name_given_twice(text) {
        Some(name) => Err(given_twice(&name)),
        None => Ok(value),
    }
}

/// The refusal of a file that gives `name` twice.
pub fn given_twice(name: &str) -> String {
    format!("the name {name:?} is given twice in one object")
}

/// The first name that one object of `text`, a JSON text that parses, gives twice.
pub fn name_given_twice(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    // The names of each open object and `None` for each open list, the innermost last.
    let mut open: Vec<Option<BTreeSet<String>>> = Vec::new();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'{' => open.push(Some(BTreeSet::new())),
            b'[' => open.push(None),
            b'}' | b']' => {
                open.pop();
            }
            b'"' => {
                let start = at;
                at += 1;
                while let Some(&inner) = bytes.get(at) {
                    match inner {
                        b'"' => break,
                        b'\\' => at += 2,
                        _ => at += 1,
                    }
                }
                let token = text.get(start..=at)?;
                let is_name = text
                    .get(at + 1..)
                    .is_some_and(|rest| rest.trim_start().starts_with(':'));
                if is_name && let Some(Some(names)) = open.last_mut() {
                    // Compared as text, after the escapes: `"a"` and `"\u0061"` are one name.
                    let name =
                        serde_json::from_str::<String>(token).unwrap_or_else(|_| token.to_owned());
                    if !names.insert(name.clone()) {
                        return Some(name);
                    }
                }
            }
            _ => {}
        }
        at += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_given_twice_only_in_one_object_and_after_its_escapes() {
        for (text, name) in [
            (r#"{"a": 1, "a": 2}"#, "a"),
            (r#"{"a": {"b": 1, "c": [{}], "b": 2}}"#, "b"),
            (r#"[{"a\"": "x", "b": "a\"", "\u0061\"" : 1}]"#, "a\""),
        ] {
            assert_eq!(name_given_twice(text).as_deref(), Some(name), "{text}");
            assert_eq!(parse(text), Err(given_twice(name)));
        }
        for text in [
            r#"{"a": {"a": 1}, "b": [{"a": "a"}, {"a": "\"a\": 1"}]}"#,
            r#"["a", "a"]"#,
        ] {
            assert_eq!(parse(text), Ok(serde_json::from_str(text).unwrap()));
        }
        // What is no JSON is refused by the parser, as before.
        assert_eq!(
            parse(r#"{"a": 1, "a""#),
            Err(serde_json::from_str::<Value>(r#"{"a": 1, "a""#)
                .unwrap_err()
                .to_string())
        );
    }
}
