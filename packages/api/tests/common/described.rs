//! The interface document (`assets/api.json`) against an answer: every member an answer carries is
//! one the document describes, and its value has the type the document gives it. A place that is
//! only an `object` in the document says nothing about its members and is not looked into.

#![allow(dead_code)]

use serde_json::Value;

const DOCUMENT: &str = include_str!("../../assets/api.json");

/// The document.
pub fn document() -> Value {
    serde_json::from_str(DOCUMENT).expect("the document")
}

/// The answer of `path` with `status`: the document names a schema for the status, or for every
/// other one (`Error`).
///
/// # Panics
/// When the document does not describe what the answer carries.
pub fn check(path: &str, status: u16, answer: &Value) {
    if !answer.is_object() || path == "/api.json" {
        return;
    }
    let document = document();
    let responses = &document["paths"][path]["post"]["responses"];
    let named = responses
        .get(status.to_string())
        .or_else(|| responses.get("default"));
    let schema = match named {
        Some(response) => &response["content"]["application/json"]["schema"],
        None => &document["components"]["schemas"]["Error"],
    };
    let mut found = Vec::new();
    compare(&document, schema, answer, path, &mut found);
    assert!(
        found.is_empty(),
        "api.json does not describe the answer ({status}): {found:?}"
    );
}

/// The members `schema` describes: its own, or those of the schema it names.
pub fn members<'a>(document: &'a Value, schema: &'a Value) -> Vec<&'a str> {
    let schema = resolved(document, schema);
    let own = schema["properties"].as_object().into_iter().flatten();
    own.map(|(name, _)| name.as_str()).collect()
}

fn resolved<'a>(document: &'a Value, schema: &'a Value) -> &'a Value {
    match schema["$ref"].as_str() {
        Some(name) => document
            .pointer(name.trim_start_matches('#'))
            .expect("a schema"),
        None => schema,
    }
}

fn compare(document: &Value, schema: &Value, value: &Value, at: &str, found: &mut Vec<String>) {
    let schema = resolved(document, schema);
    let fits = match schema["type"].as_str() {
        _ if value.is_null() => schema["type"].is_null() || schema["nullable"] == true,
        Some("object") => value.is_object(),
        Some("array") => value.is_array(),
        Some("string") => value.is_string(),
        Some("integer") => value.is_u64() || value.is_i64(),
        Some("boolean") => value.is_boolean(),
        _ => true,
    };
    let listed = schema["enum"].as_array();
    if !fits || listed.is_some_and(|listed| !listed.contains(value)) {
        found.push(format!("{at} = {value}"));
        return;
    }
    for item in value.as_array().into_iter().flatten() {
        compare(document, &schema["items"], item, &format!("{at}[]"), found);
    }
    let (Some(described), Some(members)) = (schema["properties"].as_object(), value.as_object())
    else {
        return;
    };
    for (name, member) in members {
        let at = format!("{at}.{name}");
        match described.get(name) {
            Some(schema) => compare(document, schema, member, &at, found),
            None => found.push(at),
        }
    }
    for name in schema["required"].as_array().into_iter().flatten() {
        if !members.contains_key(name.as_str().expect("a name")) {
            found.push(format!("{at} without {name}"));
        }
    }
}
