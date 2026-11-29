// WHY: one total predicate evaluator gives arguments, results, events and state identical semantics.
use crate::schema::{Op, Predicate};
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{cmp::Ordering, collections::BTreeMap};
#[derive(Debug, Clone, Default)]
pub struct Bindings {
    values: BTreeMap<String, Value>,
    trace_key: Option<Vec<u8>>,
}
impl Bindings {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn with_trace_key(hex: Option<&str>) -> Self {
        Self {
            values: BTreeMap::new(),
            trace_key: hex.and_then(decode_hex),
        }
    }
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.values.get(key)
    }
    pub fn insert(&mut self, key: String, value: Value) {
        self.values.insert(key, value);
    }
}
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || s.is_empty() {
        return None;
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|c| {
            let h = (c[0] as char).to_digit(16)?;
            let l = (c[1] as char).to_digit(16)?;
            Some((h * 16 + l) as u8)
        })
        .collect()
}
fn canonical(v: &Value) -> String {
    match v {
        Value::Number(n) => {
            let text = n.to_string();
            let (base, exp) = text
                .split_once(['e', 'E'])
                .map_or((text.as_str(), 0), |(b, e)| (b, e.parse::<i32>().unwrap()));
            let sign = if base.starts_with('-') { "-" } else { "" };
            let base = base.trim_start_matches('-');
            let fraction = base.split_once('.').map_or(0, |(_, f)| f.len() as i32);
            let mut digits = base.replace('.', "").trim_start_matches('0').to_owned();
            let mut scale = exp - fraction;
            if digits.is_empty() {
                return "0".into();
            }
            while digits.ends_with('0') {
                digits.pop();
                scale += 1;
            }
            if scale >= 0 {
                format!("{sign}{digits}{}", "0".repeat(scale as usize))
            } else {
                let point = digits.len() as i32 + scale;
                if point > 0 {
                    format!(
                        "{sign}{}.{}",
                        &digits[..point as usize],
                        &digits[point as usize..]
                    )
                } else {
                    format!("{sign}0.{}{digits}", "0".repeat((-point) as usize))
                }
            }
        }
        Value::Array(a) => format!(
            "[{}]",
            a.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        Value::Object(o) => format!(
            "{{{}}}",
            o.iter()
                .map(|(k, v)| format!("{}:{}", serde_json::to_string(k).unwrap(), canonical(v)))
                .collect::<Vec<_>>()
                .join(",")
        ),
        _ => serde_json::to_string(v).unwrap(),
    }
}
pub fn stored_hash(value: &Value, key: &[u8]) -> String {
    let key = if key.len() > 64 {
        Sha256::digest(key).to_vec()
    } else {
        key.to_vec()
    };
    let mut inner = [0x36; 64];
    let mut outer = [0x5c; 64];
    for (n, b) in key.iter().enumerate() {
        inner[n] ^= b;
        outer[n] ^= b;
    }
    let mut hash = Sha256::new();
    hash.update(inner);
    hash.update(canonical(value));
    let inner = hash.finalize();
    let mut hash = Sha256::new();
    hash.update(outer);
    hash.update(inner);
    format!("h:{:x}", hash.finalize())
}
fn stored_equal(a: &Value, b: &Value, key: Option<&[u8]>) -> bool {
    fn hashed(v: &Value) -> bool {
        v.as_str().is_some_and(|s| {
            s.len() == 66 && s.starts_with("h:") && s[2..].bytes().all(|c| c.is_ascii_hexdigit())
        })
    }
    match (hashed(a), hashed(b), key) {
        (true, false, Some(key)) => a.as_str() == Some(stored_hash(b, key).as_str()),
        (false, true, Some(key)) => b.as_str() == Some(stored_hash(a, key).as_str()),
        _ => equal(a, b),
    }
}

pub fn valid_path(path: &str) -> bool {
    Regex::new(r"^[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*|\[[0-9]+\])*$")
        .unwrap()
        .is_match(path)
}
pub fn resolve<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut value = root;
    let mut rest = path;
    while !rest.is_empty() {
        if rest.starts_with('[') {
            let end = rest.find(']')?;
            value = value.as_array()?.get(rest[1..end].parse::<usize>().ok()?)?;
            rest = &rest[end + 1..];
        } else {
            let end = rest.find(['.', '[']).unwrap_or(rest.len());
            value = value.as_object()?.get(&rest[..end])?;
            rest = &rest[end..];
        }
        rest = rest.strip_prefix('.').unwrap_or(rest);
    }
    Some(value)
}
pub fn equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Number(a), Value::Number(b)) => number_cmp(a, b) == Ordering::Equal,
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| equal(a, b))
        }
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len() && a.iter().all(|(k, v)| b.get(k).is_some_and(|b| equal(v, b)))
        }
        _ => a == b,
    }
}
pub fn evaluate(p: &Predicate, root: &Value, bindings: &Bindings) -> bool {
    let actual = resolve(root, &p.path);
    let expected = p
        .reference
        .as_ref()
        .and_then(|r| bindings.get(r))
        .or(p.value.as_ref());
    if let (Some(a), Some(b)) = (actual, expected) {
        if matches!(p.op, Op::Eq | Op::Ne) {
            let eq = stored_equal(a, b, bindings.trace_key.as_deref());
            return if p.op == Op::Eq {
                eq
            } else {
                (same_type(a, b)
                    || bindings.trace_key.is_some()
                        && (a.as_str().is_some_and(|s| s.starts_with("h:"))
                            || b.as_str().is_some_and(|s| s.starts_with("h:"))))
                    && !eq
            };
        }
        if matches!(p.op, Op::In | Op::NotIn) && bindings.trace_key.is_some() {
            return b.as_array().is_some_and(|values| {
                let found = values
                    .iter()
                    .any(|b| stored_equal(a, b, bindings.trace_key.as_deref()));
                if p.op == Op::In {
                    found
                } else {
                    values.iter().any(|b| {
                        same_type(a, b)
                            || a.as_str()
                                .is_some_and(|s| s.len() == 66 && s.starts_with("h:"))
                    }) && !found
                }
            });
        }
    }
    evaluate_value(p.op, actual, expected)
}
pub fn evaluate_value(op: Op, actual: Option<&Value>, expected: Option<&Value>) -> bool {
    let Some(expected) = expected else {
        return false;
    };
    if op == Op::Exists {
        return expected.as_bool().is_some_and(|v| v == actual.is_some());
    }
    let Some(actual) = actual else {
        return false;
    };
    match op {
        Op::Eq => equal(actual, expected),
        Op::Ne => same_type(actual, expected) && !equal(actual, expected),
        Op::In | Op::NotIn => expected.as_array().is_some_and(|v| {
            let contains = v.iter().any(|v| equal(actual, v));
            if op == Op::In {
                contains
            } else {
                v.iter().any(|v| same_type(actual, v)) && !contains
            }
        }),
        Op::Contains => match actual {
            Value::String(s) => expected.as_str().is_some_and(|e| s.contains(e)),
            Value::Array(a) => a.iter().any(|v| equal(v, expected)),
            _ => false,
        },
        Op::Matches => actual
            .as_str()
            .zip(expected.as_str())
            .is_some_and(|(a, e)| Regex::new(e).is_ok_and(|r| r.is_match(a))),
        Op::Type => expected.as_str().is_some_and(|e| {
            e == match actual {
                Value::Null => "null",
                Value::Bool(_) => "boolean",
                Value::Number(_) => "number",
                Value::String(_) => "string",
                Value::Array(_) => "array",
                Value::Object(_) => "object",
            }
        }),
        Op::Gt | Op::Gte | Op::Lt | Op::Lte => actual
            .as_number()
            .zip(expected.as_number())
            .is_some_and(|(a, b)| {
                let order = number_cmp(a, b);
                match op {
                    Op::Gt => order.is_gt(),
                    Op::Gte => order.is_ge(),
                    Op::Lt => order.is_lt(),
                    Op::Lte => order.is_le(),
                    _ => false,
                }
            }),
        Op::Exists => unreachable!(),
    }
}
pub fn all(predicates: &[Predicate], root: &Value, bindings: &Bindings) -> bool {
    predicates.iter().all(|p| evaluate(p, root, bindings))
}

fn same_type(a: &Value, b: &Value) -> bool {
    std::mem::discriminant(a) == std::mem::discriminant(b)
}
// Compare decimal representations without losing integer precision through an f64 conversion.
fn number_cmp(a: &serde_json::Number, b: &serde_json::Number) -> Ordering {
    fn decimal(n: &serde_json::Number) -> (bool, String, i32) {
        let s = n.to_string();
        let negative = s.starts_with('-');
        let s = s.trim_start_matches('-');
        let (base, exp) = s
            .split_once(['e', 'E'])
            .map_or((s, 0), |(b, e)| (b, e.parse::<i32>().unwrap()));
        let fractional = base
            .split_once('.')
            .map_or(0, |(_, fraction)| fraction.len() as i32);
        let mut digits = base.replace('.', "").trim_start_matches('0').to_owned();
        let mut scale = exp - fractional;
        while digits.ends_with('0') {
            digits.pop();
            scale += 1;
        }
        if digits.is_empty() {
            return (false, "0".into(), 0);
        }
        (negative, digits, scale)
    }
    let (an, mut a, ae) = decimal(a);
    let (bn, mut b, be) = decimal(b);
    if an != bn {
        return if an {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    let order = if a == "0" || b == "0" {
        if a == b {
            Ordering::Equal
        } else if a == "0" {
            Ordering::Less
        } else {
            Ordering::Greater
        }
    } else {
        let magnitude = (a.len() as i32 + ae).cmp(&(b.len() as i32 + be));
        if magnitude != Ordering::Equal {
            magnitude
        } else {
            let len = a.len().max(b.len());
            a.extend(std::iter::repeat_n('0', len - a.len()));
            b.extend(std::iter::repeat_n('0', len - b.len()));
            a.cmp(&b)
        }
    };
    if an { order.reverse() } else { order }
}
