//! 最小的 JSON 输出：每个函数返回一段已经是合法 JSON 的字符串，由调用方拼装。
//! 只在查询路径上用，简单优先。

/// 带引号、已转义的字符串。
pub fn s(v: &str) -> String {
    let mut out = String::with_capacity(v.len() + 2);
    out.push('"');
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// 数值；NaN 与无穷写成 `null`。
pub fn num(v: f64) -> String {
    if v.is_finite() {
        format!("{}", v)
    } else {
        "null".to_string()
    }
}

pub fn int<T: std::fmt::Display>(v: T) -> String {
    format!("{}", v)
}

pub fn boolean(v: bool) -> String {
    if v { "true".to_string() } else { "false".to_string() }
}

/// `[a,b,c]`，各项已经是 JSON。
pub fn arr(items: &[String]) -> String {
    let mut out = String::with_capacity(2 + items.iter().map(|i| i.len() + 1).sum::<usize>());
    out.push('[');
    for (i, it) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(it);
    }
    out.push(']');
    out
}

/// `{"k":v,...}`，各值已经是 JSON。
pub fn obj(items: &[(&str, String)]) -> String {
    let mut out = String::with_capacity(2 + items.iter().map(|(k, v)| k.len() + v.len() + 4).sum::<usize>());
    out.push('{');
    for (i, (k, v)) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&s(k));
        out.push(':');
        out.push_str(v);
    }
    out.push('}');
    out
}

pub fn nums(v: &[f64]) -> String {
    let items: Vec<String> = v.iter().map(|x| num(*x)).collect();
    arr(&items)
}

pub fn ints<T: std::fmt::Display>(v: &[T]) -> String {
    let items: Vec<String> = v.iter().map(|x| format!("{}", x)).collect();
    arr(&items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping_and_shapes() {
        assert_eq!(s("a\"b\\c\n\u{1}"), "\"a\\\"b\\\\c\\n\\u0001\"");
        assert_eq!(num(1.5), "1.5");
        assert_eq!(num(f64::NAN), "null");
        assert_eq!(nums(&[1.0, f64::INFINITY]), "[1,null]");
        assert_eq!(ints(&[1u32, 2]), "[1,2]");
        assert_eq!(obj(&[("a", int(1)), ("b", s("x"))]), "{\"a\":1,\"b\":\"x\"}");
        assert_eq!(arr(&[]), "[]");
        assert_eq!(boolean(true), "true");
    }
}
