// SPDX-License-Identifier: Apache-2.0
//! Resource budgets are enforced before parsing or running pairing operations.
use crate::{Result, INPUT, LIMIT};
use rabe::utils::policy::pest::{parse, PolicyLanguage, PolicyValue};

pub const MAX_KEY_JSON: usize = 1024 * 1024;
pub const MAX_PUBLIC_JSON: usize = 64 * 1024;
pub const MAX_CIPHERTEXT_JSON: usize = 8 * 1024 * 1024;
pub const MAX_MESSAGE: usize = 1024 * 1024;
pub const MAX_POLICY: usize = 16 * 1024;
pub const MAX_ATTRIBUTES: usize = 128;
pub const MAX_ATTRIBUTE_BYTES: usize = 256;
pub const MAX_POLICY_DEPTH: usize = 32;

pub fn budget(len: usize, max: usize) -> Result<()> {
    if len > max {
        Err((LIMIT, "AC17 resource limit exceeded"))
    } else {
        Ok(())
    }
}
pub fn attributes(text: &str) -> Result<Vec<&str>> {
    budget(text.len(), MAX_ATTRIBUTES * (MAX_ATTRIBUTE_BYTES + 1))?;
    let mut attrs = Vec::new();
    for attr in text.split_whitespace() {
        budget(attrs.len() + 1, MAX_ATTRIBUTES)?;
        budget(attr.len(), MAX_ATTRIBUTE_BYTES)?;
        attrs.push(attr);
    }
    if attrs.is_empty() {
        return Err((INPUT, "empty attribute list"));
    }
    Ok(attrs)
}
pub fn policy(text: &str, language: PolicyLanguage) -> Result<()> {
    budget(text.len(), MAX_POLICY)?;
    // Bound syntax nesting and tokens before invoking the recursive pest parser.
    let (mut depth, mut tokens, mut quote, mut escaped, mut in_word) =
        (0usize, 0usize, None, false, false);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        if c == '/' && chars.peek() == Some(&'*') {
            chars.next();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    closed = true;
                    break;
                }
            }
            if !closed {
                return Err((INPUT, "unterminated policy comment"));
            }
            in_word = false;
            continue;
        }
        if c == '"' || c == '\'' {
            quote = Some(c);
            tokens += 1;
            in_word = false;
        } else if matches!(c, '(' | '[' | '{') {
            depth += 1;
            tokens += 1;
            in_word = false;
        } else if matches!(c, ')' | ']' | '}') {
            depth = depth.saturating_sub(1);
            in_word = false;
        } else if c.is_alphanumeric() || c == '_' {
            if !in_word {
                tokens += 1;
            }
            in_word = true;
        } else {
            in_word = false;
        }
        budget(depth, MAX_POLICY_DEPTH)?;
        budget(tokens, MAX_ATTRIBUTES * 8)?;
    }
    if quote.is_some() {
        return Err((INPUT, "unterminated policy string"));
    }
    let tree = parse(text, language).map_err(|_| (INPUT, "invalid AC17 policy"))?;
    let (mut pending, mut leaves) = (vec![(&tree, 0usize)], 0usize);
    while let Some((node, depth)) = pending.pop() {
        budget(depth, MAX_POLICY_DEPTH)?;
        match node {
            PolicyValue::Object((_, child)) => pending.push((child, depth + 1)),
            PolicyValue::Array(children) => {
                if children.is_empty() {
                    return Err((INPUT, "empty policy operator"));
                }
                budget(children.len(), MAX_ATTRIBUTES)?;
                pending.extend(children.iter().map(|child| (child, depth + 1)));
            }
            PolicyValue::String((name, _)) => {
                leaves += 1;
                budget(leaves, MAX_ATTRIBUTES)?;
                budget(name.len(), MAX_ATTRIBUTE_BYTES)?;
            }
        }
    }
    if leaves == 0 {
        return Err((INPUT, "empty AC17 policy"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_budget_boundary_and_comments_rejects_empty_operators() {
        let policy_text = vec!["\"a\""; MAX_ATTRIBUTES].join(" and ");
        assert!(policy(&policy_text, PolicyLanguage::HumanPolicy).is_ok());
        assert!(policy(
            "/* unmatched quote \" and ((( in comment */ \"a\"",
            PolicyLanguage::HumanPolicy
        )
        .is_ok());
        assert!(policy(
            r#"{"name":"and","children":[]}"#,
            PolicyLanguage::JsonPolicy
        )
        .is_err());
        assert!(attributes(&vec!["a"; MAX_ATTRIBUTES].join(" ")).is_ok());
        assert!(attributes(&"a".repeat(MAX_ATTRIBUTE_BYTES + 1)).is_err());
    }
}
