//! Helpers for extracting source-text-based properties (names, signatures,
//! literal kinds, type parameter lists) from a tree-sitter `Node`.
//!
//! Pure read-only helpers — none of these touch the [`cc_cpg::CpgWriteBatch`].

use tree_sitter::Node as TsNode;

/// Synthetic name surfaced for arrow functions when no binder can be
/// recovered (callback args, IIFE bodies, arrows nested in expressions).
/// Several rule-layer fixes skip this exact
/// string; do not change it without sweeping those callers.
pub(crate) const ARROW_PLACEHOLDER: &str = "<arrow>";

/// Synthetic name for non-arrow function-shaped nodes that lack a `name`
/// field (e.g. anonymous `function() {}` expressions).
const ANONYMOUS_PLACEHOLDER: &str = "<anonymous>";

/// Extract the text slice for `node` from `source_bytes`, falling back to
/// an empty string if the byte range is outside `source_bytes` (which
/// shouldn't happen for trees produced from the same source).
pub(crate) fn node_text<'a>(node: TsNode<'_>, source_bytes: &'a [u8]) -> &'a str {
    node.utf8_text(source_bytes).unwrap_or("")
}

/// Returns the literal `kind` we record on a [`cc_cpg::NodeKind::Literal`].
///
/// The mapping covers the tokens tree-sitter-typescript distinguishes:
/// `string`, `number`, `true` / `false`, `null`, `undefined`,
/// `template_string`, and `regex`.
pub(crate) fn literal_kind_for(node: TsNode<'_>) -> &'static str {
    match node.kind() {
        "string" => "str",
        "number" => "num",
        "true" | "false" => "bool",
        "null" => "null",
        "undefined" => "undefined",
        "template_string" => "template",
        "regex" => "regex",
        _ => "unknown",
    }
}

/// Extract the function name from a `function_declaration`,
/// `method_definition`, or `arrow_function`.
///
/// Arrow functions usually have no `name` field, so we walk one parent up
/// to recover the binder identifier from the four canonical assignment
/// shapes (see [`inferred_arrow_name`]). Truly anonymous arrows fall back
/// to [`ARROW_PLACEHOLDER`]; non-arrow nameless callables return
/// `String::new()` to preserve the "no name" sentinel callers already
/// branch on.
pub(crate) fn function_name(node: TsNode<'_>, source_bytes: &[u8]) -> String {
    if let Some(name) = resolved_name(node, source_bytes) {
        return name;
    }
    if node.kind() == "arrow_function" {
        return ARROW_PLACEHOLDER.to_owned();
    }
    String::new()
}

/// Build a one-line "signature" summary for a function (`name(p1, p2)`).
///
/// Used for diagnostics + score visualisations; not a replacement for the
/// real parameter nodes which carry typed defaults.
pub(crate) fn function_signature(node: TsNode<'_>, source_bytes: &[u8]) -> String {
    let name_text = function_display_name(node, source_bytes);
    if let Some(params) = node.child_by_field_name("parameters") {
        return format!("{name_text}{}", node_text(params, source_bytes));
    }
    let param = node
        .child_by_field_name("parameter")
        .map_or("", |p| node_text(p, source_bytes));
    format!("{name_text}({param})")
}

/// Return a human-readable name for a function-shaped node, defaulting to
/// [`ARROW_PLACEHOLDER`] for `arrow_function` and [`ANONYMOUS_PLACEHOLDER`]
/// for any other nameless function-shaped node.
fn function_display_name(node: TsNode<'_>, source_bytes: &[u8]) -> String {
    if let Some(name) = resolved_name(node, source_bytes) {
        return name;
    }
    if node.kind() == "arrow_function" {
        ARROW_PLACEHOLDER.to_owned()
    } else {
        ANONYMOUS_PLACEHOLDER.to_owned()
    }
}

/// Single source of truth for "what name does this callable expose?".
///
/// Order of resolution:
///   1. Explicit `name` field on the node (function/method declarations).
///   2. For arrow functions, infer the binder from the immediate parent
///      via [`inferred_arrow_name`].
///   3. `None` — caller decides on the placeholder.
fn resolved_name(node: TsNode<'_>, source_bytes: &[u8]) -> Option<String> {
    if let Some(n) = node.child_by_field_name("name") {
        return Some(node_text(n, source_bytes).to_owned());
    }
    if node.kind() == "arrow_function" {
        return inferred_arrow_name(node, source_bytes);
    }
    None
}

/// Recover a binder identifier for an anonymous `arrow_function` by
/// inspecting its immediate parent. Returns `None` when the arrow is
/// genuinely anonymous (callback args, IIFEs, arrows inside `return`
/// expressions, etc.) so callers can fall back to [`ARROW_PLACEHOLDER`].
///
/// Recognised parent shapes (tree-sitter-typescript field names):
///
/// | Parent kind                 | Source shape                        | Field used |
/// |-----------------------------|-------------------------------------|------------|
/// | `variable_declarator`       | `const foo = () => ...`             | `name`     |
/// | `pair`                      | `{ foo: () => ... }`                | `key`      |
/// | `field_definition`           | `class C { foo = () => ... }`       | `property` |
/// | `public_field_definition` /  | `class C { foo = () => ... }`       | `name`     |
/// | `property_signature`        |                                     |            |
/// | `assignment_expression`     | `obj.foo = () => ...`               | `left`     |
fn inferred_arrow_name(arrow: TsNode<'_>, source_bytes: &[u8]) -> Option<String> {
    let parent = arrow.parent()?;
    let (field, extract) = binder_field(parent.kind())?;
    extract(parent.child_by_field_name(field)?, source_bytes)
}

/// Reads the binder name out of one parent field.
type BinderExtractor = fn(TsNode<'_>, &[u8]) -> Option<String>;

/// The parent field holding an arrow's binder, and how to read it.
fn binder_field(parent_kind: &str) -> Option<(&'static str, BinderExtractor)> {
    match parent_kind {
        "variable_declarator" | "public_field_definition" | "property_signature" => {
            Some(("name", simple_identifier_text))
        }
        "pair" => Some(("key", object_key_text)),
        "field_definition" => Some(("property", simple_identifier_text)),
        "assignment_expression" => Some(("left", assignment_target_name)),
        _ => None,
    }
}

/// Return the text of `node` only when it is a bare identifier-shaped node.
/// Skips destructuring patterns and other non-identifier name positions.
fn simple_identifier_text(node: TsNode<'_>, source_bytes: &[u8]) -> Option<String> {
    if matches!(node.kind(), "identifier" | "property_identifier") {
        Some(node_text(node, source_bytes).to_owned())
    } else {
        None
    }
}

/// Return the text of an object-literal key as a plain identifier string.
/// Strips surrounding quotes from string keys; rejects computed (`[expr]`)
/// keys since their target is not a stable name.
fn object_key_text(key: TsNode<'_>, source_bytes: &[u8]) -> Option<String> {
    match key.kind() {
        "property_identifier" | "identifier" => Some(node_text(key, source_bytes).to_owned()),
        "string" => Some(strip_string_quotes(node_text(key, source_bytes)).to_owned()),
        _ => None,
    }
}

/// Recover the printable target name from the LHS of an assignment.
///
/// Bare identifiers (`foo = () => ...`) yield the identifier; member
/// access (`obj.foo = () => ...`) returns the trailing property name;
/// string-keyed subscripts (`obj['foo'] = () => ...`) return the unquoted
/// key. Other shapes (computed subscripts, destructuring, `this`) yield
/// `None` so the caller falls back to [`ARROW_PLACEHOLDER`].
fn assignment_target_name(left: TsNode<'_>, source_bytes: &[u8]) -> Option<String> {
    match left.kind() {
        "identifier" => Some(node_text(left, source_bytes).to_owned()),
        "member_expression" => {
            let prop = left.child_by_field_name("property")?;
            simple_identifier_text(prop, source_bytes)
        }
        "subscript_expression" => {
            let idx = left.child_by_field_name("index")?;
            if idx.kind() == "string" {
                Some(strip_string_quotes(node_text(idx, source_bytes)).to_owned())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Strip a single matching pair of `'`, `"`, or `` ` `` quote bytes from
/// the ends of `raw`. Returns `raw` unchanged when the input is not a
/// well-formed quoted token.
fn strip_string_quotes(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    if bytes.len() < 2 {
        return raw;
    }
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    let is_quote = matches!(first, b'\'' | b'"' | b'`');
    if is_quote && first == last {
        &raw[1..raw.len() - 1]
    } else {
        raw
    }
}

/// Truthy iff the function-shaped node carries the `async` modifier.
///
/// The `async` keyword surfaces as an unnamed child token whose text
/// matches `async` for both `function_declaration` and `arrow_function`;
/// `method_definition` exposes it the same way.
pub(crate) fn is_async_function(node: TsNode<'_>, source_bytes: &[u8]) -> bool {
    has_unnamed_token(node, source_bytes, "async")
}

/// Truthy iff the function-shaped node carries the `*` (generator) marker.
pub(crate) fn is_generator_function(node: TsNode<'_>, source_bytes: &[u8]) -> bool {
    has_unnamed_token(node, source_bytes, "*")
}

/// Truthy iff `node` has any unnamed child token whose source text is
/// exactly `target`. Modifier keywords (`async`) and one-shot syntactic
/// markers (`*` for generators) are surfaced as unnamed children by
/// tree-sitter; both `is_async_function` and `is_generator_function`
/// reduce to a single-token presence check, so we keep one canonical
/// implementation.
fn has_unnamed_token(node: TsNode<'_>, source_bytes: &[u8], target: &str) -> bool {
    let mut cursor = node.walk();
    for c in node.children(&mut cursor) {
        if !c.is_named() && node_text(c, source_bytes) == target {
            return true;
        }
    }
    false
}

/// Extract the list of generic type-parameter names from a
/// `type_parameters` node (the field is `type_parameters` on functions,
/// classes, and interfaces).
pub(crate) fn generic_type_param_names(node: TsNode<'_>, source_bytes: &[u8]) -> Vec<String> {
    let Some(params) = node.child_by_field_name("type_parameters") else {
        return Vec::new();
    };
    let mut cursor = params.walk();
    params
        .named_children(&mut cursor)
        .filter(|c| c.kind() == "type_parameter")
        .filter_map(|param| type_param_name(param, source_bytes))
        .collect()
}

/// Extract the displayed name of a single `type_parameter` node.
///
/// Prefers the explicit `name` field; falls back to the first named
/// child when the grammar version emits the identifier as a positional
/// child instead.
fn type_param_name(param: TsNode<'_>, source_bytes: &[u8]) -> Option<String> {
    let name_node = param
        .child_by_field_name("name")
        .or_else(|| param.named_child(0))?;
    Some(node_text(name_node, source_bytes).to_owned())
}

/// Heuristic React-component detector.
///
/// A function counts as a React component when:
///
/// 1. its declared name (or the binding identifier of an arrow) starts
///    with an uppercase ASCII letter, AND
/// 2. its body or expression contains a `jsx_element`,
///    `jsx_self_closing_element`, or `jsx_fragment`.
///
/// This is consistent with the React / TS lint rule `react/jsx-pascal-case`
/// and avoids false positives on `PascalCase` helpers that don't return JSX.
pub(crate) fn is_react_component(node: TsNode<'_>, name: &str) -> bool {
    if !starts_with_uppercase(name) {
        return false;
    }
    contains_jsx(node)
}

/// True if `name`'s first byte is an ASCII uppercase letter.
fn starts_with_uppercase(name: &str) -> bool {
    name.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
}

/// Recursively scan `node` for any JSX-flavoured tree-sitter kind. We bound
/// the walk by the `body` / `return_type` of `node` so we don't walk siblings.
fn contains_jsx(node: TsNode<'_>) -> bool {
    if is_jsx_kind(node.kind()) {
        return true;
    }
    let mut cursor = node.walk();
    for c in node.named_children(&mut cursor) {
        if contains_jsx(c) {
            return true;
        }
    }
    false
}

/// Tree-sitter-typescript node kinds that mean "this is JSX".
fn is_jsx_kind(kind: &str) -> bool {
    matches!(
        kind,
        "jsx_element"
            | "jsx_self_closing_element"
            | "jsx_fragment"
            | "jsx_opening_element"
            | "jsx_expression"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_with_uppercase_only_ascii() {
        assert!(starts_with_uppercase("Foo"));
        assert!(!starts_with_uppercase("foo"));
        assert!(!starts_with_uppercase(""));
        // Non-ASCII PascalCase doesn't count — React rule is ASCII-only.
        assert!(!starts_with_uppercase("É"));
    }

    #[test]
    fn jsx_kind_recognised() {
        assert!(is_jsx_kind("jsx_element"));
        assert!(is_jsx_kind("jsx_self_closing_element"));
        assert!(!is_jsx_kind("call_expression"));
    }

    #[test]
    fn strip_string_quotes_handles_canonical_forms() {
        assert_eq!(strip_string_quotes("'foo'"), "foo");
        assert_eq!(strip_string_quotes("\"bar\""), "bar");
        assert_eq!(strip_string_quotes("`baz`"), "baz");
    }

    #[test]
    fn strip_string_quotes_passthrough_on_unmatched() {
        // Mismatched + unquoted inputs are returned unchanged so callers
        // get a stable identifier even when tree-sitter hands us an
        // unexpected shape.
        assert_eq!(strip_string_quotes("'foo\""), "'foo\"");
        assert_eq!(strip_string_quotes("foo"), "foo");
        assert_eq!(strip_string_quotes(""), "");
        assert_eq!(strip_string_quotes("'"), "'");
    }
}
