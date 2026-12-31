//! Find a later use of a Rust binding after an apparent consuming call.
//! This syntax check follows same-block statements and nested reads. Cargo
//! supplies type, ownership, and control-flow checks for complete builds.

use camino::{Utf8Path, Utf8PathBuf};
use cc_cpg::NodeKind;
use cc_finding::{Confidence, Finding, Location, Position, Remediation, Severity};
use cc_frontend::lift_helpers::syntax_list_entries;
use cc_frontend::query::{nodes_of_kind, string_prop};
use cc_frontend::LanguageFrontend;
use cc_frontend_rust::RustFrontend;
use cc_rules::{Rule, RuleContext};
use tree_sitter::Node;

use crate::helpers::{
    build_finding, is_test_file_path, looks_like_rule_pack_source, BugFindingBlueprint,
};

/// Detect a local binding used again after an apparent move.
#[derive(Debug, Default, Clone, Copy)]
pub struct UseAfterMoveRule;

const SEARCH_WINDOW_LINES: usize = 200;
const MAX_SCOPE_DEPTH: usize = 64;

impl Rule for UseAfterMoveRule {
    fn rule_id(&self) -> &'static str {
        "cc.bug.use_after_move"
    }

    fn category(&self) -> cc_finding::Category {
        cc_finding::Category::Bug
    }

    fn default_severity(&self) -> Severity {
        Severity::Required
    }

    fn default_confidence(&self) -> Confidence {
        Confidence::new(0.85)
    }

    fn description(&self) -> &'static str {
        "value used after a known consuming call"
    }

    fn run(&self, ctx: &RuleContext<'_>) -> Vec<Finding> {
        let mut out = Vec::new();
        for file in nodes_of_kind(ctx.batch, NodeKind::File) {
            let Some(path) = string_prop(ctx.batch, file.id, "path").map(Utf8Path::new) else {
                continue;
            };
            if path.extension() != Some("rs")
                || is_test_file_path(path)
                || looks_like_rule_pack_source(path)
            {
                continue;
            }
            let Ok(source) = std::str::from_utf8(ctx.source.get(path)) else {
                continue;
            };
            let Ok(tree) = RustFrontend::new().parse(source) else {
                continue;
            };
            out.extend(scan_blocks(path, source, tree.root_node()));
        }
        out
    }
}

fn scan_blocks(path: &Utf8Path, source: &str, root: Node<'_>) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if node.kind() == "block" {
            out.extend(scan_block(path, source, node));
        }
        pending.extend(syntax_list_entries(node).rev());
    }
    out
}

fn scan_block(path: &Utf8Path, source: &str, block: Node<'_>) -> Vec<Finding> {
    let statements: Vec<_> = syntax_list_entries(block).collect();
    let mut out = Vec::new();
    for (index, &statement) in statements.iter().enumerate() {
        let Some(call) = statement_value(statement) else {
            continue;
        };
        let Some(binding) = consumed_binding(call, source) else {
            continue;
        };
        let name = &source[binding.byte_range()];
        let reuse = find_reuse(
            statements[index + 1..].iter().copied(),
            call.end_position().row + SEARCH_WINDOW_LINES,
            source,
            name,
            0,
        );
        if let Some(reuse) = reuse {
            out.push(emit(path.to_path_buf(), source, call, reuse, name));
        }
    }
    out
}

fn statement_value(statement: Node<'_>) -> Option<Node<'_>> {
    match statement.kind() {
        "expression_statement" => statement.named_child(0),
        "let_declaration" => statement.child_by_field_name("value"),
        _ => Some(statement),
    }
}

fn consumed_binding<'tree>(call: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    if call.kind() != "call_expression" {
        return None;
    }
    let callee = call.child_by_field_name("function")?;
    let args = call.child_by_field_name("arguments")?;
    let mut args = syntax_list_entries(args);
    let binding = match &source[callee.byte_range()] {
        "drop" | "std::mem::drop" | "core::mem::drop" | "consume" => args.next()?,
        _ if callee.kind() == "field_expression" => into_iter_receiver(callee, source)?,
        _ => return None,
    };
    (binding.kind() == "identifier" && args.next().is_none()).then_some(binding)
}

fn into_iter_receiver<'tree>(callee: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let method = callee.child_by_field_name("field")?;
    (&source[method.byte_range()] == "into_iter").then_some(())?;
    callee.child_by_field_name("value")
}

fn find_reuse<'tree>(
    statements: impl Iterator<Item = Node<'tree>>,
    last_row: usize,
    source: &str,
    name: &str,
    depth: usize,
) -> Option<Node<'tree>> {
    for statement in statements {
        if statement.start_position().row > last_row {
            break;
        }
        let (read, rebind) = read_and_rebind(statement, source, name);
        if let Some(usage) =
            read.and_then(|node| find_identifier(node, source, name, depth, last_row))
        {
            return Some(usage);
        }
        if rebind
            || read.is_some_and(|node| {
                matches!(
                    node.kind(),
                    "return_expression" | "break_expression" | "continue_expression"
                )
            })
        {
            break;
        }
    }
    None
}

fn read_and_rebind<'tree>(
    statement: Node<'tree>,
    source: &str,
    name: &str,
) -> (Option<Node<'tree>>, bool) {
    let read = statement_value(statement);
    if statement.kind() == "let_declaration" {
        let pattern = statement.child_by_field_name("pattern");
        if pattern.is_some_and(|pattern| pattern.kind() == "_")
            && read.is_some_and(|value| value.kind() == "identifier")
        {
            return (None, false);
        }
        let rebind = pattern
            .and_then(|pattern| find_identifier(pattern, source, name, MAX_SCOPE_DEPTH, usize::MAX))
            .is_some();
        return (read, rebind);
    }
    if let Some(assign) = read.filter(|expr| expr.kind() == "assignment_expression") {
        let target = assign.child_by_field_name("left");
        if target.is_some_and(|id| id.kind() == "identifier" && &source[id.byte_range()] == name) {
            return (assign.child_by_field_name("right"), true);
        }
    }
    (read, false)
}

fn find_identifier<'tree>(
    node: Node<'tree>,
    source: &str,
    name: &str,
    depth: usize,
    last_row: usize,
) -> Option<Node<'tree>> {
    let mut pending = vec![node];
    while let Some(child) = pending.pop() {
        match child.kind() {
            "identifier" if &source[child.byte_range()] == name => return Some(child),
            "block" => {
                if let Some(found) = nested_reuse(child, source, name, depth, last_row) {
                    return Some(found);
                }
            }
            "closure_expression" | "function_item" | "scoped_identifier" | "match_arm" => (),
            "for_expression" | "let_condition" => {
                pending.extend(child.child_by_field_name("value"))
            }
            "if_expression" | "while_expression" => pending.extend(branch_children(child)),
            _ => pending.extend(syntax_list_entries(child).rev()),
        }
    }
    None
}

fn nested_reuse<'tree>(
    block: Node<'tree>,
    source: &str,
    name: &str,
    depth: usize,
    last_row: usize,
) -> Option<Node<'tree>> {
    if depth >= MAX_SCOPE_DEPTH {
        return None;
    }
    find_reuse(
        syntax_list_entries(block),
        last_row,
        source,
        name,
        depth + 1,
    )
}

fn branch_children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let binds = node
        .child_by_field_name("condition")
        .is_some_and(|cond| matches!(cond.kind(), "let_condition" | "let_chain"));
    syntax_list_entries(node)
        .rev()
        .filter(move |child| !binds || child.kind() != "block")
}

fn emit(path: Utf8PathBuf, source: &str, call: Node<'_>, reuse: Node<'_>, name: &str) -> Finding {
    let moved = call.start_position();
    let end = call.end_position();
    let move_line = moved.row + 1;
    let reuse_line = reuse.start_position().row + 1;
    let location = Location {
        file: path,
        start: Position::new(
            move_line as u32,
            moved.column as u32 + 1,
            call.start_byte() as u32,
        ),
        end: Position::new(
            end.row as u32 + 1,
            end.column as u32 + 1,
            call.end_byte() as u32,
        ),
        node_id: None,
        function_qualified_name: None,
    };
    let snippet = source[call.byte_range()].chars().take(180).collect();
    build_finding(BugFindingBlueprint {
        rule_id: "cc.bug.use_after_move",
        severity: Severity::Required,
        confidence: Confidence::new(0.85),
        location,
        headline: format!("`{name}` is used after a consuming call"),
        explanation: format!("Line {move_line} appears to consume `{name}`. Line {reuse_line} reads it again before reassignment."),
        remediation: Remediation::SuggestedRewrite(
            "Use the binding before the consuming call, pass a borrow where supported, or supply a new value before reusing it.".into(),
        ),
        snippet,
        weight: 4,
    })
}
