//! `cc.bug.fn_call_in_default_arg` — Python `def f(x=time.time())` /
//! `def f(x=os.getcwd())`. Non-literal default args are evaluated once
//! at function-definition time, freezing whatever the call returned at
//! import time and silently using that frozen value across every call.
//!
//! Inspect parameter default expressions as Python syntax, including
//! defaults that span lines. FastAPI and dataclass factories may be
//! intentionally evaluated at definition time.

use camino::Utf8Path;
use cc_finding::{Confidence, Finding, Remediation, Severity};
use cc_frontend_python::syntax::{children, text, Imports};
use cc_rules::{Rule, RuleContext};
use tree_sitter::Node;

use crate::helpers::{
    build_finding, is_test_file_path, looks_like_rule_pack_source, BugFindingBlueprint,
};
use crate::python_calls::{ancestors, field, location, scan_nodes};

/// Family-3 probe `cc.bug.fn_call_in_default_arg`.
#[derive(Debug, Default, Clone, Copy)]
pub struct FnCallInDefaultArgRule;

const FRAMEWORK_FACTORIES: &[&str] = &[
    "field",
    "depends",
    "query",
    "body",
    "header",
    "cookie",
    "path",
    "file",
    "form",
    "security",
    "websocket",
];

impl Rule for FnCallInDefaultArgRule {
    fn rule_id(&self) -> &'static str {
        "cc.bug.fn_call_in_default_arg"
    }
    fn category(&self) -> cc_finding::Category {
        cc_finding::Category::Bug
    }
    fn default_severity(&self) -> Severity {
        Severity::Required
    }
    fn default_confidence(&self) -> Confidence {
        Confidence::new(0.9)
    }
    fn description(&self) -> &'static str {
        "Python function parameter with a function-call default value"
    }
    fn run(&self, ctx: &RuleContext<'_>) -> Vec<Finding> {
        scan_nodes(
            ctx,
            |path, _| !is_test_file_path(path) && !looks_like_rule_pack_source(path),
            |node| matches!(node.kind(), "default_parameter" | "typed_default_parameter"),
            check_default,
        )
    }
}

fn check_default(
    path: &Utf8Path,
    source: &str,
    imports: &Imports<'_>,
    parameter: Node<'_>,
) -> Option<Finding> {
    let value = field(parameter, "value")?;
    let (call, callee) = calls_during_definition(value).find_map(|call| {
        let callee = field(call, "function")?;
        (!is_allowed(call, callee, source, imports)).then_some((call, callee))
    })?;
    Some(emit(path, source, parameter, call, text(callee, source)))
}

fn signature_owner(parameter: Node<'_>, source: &str) -> Option<String> {
    let mut owners: Vec<_> = ancestors(parameter)
        .filter_map(|node| match node.kind() {
            "function_definition" | "class_definition" => {
                field(node, "name").map(|name| text(name, source))
            }
            "lambda" => Some("<lambda>"),
            _ => None,
        })
        .collect();
    owners.reverse();
    (!owners.is_empty()).then(|| owners.join("."))
}

fn calls_during_definition(value: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let mut pending = vec![value];
    std::iter::from_fn(move || {
        while let Some(node) = pending.pop() {
            pending.extend(eager_children(node).into_iter().rev());
            if node.kind() == "call" {
                return Some(node);
            }
        }
        None
    })
}

fn eager_children(node: Node<'_>) -> Vec<Node<'_>> {
    match node.kind() {
        // Any defaults on the lambda's own parameters are scanned separately.
        "lambda" => Vec::new(),
        // Python evaluates only the first iterable as it creates a generator.
        "generator_expression" => children(node)
            .find(|child| child.kind() == "for_in_clause")
            .and_then(|clause| field(clause, "right"))
            .into_iter()
            .collect(),
        _ => children(node).collect(),
    }
}

fn is_allowed(call: Node<'_>, callee: Node<'_>, source: &str, imports: &Imports<'_>) -> bool {
    if let Some(qualified) = imports.qualified_name(callee) {
        return qualified.rsplit_once('.').is_some_and(|(module, name)| {
            matches!(
                module.split('.').next(),
                Some("fastapi" | "dataclasses" | "pydantic")
            ) && FRAMEWORK_FACTORIES.contains(&name.to_ascii_lowercase().as_str())
        });
    }
    if callee.kind() != "identifier" || imports.has_binding(callee) {
        return false;
    }
    let name = text(callee, source);
    FRAMEWORK_FACTORIES.contains(&name.to_ascii_lowercase().as_str())
        || (name == "frozenset"
            && field(call, "arguments").is_some_and(|args| children(args).next().is_none()))
}

fn emit(
    path: &Utf8Path,
    source: &str,
    parameter: Node<'_>,
    call: Node<'_>,
    callee: &str,
) -> Finding {
    let snippet: String = text(parameter, source).chars().take(180).collect();
    let mut location = location(path, call);
    location.function_qualified_name = signature_owner(parameter, source);
    build_finding(BugFindingBlueprint {
        rule_id: "cc.bug.fn_call_in_default_arg",
        severity: Severity::Required,
        confidence: Confidence::new(0.9),
        location,
        headline: format!("default value `{callee}(...)` evaluated once at def-time"),
        explanation: format!(
            "Python evaluates default arguments exactly once, when the \
             `def` runs — not on every call. `{callee}(...)` therefore \
             freezes whatever value the call returned at import time \
             and quietly reuses it forever. Time-sensitive callees \
             (`time.time()`, `datetime.now()`, `uuid.uuid4()`, `os.getcwd()`) \
             produce stale data; mutable returns leak state across calls."
        ),
        remediation: Remediation::SuggestedRewrite(format!(
            "Default the parameter to `None` and call inside the body: \
             `def f(x: T | None = None): x = {callee}(...) if x is None \
             else x`. The call now runs per invocation."
        )),
        snippet,
        weight: 3,
    })
}
