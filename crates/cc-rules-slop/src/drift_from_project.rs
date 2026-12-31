//! Flag identifiers that depart from the dominant naming style in their file.

use std::collections::{HashMap, HashSet};

use camino::Utf8Path;
use cc_cpg::{EdgeKind, Node, NodeId, NodeKind, Value};
use cc_finding::{Category, Confidence, Finding, Remediation, Severity};
use cc_fingerprint::NamingDistribution;
use cc_frontend::LanguageFrontend;
use cc_frontend_python::syntax::{children, preorder, text, Imports};
use cc_frontend_python::PythonFrontend;
use cc_rules::{Rule, RuleContext};

use crate::helpers::{build_finding, is_test_file_path, location_from_node, SlopFindingBlueprint};

/// Family-1 rule R-SLOP-DRIFT.
#[derive(Debug, Default, Clone, Copy)]
pub struct DriftFromProjectRule;

impl Rule for DriftFromProjectRule {
    fn rule_id(&self) -> &'static str {
        "cc.slop.drift_from_project"
    }
    fn category(&self) -> Category {
        Category::Slop
    }
    fn default_severity(&self) -> Severity {
        Severity::Required
    }
    fn default_confidence(&self) -> Confidence {
        Confidence::new(0.9)
    }
    fn description(&self) -> &'static str {
        "identifier naming style drifts from the rest of the file"
    }
    fn run(&self, ctx: &RuleContext<'_>) -> Vec<Finding> {
        let parents: HashMap<_, _> = ctx
            .batch
            .edges()
            .iter()
            .filter(|edge| edge.kind == EdgeKind::AST_PARENT)
            .map(|edge| (edge.from, edge.to))
            .collect();
        let mut files: HashMap<_, _> = ctx
            .batch
            .nodes()
            .iter()
            .filter(|node| node.kind == NodeKind::File)
            .filter_map(|node| Some((node.id, FileNaming::new(ctx, node)?)))
            .collect();
        let mut candidates = Vec::new();
        for node in ctx.batch.nodes() {
            // Cross-file call linking adds shadow declarations to the caller's batch.
            // Their names must never contribute to the caller's style.
            if node.prop("cross_file_shadow_kind").is_some() {
                continue;
            }
            if !matches!(
                node.kind,
                NodeKind::Function | NodeKind::Method | NodeKind::Class | NodeKind::Variable
            ) {
                continue;
            }
            let Some(Value::String(name)) = node.prop("name") else {
                continue;
            };
            let Some(file_id) = enclosing_file(node.id, &parents, &files) else {
                continue;
            };
            let file = files.get_mut(&file_id).expect("enclosing file was indexed");
            if node.kind == NodeKind::Method
                && matches!(node.prop("range"),
                Some(Value::Range(span)) if file.protocol_methods.contains(&(span.start.offset as usize)))
            {
                continue;
            }
            file.naming.record(node.kind, name);
            candidates.push((node, name, file_id));
        }
        candidates
            .into_iter()
            .filter_map(|(node, name, file_id)| check_outlier(ctx, &files[&file_id], node, name))
            .collect()
    }
}

struct FileNaming<'a> {
    path: &'a Utf8Path,
    language: &'a str,
    naming: NamingDistribution,
    protocol_methods: HashSet<usize>,
}

impl<'a> FileNaming<'a> {
    fn new(ctx: &RuleContext<'_>, node: &'a Node) -> Option<Self> {
        let (Some(Value::String(path)), Some(Value::String(language))) =
            (node.prop("path"), node.prop("language"))
        else {
            return None;
        };
        let path = Utf8Path::new(path);
        if is_test_file_path(path) {
            return None;
        }
        let protocol_methods = if language == "python" {
            std::str::from_utf8(ctx.source.get(path))
                .map_or_else(|_| HashSet::new(), python_protocol_methods)
        } else {
            HashSet::new()
        };
        Some(Self {
            path,
            language,
            naming: NamingDistribution::new(),
            protocol_methods,
        })
    }
}

fn enclosing_file(
    mut id: NodeId,
    parents: &HashMap<NodeId, NodeId>,
    files: &HashMap<NodeId, FileNaming<'_>>,
) -> Option<NodeId> {
    for _ in 0..256 {
        id = *parents.get(&id)?;
        if files.contains_key(&id) {
            return Some(id);
        }
    }
    None
}

fn python_protocol_methods(source: &str) -> HashSet<usize> {
    if !source.contains("visit_") && !source.contains("xml.sax") {
        return HashSet::new();
    }
    let Ok(tree) = PythonFrontend::new().parse(source) else {
        return HashSet::new();
    };
    let root = tree.root_node();
    let imports = Imports::new(root, source);
    let mut methods = HashSet::new();
    for class in preorder(root).filter(|node| node.kind() == "class_definition") {
        let (Some(bases), Some(body)) = (
            class.child_by_field_name("superclasses"),
            class.child_by_field_name("body"),
        ) else {
            continue;
        };
        let bases: Vec<_> = children(bases)
            .filter_map(|base| imports.qualified_name(base))
            .collect();
        for method in children(body) {
            let method = method.child_by_field_name("definition").unwrap_or(method);
            if method.kind() != "function_definition" {
                continue;
            }
            let Some(name) = method.child_by_field_name("name") else {
                continue;
            };
            if bases
                .iter()
                .any(|base| stdlib_dispatches_on(base, text(name, source)))
            {
                methods.insert(method.start_byte());
            }
        }
    }
    methods
}

fn stdlib_dispatches_on(base: &str, name: &str) -> bool {
    match base {
        "ast.NodeVisitor" | "ast.NodeTransformer" => name
            .strip_prefix("visit_")
            .is_some_and(|suffix| !suffix.is_empty()),
        "xml.sax.handler.ContentHandler" => matches!(
            name,
            "setDocumentLocator"
                | "startDocument"
                | "endDocument"
                | "startPrefixMapping"
                | "endPrefixMapping"
                | "startElement"
                | "endElement"
                | "startElementNS"
                | "endElementNS"
                | "characters"
                | "ignorableWhitespace"
                | "processingInstruction"
                | "skippedEntity"
        ),
        "xml.sax.handler.ErrorHandler" => matches!(name, "error" | "fatalError" | "warning"),
        "xml.sax.handler.DTDHandler" => matches!(name, "notationDecl" | "unparsedEntityDecl"),
        "xml.sax.handler.EntityResolver" => name == "resolveEntity",
        _ => false,
    }
}

fn check_outlier(
    ctx: &RuleContext<'_>,
    file: &FileNaming<'_>,
    node: &Node,
    name: &str,
) -> Option<Finding> {
    if name.starts_with('_') || name.len() < 3 {
        return None;
    }
    if is_anonymous_callable_name(name) {
        // Synthetic placeholder names (`<arrow>`, `<anonymous>`,
        // `<lambda>`, `<callback>`, empty) emitted by the JS / TS / Python
        // lifters for unnamed arrow functions, lambdas, and callbacks.
        // They are not real identifiers and cannot drift, so flagging them
        // is pure noise.
        return None;
    }
    let kind = node.kind;
    if !file.naming.is_outlier(kind, name) {
        return None;
    }
    let language = file.language;
    let location = location_from_node(ctx.batch, node.id, file.path.to_owned());
    Some(build_finding(SlopFindingBlueprint {
        rule_id: "cc.slop.drift_from_project",
        category: Category::Slop,
        severity: Severity::Required,
        confidence: Confidence::new(0.9),
        location,
        headline: format!("identifier `{name}` drifts from the file's dominant style"),
        explanation: format!(
            "Identifier `{name}` ({language}, {kind:?}) does not match the \
             dominant naming style for this kind in the surrounding code. \
             Mixed styles confuse readers and break grep-driven workflows."
        ),
        remediation: Remediation::SuggestedRewrite(format!(
            "Rename `{name}` to match the file's existing convention for \
             this kind of identifier."
        )),
        snippet: String::new(),
        weight: 1,
    }))
}

/// True iff `name` is a synthetic placeholder the frontend lifter uses
/// for arrow functions / unnamed function expressions / lambdas /
/// callbacks. These are not real identifiers — they cannot drift from
/// the project's naming style and must be skipped.
fn is_anonymous_callable_name(name: &str) -> bool {
    let trimmed = name.trim();
    matches!(
        trimmed,
        "" | "<arrow>" | "<anon>" | "<anonymous>" | "<lambda>" | "<callback>"
    )
}
