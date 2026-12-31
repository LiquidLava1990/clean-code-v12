use cc_cpg::{CpgWriteBatch, EdgeKind, NodeBuilder, NodeId, NodeKind, Value};
use cc_frontend::{
    lift_helpers::{range_from_ts_range, syntax_list_entries},
    FileId, LanguageFrontend,
};
use tree_sitter::Node;

use crate::Format;

pub fn source_file(
    format: Format,
    root: Node<'_>,
    source: &str,
    store: &mut CpgWriteBatch,
    file_id: FileId,
) -> NodeId {
    let file = store.push_node(
        ranged(NodeKind::File, root)
            .with_prop("language", Value::from(format.language_name()))
            .with_prop("file_id", Value::Uint(file_id.raw())),
    );
    let module = store.push_node(ranged(NodeKind::Module, root));
    attach(store, module, file);
    let mut pending = vec![(root, module)];
    while let Some((node, parent)) = pending.pop() {
        let parent = lift_node(format, node, source, store, parent);
        let mut cursor = node.walk();
        let first_child = pending.len();
        pending.extend(
            node.named_children(&mut cursor)
                .filter(|child| !child.is_extra())
                .map(|child| (child, parent)),
        );
        pending[first_child..].reverse();
    }
    file
}

fn lift_node(
    format: Format,
    node: Node<'_>,
    source: &str,
    store: &mut CpgWriteBatch,
    parent: NodeId,
) -> NodeId {
    if let Some(builder) = format_marker(format, node, source) {
        let marker = store.push_node(builder);
        attach(store, marker, parent);
        return parent;
    }
    let kind = match (format, node.kind()) {
        (Format::CSharp | Format::Php, "method_declaration")
        | (Format::CSharp, "constructor_declaration") => NodeKind::Method,
        (Format::CSharp, "local_function_statement")
        | (
            Format::Php | Format::Kotlin | Format::Swift | Format::PowerShell,
            "function_definition" | "function_declaration" | "function_statement",
        ) => NodeKind::Function,
        (
            Format::CSharp | Format::Php | Format::Kotlin | Format::Swift | Format::PowerShell,
            "class_declaration"
            | "struct_declaration"
            | "interface_declaration"
            | "class_statement",
        ) => NodeKind::Class,
        (
            Format::CSharp | Format::Php | Format::Kotlin | Format::Swift,
            "block" | "compound_statement" | "function_body",
        ) => NodeKind::Block,
        (Format::CSharp, "invocation_expression")
        | (
            Format::Php,
            "function_call_expression" | "member_call_expression" | "scoped_call_expression",
        )
        | (Format::Swift | Format::Kotlin, "call_expression")
        | (Format::PowerShell, "command") => NodeKind::Call,
        _ => return parent,
    };
    let builder = match kind {
        NodeKind::Function | NodeKind::Method | NodeKind::Class => {
            declaration(format, kind, node, source)
        }
        NodeKind::Call => call(format, node, source),
        _ => ranged(kind, node),
    };
    let child = store.push_node(builder);
    attach(store, child, parent);
    if matches!(kind, NodeKind::Function | NodeKind::Method) {
        let _ = store.push_edge(EdgeKind::DECLARES, parent, child);
        lift_parameters(format, node, source, store, child);
    }
    child
}

fn format_marker(format: Format, node: Node<'_>, source: &str) -> Option<NodeBuilder> {
    match (format, node.kind()) {
        (Format::Sql, "all_fields") if is_select_projection(node) => Some(
            ranged(NodeKind::Read, node).with_prop("sql_projection_wildcard", Value::Bool(true)),
        ),
        (Format::Html, "start_tag" | "self_closing_tag") => {
            let name = node_text(child_of_kind(node, "tag_name"), source);
            if !name.eq_ignore_ascii_case("img") {
                return None;
            }
            let has_alt = syntax_list_entries(node)
                .filter(|child| child.kind() == "attribute")
                .any(|attr| {
                    node_text(child_of_kind(attr, "attribute_name"), source)
                        .eq_ignore_ascii_case("alt")
                });
            Some(
                ranged(NodeKind::Literal, node).with_prop("html_img_has_alt", Value::Bool(has_alt)),
            )
        }
        _ => None,
    }
}

fn is_select_projection(node: Node<'_>) -> bool {
    node.parent()
        .filter(|term| term.kind() == "term")
        .and_then(|term| term.parent())
        .is_some_and(|list| list.kind() == "select_expression")
}

fn declaration(format: Format, kind: NodeKind, node: Node<'_>, source: &str) -> NodeBuilder {
    let name = node.child_by_field_name("name").or_else(|| {
        (format == Format::PowerShell)
            .then(|| child_of_kind(node, "function_name"))
            .flatten()
    });
    let builder = ranged(kind, node).with_prop("name", Value::from(node_text(name, source)));
    if matches!(kind, NodeKind::Function | NodeKind::Method) {
        let body = node
            .child_by_field_name("body")
            .or_else(|| child_of_kind(node, "function_body"))
            .or_else(|| child_of_kind(node, "script_block"));
        let signature_end = body.map_or(node.end_byte(), |body| body.start_byte());
        return builder
            .with_prop(
                "signature",
                Value::from(source[node.start_byte()..signature_end].trim()),
            )
            .with_prop(
                "line_start",
                Value::Uint(node.start_position().row as u64 + 1),
            )
            .with_prop("line_end", Value::Uint(node.end_position().row as u64 + 1));
    }
    builder
}

fn lift_parameters(
    format: Format,
    node: Node<'_>,
    source: &str,
    store: &mut CpgWriteBatch,
    owner: NodeId,
) {
    let Some(list) = parameter_container(format, node) else {
        return;
    };
    let slots = syntax_list_entries(list).filter(|parameter| {
        matches!(
            parameter.kind(),
            "parameter"
                | "simple_parameter"
                | "variadic_parameter"
                | "property_promotion_parameter"
                | "script_parameter"
        )
    });
    for (index, parameter) in slots.enumerate() {
        let name = parameter
            .child_by_field_name("name")
            .or_else(|| child_of_kind(parameter, "identifier"))
            .or_else(|| child_of_kind(parameter, "variable"));
        let name_range = name.unwrap_or(parameter);
        let rest = parameter.kind() == "variadic_parameter"
            || syntax_list_entries(parameter)
                .any(|child| child.kind() == "modifier" && &source[child.byte_range()] == "params");
        let param = store.push_node(
            ranged(NodeKind::Parameter, name_range)
                .with_prop("name", Value::from(node_text(name, source)))
                .with_prop("position", Value::Uint(index as u64))
                .with_prop("is_rest", Value::Bool(rest)),
        );
        attach(store, param, owner);
    }
}

fn parameter_container(format: Format, node: Node<'_>) -> Option<Node<'_>> {
    match format {
        Format::Kotlin => child_of_kind(node, "function_value_parameters"),
        Format::Swift => Some(node),
        Format::PowerShell => child_of_kind(node, "function_parameter_declaration")
            .or_else(|| child_of_kind(child_of_kind(node, "script_block")?, "param_block"))
            .and_then(|header| child_of_kind(header, "parameter_list")),
        _ => node.child_by_field_name("parameters"),
    }
}

fn call(format: Format, node: Node<'_>, source: &str) -> NodeBuilder {
    let name = match format {
        Format::PowerShell => node.child_by_field_name("command_name"),
        Format::Kotlin | Format::Swift => syntax_list_entries(node).next(),
        _ => node
            .child_by_field_name("function")
            .or_else(|| node.child_by_field_name("name")),
    };
    let list = node
        .child_by_field_name("arguments")
        .or_else(|| child_of_kind(node, "value_arguments"))
        .or_else(|| child_of_kind(child_of_kind(node, "call_suffix")?, "value_arguments"));
    let builder =
        ranged(NodeKind::Call, node).with_prop("callee_ref", Value::from(node_text(name, source)));
    if let Some(args) = list {
        builder.with_prop(
            "arg_count",
            Value::Uint(syntax_list_entries(args).count() as u64),
        )
    } else {
        builder
    }
}

fn child_of_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    syntax_list_entries(node).find(|child| child.kind() == kind)
}

fn node_text<'a>(node: Option<Node<'_>>, source: &'a str) -> &'a str {
    node.map_or("", |node| &source[node.byte_range()])
}

fn ranged(kind: NodeKind, node: Node<'_>) -> NodeBuilder {
    NodeBuilder::new(kind).with_prop("range", Value::Range(range_from_ts_range(node.range())))
}

fn attach(store: &mut CpgWriteBatch, child: NodeId, parent: NodeId) {
    let _ = store.push_edge(EdgeKind::AST_PARENT, child, parent);
}
