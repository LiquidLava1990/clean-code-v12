//! Lift source-level C++ syntax into the shared graph. Name and overload
//! resolution require a compiler and are deliberately left to Clang.

use cc_cpg::{CpgWriteBatch, EdgeKind, NodeBuilder, NodeId, NodeKind, Value};
use cc_frontend::lift_helpers::{
    branch_to_node, loop_to_node, position_from_ts_range, range_from_ts_range, syntax_list_entries,
    try_to_node,
};
use cc_frontend::{FileId, LiftError};
use tree_sitter::Node;

/// Convert the translation unit into a file graph.
pub fn translation_unit(
    root: Node<'_>,
    source: &str,
    store: &mut CpgWriteBatch,
    file_id: FileId,
    language: &'static str,
) -> Result<NodeId, LiftError> {
    if root.kind() != "translation_unit" {
        return Err(LiftError::new(
            root.kind(),
            position_from_ts_range(root.range()),
            "expected a native translation unit",
        ));
    }
    let file = store.push_node(
        ranged(NodeKind::File, root)
            .with_prop("language", Value::from(language))
            .with_prop("file_id", Value::Uint(file_id.raw())),
    );
    let module = store.push_node(ranged(NodeKind::Module, root));
    attach(store, module, file);
    let mut lifter = Lifter { source, store };
    lifter.children(root, module, false);
    Ok(file)
}

struct Lifter<'source, 'store> {
    source: &'source str,
    store: &'store mut CpgWriteBatch,
}

impl<'source> Lifter<'source, '_> {
    fn text(&self, node: Node<'_>) -> &'source str {
        &self.source[node.byte_range()]
    }

    fn field(&self, node: Node<'_>, key: &str) -> &'source str {
        node.child_by_field_name(key)
            .map_or("", |child| self.text(child))
    }

    fn children(&mut self, node: Node<'_>, parent: NodeId, member: bool) {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.walk(child, parent, member);
        }
    }

    fn walk(&mut self, node: Node<'_>, parent: NodeId, member: bool) {
        match node.kind() {
            "class_specifier" | "struct_specifier" | "union_specifier" => {
                let id = self.class(node, parent);
                if let Some(body) = node.child_by_field_name("body") {
                    self.children(body, id, true);
                }
            }
            "function_definition" | "lambda_expression" => self.function(node, parent, member),
            "if_statement" | "switch_statement" | "conditional_expression" => {
                self.branch(node, parent);
            }
            "for_statement" | "for_range_loop" | "while_statement" | "do_statement" => {
                self.loop_statement(node, parent);
            }
            "try_statement" => self.try_statement(node, parent),
            _ => {
                if let Some(builder) = self.simple_node(node) {
                    let id = self.store.push_node(builder);
                    attach(self.store, id, parent);
                    self.children(node, id, false);
                } else {
                    self.children(node, parent, member);
                }
            }
        }
    }

    fn simple_node(&self, node: Node<'_>) -> Option<NodeBuilder> {
        Some(match node.kind() {
            "namespace_definition" => ranged(NodeKind::Module, node)
                .with_prop("name", Value::from(self.field(node, "name"))),
            "module_declaration" => ranged(NodeKind::Module, node)
                .with_prop("name", Value::from(self.module_name(node))),
            "compound_statement" | "catch_clause" => ranged(NodeKind::Block, node),
            "return_statement" | "co_return_statement" | "throw_statement" => {
                ranged(NodeKind::Return, node)
                    .with_prop("kind", Value::from(return_kind(node.kind())))
            }
            "call_expression" => self.call(node),
            "assignment_expression" => ranged(NodeKind::Write, node)
                .with_prop("target", Value::from(self.field(node, "left")))
                .with_prop("operator", Value::from(self.field(node, "operator"))),
            "preproc_include" => ranged(NodeKind::Import, node)
                .with_prop("import_kind", Value::from("include"))
                .with_prop(
                    "module_path",
                    Value::from(self.field(node, "path").trim_matches(['"', '<', '>'])),
                )
                .with_prop("names_imported", Value::from("")),
            "import_declaration" => self.module_import(node),
            "string_literal" | "raw_string_literal" | "concatenated_string" => {
                self.literal(node, "string")
            }
            "number_literal" => self.literal(node, "number"),
            "char_literal" => self.literal(node, "char"),
            "true" | "false" => self.literal(node, "bool"),
            "null" => self.literal(node, "null"),
            "comment" => self.comment(node),
            _ => return None,
        })
    }

    fn module_name(&self, node: Node<'_>) -> String {
        let name = self.field(node, "name");
        let partition = self.field(node, "partition");
        format!("{name}{partition}")
    }

    fn module_import(&self, node: Node<'_>) -> NodeBuilder {
        let header = self.field(node, "header");
        let path = if header.is_empty() {
            self.module_name(node)
        } else {
            header.trim_matches(['"', '<', '>']).to_owned()
        };
        ranged(NodeKind::Import, node)
            .with_prop("import_kind", Value::from("import"))
            .with_prop("module_path", Value::from(path))
            .with_prop("names_imported", Value::from(""))
    }

    fn literal(&self, node: Node<'_>, kind: &str) -> NodeBuilder {
        ranged(NodeKind::Literal, node)
            .with_prop("value", Value::from(self.text(node)))
            .with_prop("literal_kind", Value::from(kind))
    }

    fn class(&mut self, node: Node<'_>, parent: NodeId) -> NodeId {
        let mut cursor = node.walk();
        let bases = node
            .named_children(&mut cursor)
            .find(|child| child.kind() == "base_class_clause")
            .map_or("", |child| self.text(child).trim_start_matches(':').trim());
        let name = self.field(node, "name");
        let kind = node.kind().trim_end_matches("_specifier");
        let id = self.store.push_node(
            ranged(NodeKind::Class, node)
                .with_prop("name", Value::from(name))
                .with_prop("kind", Value::from(kind))
                .with_prop("extends", Value::Bool(!bases.is_empty()))
                .with_prop("superclasses", Value::from(bases)),
        );
        self.declare(parent, id);
        id
    }

    fn function(&mut self, node: Node<'_>, parent: NodeId, member: bool) {
        let lambda = node.kind() == "lambda_expression";
        let declaration = node.child_by_field_name("declarator");
        let name = if lambda {
            "<lambda>"
        } else {
            declaration
                .and_then(declared_name)
                .map_or("", |n| self.text(n))
        };
        let body = node.child_by_field_name("body");
        let signature_end = body.map_or(node.end_byte(), |child| child.start_byte());
        let signature = self.source[node.start_byte()..signature_end].trim();
        let kind = if member && !lambda {
            NodeKind::Method
        } else {
            NodeKind::Function
        };
        let id = self.store.push_node(
            ranged(kind, node)
                .with_prop("name", Value::from(name))
                .with_prop("signature", Value::from(signature))
                .with_prop(
                    "line_start",
                    Value::Uint(node.start_position().row as u64 + 1),
                )
                .with_prop("line_end", Value::Uint(node.end_position().row as u64 + 1))
                .with_prop("is_async", Value::Bool(false)),
        );
        if lambda {
            attach(self.store, id, parent);
        } else {
            self.declare(parent, id);
        }
        if let Some(parameters) = declaration.and_then(function_parameters) {
            self.parameters(parameters, id);
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if Some(child) != declaration {
                self.walk(child, id, false);
            }
        }
    }

    fn parameters(&mut self, list: Node<'_>, parent: NodeId) {
        let mut entries = syntax_list_entries(list);
        if entries.next().is_some_and(|first| {
            first.child_by_field_name("declarator").is_none() && self.field(first, "type") == "void"
        }) && entries.next().is_none()
        {
            return;
        }
        let mut cursor = list.walk();
        let parameters = list.named_children(&mut cursor).filter(|node| {
            matches!(
                node.kind(),
                "parameter_declaration"
                    | "optional_parameter_declaration"
                    | "variadic_parameter_declaration"
            )
        });
        for (position, parameter) in parameters.enumerate() {
            let name = parameter
                .child_by_field_name("declarator")
                .and_then(declared_name)
                .map_or("", |node| self.text(node));
            let id = self.store.push_node(
                ranged(NodeKind::Parameter, parameter)
                    .with_prop("name", Value::from(name))
                    .with_prop("type", Value::from(self.field(parameter, "type")))
                    .with_prop(
                        "default",
                        Value::from(self.field(parameter, "default_value")),
                    )
                    .with_prop("position", Value::Uint(position as u64))
                    .with_prop("is_self", Value::Bool(false))
                    .with_prop(
                        "is_rest",
                        Value::Bool(parameter.kind() == "variadic_parameter_declaration"),
                    ),
            );
            attach(self.store, id, parent);
            self.children(parameter, id, false);
        }
    }

    fn branch(&mut self, node: Node<'_>, parent: NodeId) {
        let condition = node.child_by_field_name("condition");
        let condition_id = self.expression_anchor(condition.unwrap_or(node));
        let id = branch_to_node(self.store, range_from_ts_range(node.range()), condition_id);
        attach(self.store, id, parent);
        attach(self.store, condition_id, id);
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            let owner = if Some(child) == condition {
                condition_id
            } else {
                id
            };
            self.walk(child, owner, false);
        }
    }

    fn loop_statement(&mut self, node: Node<'_>, parent: NodeId) {
        let body = node.child_by_field_name("body").unwrap_or(node);
        let body_id = self.store.push_node(ranged(NodeKind::Block, body));
        let condition = node.child_by_field_name("condition");
        let condition_id = condition.map(|child| self.expression_anchor(child));
        let id = loop_to_node(
            self.store,
            range_from_ts_range(node.range()),
            body_id,
            condition_id,
        );
        attach(self.store, id, parent);
        attach(self.store, body_id, id);
        if let Some(condition_id) = condition_id {
            attach(self.store, condition_id, id);
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            match child {
                child if child == body && child.kind() == "compound_statement" => {
                    self.children(child, body_id, false);
                }
                child if child == body => self.walk(child, body_id, false),
                child if Some(child) == condition => {
                    self.walk(child, condition_id.unwrap_or(id), false);
                }
                child => self.walk(child, id, false),
            }
        }
    }

    fn try_statement(&mut self, node: Node<'_>, parent: NodeId) {
        let mut cursor = node.walk();
        let handlers: Vec<_> = node
            .named_children(&mut cursor)
            .filter(|child| child.kind() == "catch_clause")
            .map(|child| {
                let builder = self.catch_handler(child);
                (child, self.store.push_node(builder))
            })
            .collect();
        let id = try_to_node(
            self.store,
            range_from_ts_range(node.range()),
            handlers.iter().map(|(_, handler)| *handler).collect(),
        );
        attach(self.store, id, parent);
        if let Some(body) = node.child_by_field_name("body") {
            self.walk(body, id, false);
        }
        for (child, handler) in handlers {
            attach(self.store, handler, id);
            self.children(child, handler, false);
        }
    }

    fn catch_handler(&self, node: Node<'_>) -> NodeBuilder {
        let exception = node
            .child_by_field_name("parameters")
            .and_then(first_named_token)
            .map_or("", |parameter| self.field(parameter, "type"));
        let rethrows = node
            .child_by_field_name("body")
            .and_then(first_named_token)
            .is_some_and(|statement| {
                statement.kind() == "throw_statement" && first_named_token(statement).is_none()
            });
        ranged(NodeKind::Block, node)
            .with_prop("exception_type", Value::from(exception))
            .with_prop("is_catch_all", Value::Bool(exception.is_empty()))
            .with_prop("immediate_rethrow", Value::Bool(rethrows))
    }

    fn call(&self, node: Node<'_>) -> NodeBuilder {
        let count = node
            .child_by_field_name("arguments")
            .map_or(0, |args| syntax_list_entries(args).count());
        ranged(NodeKind::Call, node)
            .with_prop("callee_ref", Value::from(self.field(node, "function")))
            .with_prop("arg_count", Value::Uint(count as u64))
            .with_prop("is_dynamic", Value::Bool(true))
    }

    fn comment(&self, node: Node<'_>) -> NodeBuilder {
        let text = self.text(node);
        ranged(NodeKind::Comment, node)
            .with_prop("text", Value::from(text))
            .with_prop(
                "kind",
                Value::from(if text.starts_with("/*") {
                    "block"
                } else {
                    "line"
                }),
            )
            .with_prop(
                "is_doc",
                Value::Bool(
                    ["///", "//!", "/**", "/*!"]
                        .iter()
                        .any(|prefix| text.starts_with(prefix)),
                ),
            )
    }

    fn expression_anchor(&mut self, node: Node<'_>) -> NodeId {
        self.store.push_node(
            ranged(NodeKind::Identifier, node).with_prop("name", Value::from(self.text(node))),
        )
    }

    fn declare(&mut self, parent: NodeId, id: NodeId) {
        attach(self.store, id, parent);
        let _ = self.store.push_edge(EdgeKind::DECLARES, parent, id);
    }
}

fn first_named_token(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    let child = node
        .named_children(&mut cursor)
        .find(|child| !child.is_extra());
    child
}

fn inner_declarator(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("declarator").or_else(|| {
        if matches!(
            node.kind(),
            "parenthesized_declarator" | "reference_declarator"
        ) {
            node.named_child(0)
        } else {
            None
        }
    })
}

fn declared_name(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(inner) = inner_declarator(node) {
        node = inner;
    }
    (!node.kind().contains("declarator")).then_some(node)
}

fn function_parameters(mut node: Node<'_>) -> Option<Node<'_>> {
    let mut parameters = node.child_by_field_name("parameters");
    while let Some(inner) = inner_declarator(node) {
        node = inner;
        parameters = node.child_by_field_name("parameters").or(parameters);
    }
    parameters
}

fn return_kind(kind: &str) -> &'static str {
    if kind == "throw_statement" {
        "throw"
    } else {
        "return"
    }
}

fn ranged(kind: NodeKind, node: Node<'_>) -> NodeBuilder {
    NodeBuilder::new(kind).with_prop("range", Value::Range(range_from_ts_range(node.range())))
}

fn attach(store: &mut CpgWriteBatch, child: NodeId, parent: NodeId) {
    let _ = store.push_edge(EdgeKind::AST_PARENT, child, parent);
}
