//! Shell grammar adapter and source-level program graph.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use cc_cpg::{CpgWriteBatch, EdgeKind, NodeBuilder, NodeId, NodeKind, Position, Value};
use cc_frontend::lift_helpers::{position_from_ts_range, range_from_ts_range, syntax_list_entries};
use cc_frontend::{
    FileId, LanguageFrontend, LiftError, ParseError, ParseErrorKind, TreeSitterTree,
};
use tree_sitter::Node;

/// Stable language ID for shell source in the shared graph.
pub const LANGUAGE_ID: &str = "shell";

/// File extensions accepted by the shell frontend.
pub const FILE_EXTENSIONS: &[&str] = &["sh", "bash"];

/// Maximum prefix inspected when identifying a shell script.
pub const SHEBANG_BYTES: usize = 256;

/// Identify a supported shell interpreter in a direct or `env` shebang.
#[must_use]
pub fn shell_interpreter(source: &[u8]) -> Option<&'static str> {
    let prefix = &source[..source.len().min(SHEBANG_BYTES)];
    let line = match prefix.iter().position(|byte| *byte == b'\n') {
        Some(end) => &prefix[..end],
        None if prefix.len() < SHEBANG_BYTES => prefix,
        None => return None,
    };
    let header = std::str::from_utf8(line.strip_prefix(b"#!")?).ok()?;
    let mut words = header.split_ascii_whitespace();
    let program = words.next()?.rsplit('/').next()?;
    let program = if program == "env" {
        words.find(|word| *word != "-S")?
    } else {
        program
    };
    match program {
        "sh" => Some("sh"),
        "bash" => Some("bash"),
        _ => None,
    }
}

/// Bash and POSIX shell syntax frontend.
#[derive(Debug, Default, Clone, Copy)]
pub struct ShellFrontend;

impl LanguageFrontend for ShellFrontend {
    fn language_name(&self) -> &'static str {
        LANGUAGE_ID
    }

    fn file_extensions(&self) -> &'static [&'static str] {
        FILE_EXTENSIONS
    }

    fn parse(&self, source: &str) -> Result<TreeSitterTree, ParseError> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_bash::LANGUAGE.into())
            .map_err(|error| parse_error(&error.to_string(), ParseErrorKind::GrammarMissing))?;
        let parsed = parser.parse(source, None).ok_or_else(|| {
            parse_error(
                "shell parser returned no tree",
                ParseErrorKind::EncodingError,
            )
        })?;
        let mut tree = TreeSitterTree::new(parsed, LANGUAGE_ID);
        if shell_interpreter(source.as_bytes()) == Some("sh") {
            check_posix(&mut tree, source);
        }
        Ok(tree)
    }

    fn lift(
        &self,
        tree: &TreeSitterTree,
        source: &str,
        store: &mut CpgWriteBatch,
        file_id: FileId,
    ) -> Result<NodeId, LiftError> {
        let root = tree.root_node();
        let file = store.push_node(
            ranged(NodeKind::File, root)
                .with_prop("language", Value::from(LANGUAGE_ID))
                .with_prop("file_id", Value::Uint(file_id.raw())),
        );
        let module = store.push_node(ranged(NodeKind::Module, root));
        attach(store, module, file);
        lift_tree(root, source, store, module);
        Ok(file)
    }
}

/// Reject Bash-only syntax when the caller explicitly selected POSIX `sh`.
pub fn check_posix(tree: &mut TreeSitterTree, source: &str) {
    if tree.has_parse_errors() {
        return;
    }
    if let Some(error) = first_bash_extension(tree.root_node(), source) {
        tree.set_additional_error(error);
    }
}

fn first_bash_extension(root: Node<'_>, source: &str) -> Option<ParseError> {
    let mut nodes = vec![root];
    while let Some(node) = nodes.pop() {
        if let Some(message) = bash_extension(node, source) {
            return Some(ParseError::new(
                "POSIX sh",
                message,
                position_from_ts_range(node.range()),
                ParseErrorKind::IncompletePartial,
            ));
        }
        nodes.extend(syntax_list_entries(node).rev());
    }
    None
}

fn bash_extension(node: Node<'_>, source: &str) -> Option<&'static str> {
    match node.kind() {
        "array" => {
            Some("Array assignments require Bash. Use POSIX scalar parameters or select Bash.")
        }
        "process_substitution" => {
            Some("Process substitution requires Bash. Use a pipeline or select Bash.")
        }
        "herestring_redirect" => {
            Some("Here-strings require Bash. Use a here-document or select Bash.")
        }
        "c_style_for_statement" => {
            Some("Arithmetic for loops require Bash. Use a POSIX loop or select Bash.")
        }
        "test_command" if source[node.byte_range()].starts_with("[[") => {
            Some("Double-bracket tests require Bash. Use a POSIX test or select Bash.")
        }
        "function_definition"
            if node
                .child(0)
                .is_some_and(|child| child.kind() == "function") =>
        {
            Some("The function keyword requires Bash. Use name() or select Bash.")
        }
        _ => None,
    }
}

fn parse_error(message: &str, kind: ParseErrorKind) -> ParseError {
    ParseError::new(LANGUAGE_ID, message, Position::start_of_file(), kind)
}

fn lift_tree(root: Node<'_>, source: &str, store: &mut CpgWriteBatch, module: NodeId) {
    let mut pending = vec![(root, module)];
    while let Some((node, parent)) = pending.pop() {
        let parent = lift_node(node, source, store, parent);
        let mut cursor = node.walk();
        let first_child = pending.len();
        pending.extend(
            node.named_children(&mut cursor)
                .filter(|child| !child.is_extra())
                .map(|child| (child, parent)),
        );
        pending[first_child..].reverse();
    }
}

fn lift_node(node: Node<'_>, source: &str, store: &mut CpgWriteBatch, parent: NodeId) -> NodeId {
    let builder = match node.kind() {
        "function_definition" => function(node, source),
        "command" => command(node, source),
        "variable_assignment" => ranged(NodeKind::Write, node)
            .with_prop("target", Value::from(field_text(node, "name", source))),
        "compound_statement" | "do_group" | "subshell" => ranged(NodeKind::Block, node),
        _ => return parent,
    };
    let id = store.push_node(builder);
    attach(store, id, parent);
    if node.kind() == "function_definition" {
        let _ = store.push_edge(EdgeKind::DECLARES, parent, id);
    }
    id
}

fn function(node: Node<'_>, source: &str) -> NodeBuilder {
    let signature_end = node
        .child_by_field_name("body")
        .map_or(node.end_byte(), |body| body.start_byte());
    ranged(NodeKind::Function, node)
        .with_prop("name", Value::from(field_text(node, "name", source)))
        .with_prop(
            "signature",
            Value::from(source[node.start_byte()..signature_end].trim()),
        )
        .with_prop(
            "line_start",
            Value::Uint(node.start_position().row as u64 + 1),
        )
        .with_prop("line_end", Value::Uint(node.end_position().row as u64 + 1))
}

fn command(node: Node<'_>, source: &str) -> NodeBuilder {
    let mut cursor = node.walk();
    let arguments = node.children_by_field_name("argument", &mut cursor).count();
    ranged(NodeKind::Call, node)
        .with_prop("callee_ref", Value::from(field_text(node, "name", source)))
        .with_prop("arg_count", Value::Uint(arguments as u64))
}

fn field_text<'a>(node: Node<'_>, field: &str, source: &'a str) -> &'a str {
    node.child_by_field_name(field)
        .map_or("", |child| &source[child.byte_range()])
}

fn ranged(kind: NodeKind, node: Node<'_>) -> NodeBuilder {
    NodeBuilder::new(kind).with_prop("range", Value::Range(range_from_ts_range(node.range())))
}

fn attach(store: &mut CpgWriteBatch, child: NodeId, parent: NodeId) {
    let _ = store.push_edge(EdgeKind::AST_PARENT, child, parent);
}
