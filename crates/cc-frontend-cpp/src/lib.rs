//! Tree-sitter C++ frontend for Clean Code V12.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod lift;

use cc_cpg::{CpgWriteBatch, NodeId, Position};
use cc_frontend::{
    FileId, LanguageFrontend, LiftError, ParseError, ParseErrorKind, TreeSitterTree,
};

/// Stable CPG language identifier.
pub const LANGUAGE_ID: &str = "cpp";

/// Stable C language identifier.
pub const C_LANGUAGE_ID: &str = "c";

/// Lowercase `.c` is C, while uppercase `.C` is C++.
pub const C_EXTENSIONS: &[&str] = &["c"];

/// C++ implementation, header, inline implementation, and module extensions.
pub const FILE_EXTENSIONS: &[&str] = &[
    "C", "cc", "cpp", "cxx", "c++", "cp", "h", "hh", "hpp", "hxx", "h++", "ipp", "inl", "tpp",
    "ixx", "cppm", "ccm", "cxxm", "c++m", "mpp",
];

/// Whether an extension denotes C++ source. Uppercase `.C` is a C++ convention.
#[must_use]
pub fn is_cpp_extension(extension: &str) -> bool {
    extension != "c"
        && FILE_EXTENSIONS
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(extension))
}

/// C++ syntax parser and CPG lifter.
#[derive(Debug, Default, Clone, Copy)]
pub struct CppFrontend;

impl LanguageFrontend for CppFrontend {
    fn language_name(&self) -> &'static str {
        LANGUAGE_ID
    }

    fn file_extensions(&self) -> &'static [&'static str] {
        FILE_EXTENSIONS
    }

    fn parse(&self, source: &str) -> Result<TreeSitterTree, ParseError> {
        parse_native(source, LANGUAGE_ID, tree_sitter_cpp::LANGUAGE.into())
    }

    fn parse_with_extension(
        &self,
        source: &str,
        extension: Option<&str>,
    ) -> Result<TreeSitterTree, ParseError> {
        let cpp = self.parse(source)?;
        if extension.is_some_and(|extension| extension.eq_ignore_ascii_case("h"))
            && cpp.has_parse_errors()
        {
            let c = CFrontend.parse(source)?;
            if !c.has_parse_errors() {
                return Ok(c);
            }
        }
        Ok(cpp)
    }

    fn lift(
        &self,
        tree: &TreeSitterTree,
        source: &str,
        store: &mut CpgWriteBatch,
        file_id: FileId,
    ) -> Result<NodeId, LiftError> {
        lift::translation_unit(tree.root_node(), source, store, file_id, tree.language_id())
    }
}

/// C syntax parser using the C grammar and shared native graph representation.
#[derive(Debug, Default, Clone, Copy)]
pub struct CFrontend;

impl LanguageFrontend for CFrontend {
    fn language_name(&self) -> &'static str {
        C_LANGUAGE_ID
    }

    fn file_extensions(&self) -> &'static [&'static str] {
        C_EXTENSIONS
    }

    fn parse(&self, source: &str) -> Result<TreeSitterTree, ParseError> {
        parse_native(source, C_LANGUAGE_ID, tree_sitter_c::LANGUAGE.into())
    }

    fn lift(
        &self,
        tree: &TreeSitterTree,
        source: &str,
        store: &mut CpgWriteBatch,
        file_id: FileId,
    ) -> Result<NodeId, LiftError> {
        lift::translation_unit(tree.root_node(), source, store, file_id, C_LANGUAGE_ID)
    }
}

fn parse_native(
    source: &str,
    id: &'static str,
    language: tree_sitter::Language,
) -> Result<TreeSitterTree, ParseError> {
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&language).map_err(|error| {
        ParseError::new(
            id,
            &error.to_string(),
            Position::start_of_file(),
            ParseErrorKind::GrammarMissing,
        )
    })?;
    let tree = parser.parse(source, None).ok_or_else(|| {
        ParseError::new(
            id,
            "native parser returned no tree",
            Position::start_of_file(),
            ParseErrorKind::EncodingError,
        )
    })?;
    Ok(TreeSitterTree::new(tree, id))
}

#[cfg(test)]
mod tests {
    use cc_cpg::{NodeKind, Value};

    use super::*;

    #[test]
    fn c_uppercase_is_cpp_and_c_lowercase_is_c() {
        assert!(is_cpp_extension("C"));
        assert!(is_cpp_extension("HPP"));
        assert!(!is_cpp_extension("c"));
        assert!(!is_cpp_extension("rs"));
    }

    #[test]
    fn lifts_module_imports_and_cpp_function_structure() {
        let source = r"
export module graphics.widgets;
import graphics.math;
export template <typename T>
T choose(T value, bool ready) {
    for (int i = 0; i < 2; ++i) {
        if (ready) {
            value += graphics::twice(i);
        }
    }
    return value;
}
";
        let tree = CppFrontend.parse(source).expect("parse");
        assert!(!tree.has_parse_errors(), "{}", tree.root_node().to_sexp());
        let mut graph = CpgWriteBatch::new();
        CppFrontend
            .lift(&tree, source, &mut graph, FileId::new(1))
            .expect("lift");

        let has_text = |kind, key, text: &str| {
            graph.nodes().iter().any(|node| {
                node.kind == kind && node.prop(key) == Some(&Value::String(text.to_owned()))
            })
        };
        assert!(has_text(NodeKind::Module, "name", "graphics.widgets"));
        assert!(has_text(NodeKind::Import, "module_path", "graphics.math"));
        assert!(has_text(NodeKind::Function, "name", "choose"));
        assert!(has_text(NodeKind::Parameter, "name", "ready"));
        assert!(has_text(NodeKind::Call, "callee_ref", "graphics::twice"));
        assert!(has_text(NodeKind::Write, "operator", "+="));
        for kind in [NodeKind::Branch, NodeKind::Loop, NodeKind::Return] {
            assert!(graph.nodes().iter().any(|node| node.kind == kind));
        }
    }
}
