//! Grammar adapters for application, query, configuration, and build source.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod lift;
mod workflow;

use camino::Utf8Path;
use cc_cpg::{CpgWriteBatch, NodeId, Position};
use cc_frontend::{
    FileId, LanguageFrontend, LiftError, ParseError, ParseErrorKind, TreeSitterTree,
};
use tree_sitter::{InputEdit, Language, Parser, Point, Tree};

/// Source language recognized by a format adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    /// C# source.
    CSharp,
    /// Cascading Style Sheets.
    Css,
    /// `CMake` source.
    CMake,
    /// Terraform and other HCL source.
    Hcl,
    /// HTML markup.
    Html,
    /// Kotlin source and scripts.
    Kotlin,
    /// Make build scripts.
    Make,
    /// PHP source, including templates.
    Php,
    /// `PowerShell` scripts and modules.
    PowerShell,
    /// `PostgreSQL` and `SQLite` scripts.
    Sql,
    /// Swift source.
    Swift,
    /// YAML documents.
    Yaml,
}

impl Format {
    /// Every format offered by this adapter.
    pub const ALL: &[Self] = &[
        Self::CSharp,
        Self::Css,
        Self::CMake,
        Self::Hcl,
        Self::Html,
        Self::Kotlin,
        Self::Make,
        Self::Php,
        Self::PowerShell,
        Self::Sql,
        Self::Swift,
        Self::Yaml,
    ];

    fn grammar(self) -> Language {
        match self {
            Self::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
            Self::Css => tree_sitter_css::LANGUAGE.into(),
            Self::CMake => tree_sitter_cmake::LANGUAGE.into(),
            Self::Hcl => tree_sitter_hcl::LANGUAGE.into(),
            Self::Html => tree_sitter_html::LANGUAGE.into(),
            Self::Kotlin => tree_sitter_kotlin_ng::LANGUAGE.into(),
            Self::Make => tree_sitter_make::LANGUAGE.into(),
            Self::Php => tree_sitter_php::LANGUAGE_PHP.into(),
            Self::PowerShell => tree_sitter_powershell::LANGUAGE.into(),
            Self::Sql => zippa_db_tree_sitter::LANGUAGE_POSTGRES.into(),
            Self::Swift => tree_sitter_swift::LANGUAGE.into(),
            Self::Yaml => tree_sitter_yaml::LANGUAGE.into(),
        }
    }

    /// Whether this format owns a path, including conventional build filenames.
    #[must_use]
    pub fn matches_path(self, path: &Utf8Path) -> bool {
        match (self, path.file_name()) {
            (Self::CMake, Some("CMakeLists.txt"))
            | (Self::Make, Some("Makefile" | "makefile" | "GNUmakefile")) => true,
            _ => path.extension().is_some_and(|extension| {
                self.file_extensions()
                    .iter()
                    .any(|suffix| suffix.eq_ignore_ascii_case(extension))
            }),
        }
    }

    fn parse_using(self, source: &str, language: &Language) -> Result<TreeSitterTree, ParseError> {
        let name = self.language_name();
        let mut parser = Parser::new();
        parser.set_language(language).map_err(|error| {
            ParseError::new(
                name,
                &error.to_string(),
                Position::start_of_file(),
                ParseErrorKind::GrammarMissing,
            )
        })?;
        let tree = parse_input(&mut parser, self, source).ok_or_else(|| {
            ParseError::new(
                name,
                "parser returned no tree",
                Position::start_of_file(),
                ParseErrorKind::EncodingError,
            )
        })?;
        Ok(TreeSitterTree::new(tree, name))
    }
}

fn parse_input(parser: &mut Parser, format: Format, source: &str) -> Option<Tree> {
    if format != Format::Make || source.is_empty() || source.ends_with('\n') {
        return parser.parse(source, None);
    }
    // GNU Make accepts EOF as a line terminator. The grammar needs an explicit
    // newline, so supply one to the parser and map its range back to the source.
    let length = source.len();
    let mut read = |offset: usize, _: Point| match offset.cmp(&length) {
        std::cmp::Ordering::Less => &source.as_bytes()[offset..],
        std::cmp::Ordering::Equal => &b"\n"[..],
        std::cmp::Ordering::Greater => &b""[..],
    };
    let mut tree = parser.parse_with_options(&mut read, None, None)?;
    let row = source.match_indices('\n').count();
    let column = source.rsplit('\n').next().map_or(0, str::len);
    let end = Point::new(row, column);
    tree.edit(&InputEdit {
        start_byte: length,
        old_end_byte: length + 1,
        new_end_byte: length,
        start_position: end,
        old_end_position: Point::new(row + 1, 0),
        new_end_position: end,
    });
    Some(tree)
}

impl LanguageFrontend for Format {
    fn language_name(&self) -> &'static str {
        match self {
            Self::CSharp => "csharp",
            Self::Css => "css",
            Self::CMake => "cmake",
            Self::Hcl => "hcl",
            Self::Html => "html",
            Self::Kotlin => "kotlin",
            Self::Make => "make",
            Self::Php => "php",
            Self::PowerShell => "powershell",
            Self::Sql => "sql",
            Self::Swift => "swift",
            Self::Yaml => "yaml",
        }
    }

    fn file_extensions(&self) -> &'static [&'static str] {
        match self {
            Self::CSharp => &["cs", "csx"],
            Self::Css => &["css"],
            Self::CMake => &["cmake"],
            Self::Hcl => &["tf", "tfvars", "hcl"],
            Self::Html => &["html", "htm"],
            Self::Kotlin => &["kt", "kts"],
            Self::Make => &["mk"],
            Self::Php => &["php", "phtml"],
            Self::PowerShell => &["ps1", "psm1", "psd1"],
            Self::Sql => &["sql", "pgsql", "psql"],
            Self::Swift => &["swift"],
            Self::Yaml => &["yaml", "yml"],
        }
    }

    fn parse(&self, source: &str) -> Result<TreeSitterTree, ParseError> {
        let primary = self.parse_using(source, &self.grammar())?;
        if *self == Self::Sql && primary.has_parse_errors() {
            let sqlite = self.parse_using(source, &zippa_db_tree_sitter::LANGUAGE_SQLITE.into())?;
            if !sqlite.has_parse_errors() {
                return Ok(sqlite);
            }
        }
        Ok(primary)
    }

    fn parse_with_path(&self, source: &str, path: &Utf8Path) -> Result<TreeSitterTree, ParseError> {
        if *self == Self::Yaml && workflow::is_workflow(path) {
            let mut tree = self.parse(source)?;
            if !tree.has_parse_errors() {
                if let Some(error) = workflow::check(&tree, source) {
                    tree.set_additional_error(error);
                }
            }
            return Ok(tree);
        }
        if *self != Self::Sql {
            return self.parse(source);
        }
        let file = path.file_name().unwrap_or_default().to_ascii_lowercase();
        if file.ends_with(".sqlite.sql") {
            return self.parse_using(source, &zippa_db_tree_sitter::LANGUAGE_SQLITE.into());
        }
        if [".postgres.sql", ".pgsql", ".psql"]
            .iter()
            .any(|suffix| file.ends_with(suffix))
        {
            return self.parse_using(source, &self.grammar());
        }
        self.parse(source)
    }

    fn lift(
        &self,
        tree: &TreeSitterTree,
        source: &str,
        store: &mut CpgWriteBatch,
        file_id: FileId,
    ) -> Result<NodeId, LiftError> {
        Ok(lift::source_file(
            *self,
            tree.root_node(),
            source,
            store,
            file_id,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PARSER_FIXTURES: &[(Format, &str, &str)] = &[
        (
            Format::CSharp,
            "class Widget { int Get() => 1; }",
            "class Widget {",
        ),
        (Format::Css, ".widget { color: red; }", ".widget { color:"),
        (
            Format::CMake,
            "add_executable(widget main.c)\n",
            "add_executable(widget main.c",
        ),
        (
            Format::Hcl,
            "output \"ready\" {\n  value = true\n}\n",
            "output \"ready\" {\n  value =",
        ),
        (
            Format::Html,
            "<main><p>hello</p></main>",
            "<main><p title=\"hello",
        ),
        (Format::Kotlin, "fun get(): Int = 1\n", "fun get( {"),
        (
            Format::Make,
            "widget: main.o\n\t$(CC) -o $@ $<\n",
            "widget: $(broken\n",
        ),
        (
            Format::Php,
            "<?php function get(): int { return 1; }",
            "<?php function get( {",
        ),
        (
            Format::PowerShell,
            "function Get-Value {\n  param($InputValue)\n  $InputValue\n}\n",
            "function Get-Value {",
        ),
        (Format::Sql, "SELECT id FROM widgets;", "SELECT id FROM ("),
        (Format::Swift, "func get() -> Int { 1 }\n", "func get( {"),
        (
            Format::Yaml,
            "key: [first, second]\n",
            "key: [first, second\n",
        ),
    ];

    #[test]
    fn parses_real_syntax_and_reports_incomplete_source() {
        assert_eq!(PARSER_FIXTURES.len(), Format::ALL.len());
        for &(format, valid, invalid) in PARSER_FIXTURES {
            let tree = format.parse(valid).expect("load grammar");
            assert!(
                !tree.has_parse_errors(),
                "{format:?}: {}",
                tree.root_node().to_sexp()
            );
            let tree = format.parse(invalid).expect("load grammar");
            assert!(
                tree.has_parse_errors(),
                "{format:?}: {}",
                tree.root_node().to_sexp()
            );
        }
    }

    #[test]
    fn make_accepts_an_unterminated_final_recipe_line_without_extending_its_range() {
        let source = "widget:\n\t@echo café";
        let tree = Format::Make.parse(source).expect("load Make grammar");
        assert!(!tree.has_parse_errors());
        assert_eq!(tree.root_node().end_byte(), source.len());
        assert_eq!(
            tree.root_node().end_position(),
            Point::new(1, "\t@echo café".len())
        );
        assert!(Format::Make
            .parse("widget: $(broken")
            .expect("load Make grammar")
            .has_parse_errors());
    }

    #[test]
    fn sql_can_require_a_dialect() {
        let sqlite = "INSERT OR REPLACE INTO widgets (id) VALUES (1);";
        let pg = "SELECT DISTINCT ON (id) id FROM widgets ORDER BY id;";
        for (source, pass, fail) in [
            (sqlite, "data.sqlite.sql", "data.postgres.sql"),
            (pg, "data.postgres.sql", "data.sqlite.sql"),
        ] {
            let tree = Format::Sql
                .parse_with_path(source, Utf8Path::new(pass))
                .expect("dialect");
            assert!(!tree.has_parse_errors(), "{}", tree.root_node().to_sexp());
            let tree = Format::Sql
                .parse_with_path(source, Utf8Path::new(fail))
                .expect("dialect");
            assert!(tree.has_parse_errors(), "{}", tree.root_node().to_sexp());
            assert!(!Format::Sql
                .parse(source)
                .expect("unqualified SQL")
                .has_parse_errors());
        }
    }
}
