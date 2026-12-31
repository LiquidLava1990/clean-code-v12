//! Thin wrapper around `tree_sitter::Tree`.
//!
//! Frontends should never expose raw `tree_sitter::Tree` to consumers — the
//! kernel must remain agnostic of the parsing backend so we can swap to a
//! native Rust parser later without rippling through the API surface.

use tree_sitter::{Node as TsNode, Tree as RawTree, TreeCursor};

use crate::ParseError;

/// Stable identifier for the language a tree was parsed with.
///
/// Matches `LanguageFrontend::language_name()` of the producing frontend so
/// tooling can route a tree back to its frontend without a registry lookup.
pub type LanguageId = &'static str;

/// Owned tree-sitter parse tree, tagged with its producing language.
#[derive(Debug)]
pub struct TreeSitterTree {
    inner: RawTree,
    language: LanguageId,
    additional_error: Option<ParseError>,
}

impl TreeSitterTree {
    /// Wrap a raw tree-sitter `Tree` with its producing language id.
    ///
    /// Frontends call this from their `parse` impl. The wrapper takes
    /// ownership; downstream consumers borrow nodes via [`Self::root_node`]
    /// or walk via [`Self::walk`].
    #[must_use]
    pub fn new(inner: RawTree, language: LanguageId) -> Self {
        Self {
            inner,
            language,
            additional_error: None,
        }
    }

    /// Root node of the parsed tree.
    #[must_use]
    pub fn root_node(&self) -> TsNode<'_> {
        self.inner.root_node()
    }

    /// Owned cursor positioned at the root.
    #[must_use]
    pub fn walk(&self) -> TreeCursor<'_> {
        self.inner.walk()
    }

    /// Stable language id. Matches `LanguageFrontend::language_name`.
    #[must_use]
    pub const fn language_id(&self) -> LanguageId {
        self.language
    }

    /// Borrow the underlying tree-sitter tree.
    ///
    /// Escape hatch for in-tree frontends only — external code should
    /// prefer [`Self::root_node`] / [`Self::walk`].
    #[must_use]
    pub const fn raw(&self) -> &RawTree {
        &self.inner
    }

    /// `true` when tree-sitter encountered any `ERROR` or `MISSING` node
    /// during parse — the source did not produce a clean syntax tree.
    ///
    /// Used by `cc fix` to verify autofix edits round-trip through the
    /// parser without corrupting the source. `tree.root_node().has_error()`
    /// is the canonical tree-sitter recovery signal: it returns `true`
    /// whenever any descendant carries the `ERROR` or `MISSING` flag,
    /// even when the parser completes.
    #[must_use]
    pub fn has_parse_errors(&self) -> bool {
        self.inner.root_node().has_error() || self.additional_error.is_some()
    }

    /// Attach the first syntax failure reported by path-aware validation.
    pub fn set_additional_error(&mut self, error: ParseError) {
        self.additional_error = Some(error);
    }

    /// Read the syntax failure reported outside the primary grammar.
    #[must_use]
    pub fn additional_error(&self) -> Option<&ParseError> {
        self.additional_error.as_ref()
    }
}
