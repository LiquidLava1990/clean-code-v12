//! Language dispatch shared with the editor.

use camino::Utf8Path;

pub use cc_frontends::{
    frontend_for_path, frontend_for_source, is_tsx_extension as extension_is_tsx,
    language_for_path, sample_extension, shell_interpreter, snippet_languages,
};

/// Whether the kernel can parse and lift the given path.
#[must_use]
pub fn is_supported_extension(path: &Utf8Path) -> bool {
    language_for_path(path).is_some()
}
