//! Shared language dispatch for command-line and editor scans.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use camino::Utf8Path;
use cc_frontend::{LanguageFrontend, LanguageRegistry};
use cc_frontend_cpp::{CFrontend, CppFrontend};
use cc_frontend_formats::Format;
use cc_frontend_go::GoFrontend;
use cc_frontend_python::PythonFrontend;
use cc_frontend_rust::RustFrontend;
use cc_frontend_shell::ShellFrontend;
use cc_frontend_typescript::TypescriptFrontend;

pub use cc_frontend_shell::{shell_interpreter, SHEBANG_BYTES};
pub use cc_frontend_typescript::is_tsx_extension;

type Factory = fn() -> Box<dyn LanguageFrontend>;

struct Language {
    name: &'static str,
    extensions: &'static [&'static str],
    factory: Factory,
}

const LANGUAGES: &[Language] = &[
    Language {
        name: cc_frontend_python::LANGUAGE_ID,
        extensions: cc_frontend_python::FILE_EXTENSIONS,
        factory: || Box::new(PythonFrontend::new()),
    },
    Language {
        name: cc_frontend_typescript::LANGUAGE_ID,
        extensions: cc_frontend_typescript::FILE_EXTENSIONS,
        factory: || Box::new(TypescriptFrontend::new()),
    },
    Language {
        name: cc_frontend_go::LANGUAGE_ID,
        extensions: cc_frontend_go::FILE_EXTENSIONS,
        factory: || Box::new(GoFrontend::new()),
    },
    Language {
        name: cc_frontend_rust::LANGUAGE_ID,
        extensions: cc_frontend_rust::FILE_EXTENSIONS,
        factory: || Box::new(RustFrontend::new()),
    },
    Language {
        name: cc_frontend_cpp::LANGUAGE_ID,
        extensions: cc_frontend_cpp::FILE_EXTENSIONS,
        factory: || Box::new(CppFrontend),
    },
    Language {
        name: cc_frontend_cpp::C_LANGUAGE_ID,
        extensions: cc_frontend_cpp::C_EXTENSIONS,
        factory: || Box::new(CFrontend),
    },
    Language {
        name: cc_frontend_shell::LANGUAGE_ID,
        extensions: cc_frontend_shell::FILE_EXTENSIONS,
        factory: || Box::new(ShellFrontend),
    },
];

fn for_path(path: &Utf8Path) -> Option<&'static Language> {
    let extension = path.extension()?;
    if extension == "c" {
        return LANGUAGES.iter().find(|language| language.name == "c");
    }
    LANGUAGES.iter().find(|language| {
        language
            .extensions
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(extension))
    })
}

fn format_for_path(path: &Utf8Path) -> Option<Format> {
    Format::ALL
        .iter()
        .copied()
        .find(|format| format.matches_path(path))
}

/// Build the registry used by incremental analysis.
#[must_use]
pub fn builtin_registry() -> LanguageRegistry {
    let mut registry = LanguageRegistry::new();
    for language in LANGUAGES {
        registry.register((language.factory)());
    }
    for &format in Format::ALL {
        registry.register(Box::new(format));
    }
    registry
}

/// Resolve a path to the stable language identifier used in reports.
#[must_use]
pub fn language_for_path(path: &Utf8Path) -> Option<&'static str> {
    for_path(path)
        .map(|language| language.name)
        .or_else(|| format_for_path(path).map(|format| format.language_name()))
}

/// Construct the frontend for a recognized path.
#[must_use]
pub fn frontend_for_path(path: &Utf8Path) -> Option<Box<dyn LanguageFrontend>> {
    for_path(path)
        .map(|language| (language.factory)())
        .or_else(|| {
            format_for_path(path).map(|format| Box::new(format) as Box<dyn LanguageFrontend>)
        })
}

/// Resolve a recognized path or an extensionless script with a shell shebang.
#[must_use]
pub fn language_for_source(path: &Utf8Path, prefix: &[u8]) -> Option<&'static str> {
    language_for_path(path).or_else(|| {
        (path.extension().is_none() && shell_interpreter(prefix).is_some())
            .then_some(cc_frontend_shell::LANGUAGE_ID)
    })
}

/// Construct the frontend for a recognized path or extensionless shell script.
#[must_use]
pub fn frontend_for_source(path: &Utf8Path, prefix: &[u8]) -> Option<Box<dyn LanguageFrontend>> {
    frontend_for_path(path).or_else(|| {
        (path.extension().is_none() && shell_interpreter(prefix).is_some())
            .then(|| Box::new(ShellFrontend) as Box<dyn LanguageFrontend>)
    })
}

/// Canonical names and conventional aliases for snippet analysis.
pub fn snippet_languages() -> impl Iterator<Item = &'static str> {
    LANGUAGES
        .iter()
        .map(|language| language.name)
        .chain(Format::ALL.iter().map(LanguageFrontend::language_name))
        .chain(["javascript", "tsx", "jsx", "bash"])
}

/// Resolve a language name or extension to a representative filename extension.
#[must_use]
pub fn sample_extension(language: &str) -> Option<&'static str> {
    if language.eq_ignore_ascii_case("javascript") {
        return Some("js");
    }
    if language.eq_ignore_ascii_case("c++") || language.eq_ignore_ascii_case("cpp") {
        return Some("cpp");
    }
    if language.eq_ignore_ascii_case("bash") {
        return Some("bash");
    }
    LANGUAGES
        .iter()
        .find(|entry| entry.name.eq_ignore_ascii_case(language))
        .map(|entry| entry.extensions[0])
        .or_else(|| {
            LANGUAGES
                .iter()
                .flat_map(|entry| entry.extensions.iter().copied())
                .find(|extension| extension.eq_ignore_ascii_case(language))
        })
        .or_else(|| format_sample(language))
}

fn format_sample(language: &str) -> Option<&'static str> {
    Format::ALL
        .iter()
        .find(|format| format.language_name().eq_ignore_ascii_case(language))
        .map(|format| format.file_extensions()[0])
        .or_else(|| {
            Format::ALL
                .iter()
                .flat_map(LanguageFrontend::file_extensions)
                .copied()
                .find(|extension| extension.eq_ignore_ascii_case(language))
        })
}
