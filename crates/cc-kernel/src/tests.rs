//! Integration tests for [`crate::Kernel`].
//!
//! Each test builds an isolated [`tempfile::TempDir`] repo so the
//! `.gitignore` semantics in `ignore::WalkBuilder` apply faithfully.

use camino::{Utf8Path, Utf8PathBuf};
use cc_config::Config;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

use crate::Kernel;

/// Convenience: build a temp repo, write `files`, and return the root
/// as `Utf8PathBuf`.
fn make_repo(files: &[(&str, &str)]) -> (TempDir, Utf8PathBuf) {
    let dir = TempDir::new().expect("tempdir");
    for (rel, contents) in files {
        let abs = dir.path().join(rel);
        if let Some(parent) = abs.parent() {
            fs::create_dir_all(parent).expect("mkdir");
        }
        fs::write(&abs, contents).expect("write");
    }
    let root = Utf8PathBuf::from_path_buf(dir.path().to_path_buf()).expect("tempdir path is utf8");
    (dir, root)
}

/// 100-LOC Python function — known to trip `R-FN-LEN` (`cc.shape.fn_length`).
fn long_python_function() -> String {
    let mut body = String::from("def long_function(x):\n");
    for i in 0..120 {
        body.push_str(&format!("    y_{i} = x + {i}\n"));
    }
    body.push_str("    return y_0\n");
    body
}

fn default_config(root: &Path) -> Config {
    let utf8 = Utf8PathBuf::from_path_buf(root.to_path_buf()).expect("utf8");
    Config::default_for_repo(&utf8)
}

#[test]
fn comments_leave_parameter_and_argument_slots_unchanged() {
    use cc_cpg::{CpgWriteBatch, NodeKind, Value};
    use cc_frontend::FileId;

    let cases = [
        ("sample.py", "def check(a, # param\n          b, c, d, e):\n    return report(a, # arg\n                  b, c, d, e)\n"),
        ("sample.js", "function check(a, /* param */ b, c, d, e) { return report(a, /* arg */ b, c, d, e); }"),
        ("sample.ts", "function check(a: number, /* param */ b: number, c: number, d: number, e: number) { return report(a, /* arg */ b, c, d, e); }"),
        ("sample.go", "package sample\nfunc check(a, /* param */ b, c, d, e int) int { return report(a, /* arg */ b, c, d, e) }"),
        ("sample.rs", "fn check(#[allow(unused_variables)] a: i32, /* param */ b: i32, c: i32, d: i32, e: i32) -> i32 { report(a, /* arg */ b, c, d, e) }"),
        ("sample.cpp", "int check(int a, /* param */ int b, int c, int d, int e) { return report(a, /* arg */ b, c, d, e); }"),
    ];
    for (file, source) in cases {
        let path = Utf8Path::new(file);
        let frontend = crate::frontend_for_path(path).expect("frontend");
        let tree = frontend
            .parse_with_extension(source, path.extension())
            .expect("parse");
        assert!(!tree.has_parse_errors(), "{file}");
        let mut batch = CpgWriteBatch::new();
        frontend
            .lift(&tree, source, &mut batch, FileId::new(1))
            .expect("lift");
        let positions: Vec<_> = batch
            .nodes()
            .iter()
            .filter(|node| node.kind == NodeKind::Parameter)
            .map(|node| node.prop("position"))
            .collect();
        let expected: Vec<_> = (0..5).map(Value::Uint).collect();
        assert_eq!(
            positions,
            expected.iter().map(Some).collect::<Vec<_>>(),
            "{file}"
        );
        let call = batch.nodes().iter().find(|node| {
            node.kind == NodeKind::Call
                && node.prop("callee_ref").and_then(Value::as_str) == Some("report")
        });
        assert_eq!(
            call.and_then(|node| node.prop("arg_count")),
            Some(&Value::Uint(5)),
            "{file}"
        );
    }
}

#[test]
fn long_python_function_fires_at_least_one_finding() {
    let (_dir, root) = make_repo(&[("offender.py", &long_python_function())]);
    let cfg = default_config(root.as_std_path());
    let mut kernel = Kernel::new(cfg).expect("kernel new");
    kernel.with_default_packs().expect("default packs");

    let report = kernel.run(&root).expect("run");
    assert!(
        report.files_scanned >= 1,
        "scanned: {}",
        report.files_scanned
    );
    // We allow for either fn_length or other shape rules to fire — the
    // contract is "at least one finding on a 120-line function".
    assert!(
        !report.findings.is_empty(),
        "expected ≥1 finding on a 120-line python function; got 0"
    );
    assert!(
        report.score.score < 100,
        "expected score < 100 with findings, got {}",
        report.score.score
    );
}

#[test]
fn empty_repo_scores_perfect() {
    let (_dir, root) = make_repo(&[]);
    let cfg = default_config(root.as_std_path());
    let mut kernel = Kernel::new(cfg).expect("kernel new");
    kernel.with_default_packs().expect("default packs");

    let report = kernel.run(&root).expect("run");
    assert_eq!(report.files_scanned, 0);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    assert_eq!(report.score.score, 100);
}

#[test]
fn unsupported_extension_is_skipped() {
    let (_dir, root) = make_repo(&[("note.foo", "this is not source\n")]);
    let cfg = default_config(root.as_std_path());
    let mut kernel = Kernel::new(cfg).expect("kernel new");
    kernel.with_default_packs().expect("default packs");

    let report = kernel.run(&root).expect("run");
    assert_eq!(report.files_scanned, 0);
    assert!(
        report.files_skipped >= 1,
        "expected ≥1 skipped, got {}",
        report.files_skipped
    );
    assert!(report.findings.is_empty());
}

#[test]
fn extensionless_shell_script_is_scanned_by_its_shebang() {
    let (_dir, root) = make_repo(&[
        ("bin/deploy", "#!/usr/bin/env bash\necho ready\n"),
        ("bin/notes", "plain text without an interpreter line\n"),
    ]);
    let cfg = default_config(root.as_std_path());
    let mut kernel = Kernel::new(cfg).expect("kernel new");
    kernel.with_default_packs().expect("default packs");

    let report = kernel.run(&root).expect("run");
    assert_eq!(report.files_scanned, 1, "only the shebang script is source");
}

#[test]
fn github_workflows_are_scanned_but_other_hidden_trees_are_not() {
    let (_dir, root) = make_repo(&[
        (".github/workflows/ci.yml", "on: push\njobs: {}\n"),
        (".cache/generated.py", &long_python_function()),
    ]);
    let cfg = default_config(root.as_std_path());
    let mut kernel = Kernel::new(cfg).expect("kernel new");
    kernel.with_default_packs().expect("default packs");

    let report = kernel.run(&root).expect("run");
    assert_eq!(report.files_scanned, 1, "the workflow file is scanned");
    assert!(
        report
            .findings
            .iter()
            .all(|finding| !finding.location.file.as_str().contains(".cache")),
        "hidden trees stay out of the scan"
    );
}

#[test]
fn gitignore_excludes_violator() {
    let (_dir, root) = make_repo(&[
        (".gitignore", "ignored.py\n"),
        ("ignored.py", &long_python_function()),
    ]);
    let cfg = default_config(root.as_std_path());
    let mut kernel = Kernel::new(cfg).expect("kernel new");
    kernel.with_default_packs().expect("default packs");

    let report = kernel.run(&root).expect("run");
    // .gitignore is honored only when the directory is a git repo OR
    // when ignore::WalkBuilder detects the file standalone — which it
    // does via `add_ignore`. Either way, the violating file should not
    // be scanned.
    assert_eq!(
        report.files_scanned, 0,
        "ignored.py should have been gitignored, files_scanned = {}",
        report.files_scanned
    );
    assert!(report.findings.is_empty());
}
