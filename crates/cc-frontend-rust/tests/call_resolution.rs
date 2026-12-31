//! Integration tests for the Rust frontend's `CG_CALLS` / `REFERENCES`
//! post-passes.

use cc_cpg::{CpgWriteBatch, EdgeKind, NodeKind, Value};
use cc_frontend::query::{ast_children, ast_parent, node_kind};
use cc_frontend::{FileId, LanguageFrontend};
use cc_frontend_rust::RustFrontend;

fn lift(src: &str) -> CpgWriteBatch {
    let frontend = RustFrontend::new();
    let tree = frontend.parse(src).expect("parse");
    let mut batch = CpgWriteBatch::new();
    frontend
        .lift(&tree, src, &mut batch, FileId::new(1))
        .expect("lift");
    batch
}

fn string_prop<'a>(node: &'a cc_cpg::Node, key: &str) -> Option<&'a str> {
    node.prop(key).and_then(Value::as_str)
}

fn find_function(batch: &CpgWriteBatch, name: &str) -> cc_cpg::NodeId {
    batch
        .nodes()
        .iter()
        .find(|n| {
            matches!(n.kind, NodeKind::Function | NodeKind::Method)
                && string_prop(n, "name") == Some(name)
        })
        .unwrap_or_else(|| panic!("no function named {name}"))
        .id
}

#[test]
fn cg_calls_emitted_for_local_call() {
    let src = "\
fn callee() {}

fn caller() {
    callee();
}
";
    let batch = lift(src);
    let callee_id = find_function(&batch, "callee");
    let any_edge = batch
        .edges()
        .iter()
        .any(|e| e.kind == EdgeKind::CG_CALLS && e.to == callee_id);
    assert!(any_edge, "expected CG_CALLS edge into `callee`");
}

#[test]
fn cg_calls_strips_path_prefix() {
    // `crate::helper()` should resolve to the bare top-level `helper`
    // function via the `::`-strip.
    let src = "\
fn helper() {}

fn caller() {
    crate::helper();
}
";
    let batch = lift(src);
    let helper_id = find_function(&batch, "helper");
    let any_edge = batch
        .edges()
        .iter()
        .any(|e| e.kind == EdgeKind::CG_CALLS && e.to == helper_id);
    assert!(
        any_edge,
        "expected CG_CALLS edge to `helper` from `crate::helper()`"
    );
}

#[test]
fn closure_body_resolves_its_call_and_parameter() {
    let source = "fn helper(value: i32) -> i32 { value }
fn caller() { Some(1).map::<i32, _>(|value: i32| Some(helper(value)).unwrap_or(0)).is_some(); }";
    let batch = lift(source);
    let closure = find_function(&batch, "<closure>");
    let helper = find_function(&batch, "helper");
    let param = ast_children(&batch, closure)
        .find(|&child| node_kind(&batch, child) == Some(NodeKind::Parameter))
        .expect("closure parameter");
    let call = batch
        .nodes()
        .iter()
        .find(|node| {
            node.kind == NodeKind::Call && string_prop(node, "callee_ref") == Some("helper")
        })
        .expect("call inside closure");
    let receiver = ast_parent(&batch, call.id).expect("call argument parent");
    let chain = ast_parent(&batch, receiver).expect("chained method parent");
    assert_eq!(ast_parent(&batch, chain), Some(closure));
    assert!(batch
        .edges()
        .iter()
        .any(|e| e.kind == EdgeKind::CG_CALLS && e.from == call.id && e.to == helper));
    assert!(batch.edges().iter().any(|e| {
        e.kind == EdgeKind::REFERENCES
            && e.to == param
            && ast_parent(&batch, e.from) == Some(call.id)
    }));
}

#[test]
fn a_wrapped_method_receiver_keeps_its_nested_function_call() {
    let source = "fn allowed() -> bool { true }
fn caller() -> Option<()> { (!allowed()).then_some(()) }";
    let batch = lift(source);
    let callee = find_function(&batch, "allowed");
    assert!(batch
        .edges()
        .iter()
        .any(|edge| edge.kind == EdgeKind::CG_CALLS && edge.to == callee));
}

#[test]
fn references_emitted_for_identifier_use() {
    // Pass a function reference as an argument — the bare `helper`
    // identifier inside the call args should resolve to the top-level
    // function declaration via the default name resolver.
    let src = "\
fn helper() {}
fn apply(_fn: fn()) {}
fn caller() {
    apply(helper);
}
";
    let batch = lift(src);
    let any_ref = batch.edges().iter().any(|e| e.kind == EdgeKind::REFERENCES);
    assert!(any_ref, "expected at least one REFERENCES edge");
}

#[test]
fn unresolved_callee_emits_no_call_edge() {
    let src = "\
fn f() {
    std::process::exit(0);
}
";
    let batch = lift(src);
    let any_cg = batch.edges().iter().any(|e| e.kind == EdgeKind::CG_CALLS);
    assert!(
        !any_cg,
        "external callee `std::process::exit` should not produce a CG_CALLS edge"
    );
}
