//! Parse statically selected GitHub Actions scripts using the workflow's shell.

use camino::Utf8Path;
use cc_cpg::Position;
use cc_frontend::lift_helpers::{position_from_ts_range, syntax_list_entries};
use cc_frontend::{LanguageFrontend, ParseError, ParseErrorKind, TreeSitterTree};
use cc_frontend_python::PythonFrontend;
use cc_frontend_shell::{check_posix, ShellFrontend};
use tree_sitter::{Node, Point};
use yaml_rust2::{Yaml, YamlLoader};

use crate::Format;

pub fn is_workflow(path: &Utf8Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let workflow = parent.file_name() == Some("workflows")
        && parent.parent().and_then(Utf8Path::file_name) == Some(".github");
    workflow || matches!(path.file_name(), Some("action.yml" | "action.yaml"))
}

pub fn check(tree: &TreeSitterTree, source: &str) -> Option<ParseError> {
    let document = match YamlLoader::load_from_str(source) {
        Ok(documents) => documents.into_iter().next()?,
        Err(_) => {
            return Some(parse_error(
                "workflow YAML",
                "Workflow YAML could not be decoded.",
                Position::start_of_file(),
            ))
        }
    };
    let root = child_mapping(first_kind(tree.root_node(), "document")?)?;
    if let Some(jobs) = value_under(root, source, "jobs").and_then(child_mapping) {
        for (key, value) in pairs(jobs) {
            let Some(job) = child_mapping(value) else {
                continue;
            };
            let Some(name) = key_name(key, source) else {
                continue;
            };
            let data = &document["jobs"][name.as_str()];
            let default_shell = default_shell(data).or_else(|| default_shell(&document));
            let default_shell = default_shell.or_else(|| job_shell(data));
            if let Some(error) = check_steps(job, data, default_shell, source) {
                return Some(error);
            }
        }
    }
    let runs = value_under(root, source, "runs").and_then(child_mapping)?;
    check_steps(runs, &document["runs"], None, source)
}

fn default_shell(data: &Yaml) -> Option<&str> {
    data["defaults"]["run"]["shell"].as_str()
}

fn job_shell(job: &Yaml) -> Option<&'static str> {
    let runner = job["runs-on"].as_str()?;
    runner_shell(runner).or_else(|| matrix_shell(&job["strategy"]["matrix"], runner))
}

fn matrix_shell(matrix: &Yaml, expression: &str) -> Option<&'static str> {
    let axis = expression
        .strip_prefix("${{")?
        .strip_suffix("}}")?
        .trim()
        .strip_prefix("matrix.")?;
    if !matrix["include"].is_badvalue() || !matrix["exclude"].is_badvalue() {
        return None;
    }
    let runners = matrix[axis].as_vec()?;
    let mut shells = runners.iter().map(|entry| runner_shell(entry.as_str()?));
    let shell = shells.next()??;
    shells
        .all(|candidate| candidate == Some(shell))
        .then_some(shell)
}

fn runner_shell(os: &str) -> Option<&'static str> {
    if os.starts_with("ubuntu-") || os.starts_with("macos-") {
        return Some("bash");
    }
    if os.starts_with("windows-") {
        return Some("pwsh");
    }
    None
}

fn check_steps(
    scope: Node<'_>,
    data: &Yaml,
    default_shell: Option<&str>,
    source: &str,
) -> Option<ParseError> {
    let sequence = value_under(scope, source, "steps")?;
    let sequence = unwrap_container(sequence)?;
    let entries = syntax_list_entries(sequence);
    for (index, step) in entries.enumerate() {
        let Some(step) = child_mapping(step) else {
            continue;
        };
        let run = &data["steps"][index]["run"];
        let Some(script) = run.as_str() else {
            continue;
        };
        let Some(anchor) = value_under(step, source, "run") else {
            continue;
        };
        let shell = data["steps"][index]["shell"].as_str().or(default_shell);
        let Some(shell) = shell.and_then(|shell| shell.split_whitespace().next()) else {
            continue;
        };
        if let Some(error) = check_script(shell, script, anchor, source) {
            return Some(error);
        }
    }
    None
}

fn check_script(shell: &str, script: &str, anchor: Node<'_>, source: &str) -> Option<ParseError> {
    let parser: &dyn LanguageFrontend = match shell {
        "bash" | "sh" => &ShellFrontend,
        "pwsh" | "powershell" => &Format::PowerShell,
        "python" => &PythonFrontend::new(),
        _ => return None,
    };
    let masked = mask_expressions(script);
    let mut tree = match parser.parse(&masked) {
        Ok(tree) => tree,
        Err(error) => {
            return Some(parse_error(
                error.language,
                "Could not parse workflow run block.",
                position_from_ts_range(anchor.range()),
            ))
        }
    };
    if shell == "sh" {
        check_posix(&mut tree, &masked);
    }
    if let Some(error) = tree.additional_error() {
        let point = Point::new(
            error.position.line.saturating_sub(1) as usize,
            error.position.column.saturating_sub(1) as usize,
        );
        return Some(parse_error(
            error.language,
            &error.source_excerpt,
            script_location(anchor, point, source),
        ));
    }
    let point = first_error(tree.root_node())?.start_position();
    let site = script_location(anchor, point, source);
    Some(parse_error(
        parser.language_name(),
        "Malformed script in workflow run block.",
        site,
    ))
}

fn mask_expressions(script: &str) -> String {
    let mut bytes = script.as_bytes().to_vec();
    let mut offset = 0;
    while let Some(open) = script[offset..].find("${{") {
        let start = offset + open;
        let rest = &script[start + 3..];
        let mut quoted = false;
        let close = rest.char_indices().find_map(|(index, ch)| {
            if ch == '\'' {
                quoted = !quoted;
            }
            (!quoted && rest[index..].starts_with("}}")).then_some(index)
        });
        let Some(close) = close else {
            break;
        };
        offset = start + 3 + close + 2;
        for byte in &mut bytes[start..offset] {
            if *byte != b'\n' && *byte != b'\r' {
                *byte = b'x';
            }
        }
    }
    String::from_utf8(bytes).expect("masking replaces complete UTF-8 spans")
}

fn script_location(anchor: Node<'_>, point: Point, source: &str) -> Position {
    let start = position_from_ts_range(anchor.range());
    let raw = &source[anchor.byte_range()];
    if raw.starts_with('|') {
        return literal_location(raw, point, start).unwrap_or(start);
    }
    if raw.lines().count() == 1
        && !raw.contains('\\')
        && !raw.contains("''")
        && !raw.starts_with('*')
    {
        let quote = usize::from(raw.starts_with(['\'', '"']));
        let column = point.column.saturating_add(quote).min(raw.len());
        let column = u32::try_from(column).unwrap_or(u32::MAX);
        return Position::new(
            start.line,
            start.column.saturating_add(column),
            start.offset.saturating_add(column),
        );
    }
    start
}

fn literal_location(raw: &str, point: Point, start: Position) -> Option<Position> {
    let (header, body) = raw.split_once('\n')?;
    let mut lines = body.split_inclusive('\n');
    let preceding = lines.by_ref().take(point.row).map(str::len).sum::<usize>();
    let line = lines.next()?.trim_end_matches(['\r', '\n']);
    let indent = body
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.len() - line.trim_start_matches(' ').len())
        .min()
        .unwrap_or(0);
    let column = indent.saturating_add(point.column).min(line.len());
    let line_distance = u32::try_from(point.row + 1).ok()?;
    let offset = u32::try_from(header.len() + 1 + preceding + column).ok()?;
    Some(Position::new(
        start.line.checked_add(line_distance)?,
        u32::try_from(column + 1).ok()?,
        start.offset.checked_add(offset)?,
    ))
}

fn first_error(root: Node<'_>) -> Option<Node<'_>> {
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if node.is_error() || node.is_missing() {
            return Some(node);
        }
        if node.has_error() {
            pending.extend(
                (0..node.child_count())
                    .rev()
                    .filter_map(|index| node.child(index)),
            );
        }
    }
    None
}

fn first_kind<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    syntax_list_entries(node).find(|child| child.kind() == kind)
}

fn unwrap_container(node: Node<'_>) -> Option<Node<'_>> {
    if matches!(
        node.kind(),
        "block_node" | "flow_node" | "block_sequence_item" | "document"
    ) {
        return syntax_list_entries(node).find(|child| {
            matches!(
                child.kind(),
                "block_mapping"
                    | "flow_mapping"
                    | "block_sequence"
                    | "flow_sequence"
                    | "block_node"
                    | "flow_node"
            )
        });
    }
    Some(node)
}

fn child_mapping(mut node: Node<'_>) -> Option<Node<'_>> {
    while !matches!(node.kind(), "block_mapping" | "flow_mapping") {
        let child = unwrap_container(node)?;
        if child == node {
            return None;
        }
        node = child;
    }
    Some(node)
}

fn pairs(mapping: Node<'_>) -> impl Iterator<Item = (Node<'_>, Node<'_>)> {
    syntax_list_entries(mapping).filter_map(|child| {
        Some((
            child.child_by_field_name("key")?,
            child.child_by_field_name("value")?,
        ))
    })
}

fn key_name(node: Node<'_>, source: &str) -> Option<String> {
    let docs = YamlLoader::load_from_str(&source[node.byte_range()]).ok()?;
    docs.first()?.as_str().map(str::to_owned)
}

fn value_under<'a>(mapping: Node<'a>, source: &str, name: &str) -> Option<Node<'a>> {
    pairs(mapping).find_map(|(key, value)| {
        let raw = &source[key.byte_range()];
        (raw == name
            || (raw.starts_with(['\'', '"']) && key_name(key, source).as_deref() == Some(name)))
        .then_some(value)
    })
}

fn parse_error(language: &'static str, message: &str, position: Position) -> ParseError {
    ParseError::new(
        language,
        message,
        position,
        ParseErrorKind::IncompletePartial,
    )
}
