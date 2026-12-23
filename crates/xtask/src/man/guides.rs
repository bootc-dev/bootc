//! Pure adaptations needed only by narrative section-7 manuals.
//! Discovery, validation, indexing and conversion are shared in man.rs.

use anyhow::{Context, Result, ensure};
use pulldown_cmark::{Event, Options, Parser, Tag, TagEnd};
use std::collections::{BTreeMap, BTreeSet};

/// Wrap narrative text in manual sections without changing the website source.
pub(super) fn markdown(
    name: &str,
    title: &str,
    body: &str,
    mut references: BTreeSet<String>,
    version: &str,
) -> String {
    references.extend(["**bootc**(8)".to_string(), "**bootc-docs**(7)".to_string()]);
    format!(
        "# {} 7\n\n## NAME\n\n{name} - {title}\n\n## DESCRIPTION\n\n{body}\n\n## SEE ALSO\n\n{}\n\n## VERSION\n\n{version}\n",
        name.to_ascii_uppercase(),
        references.into_iter().collect::<Vec<_>>().join(", ")
    )
}

// Use parsed spans so fences inside examples remain examples, and equivalent
// Markdown spellings (tilde fences, aligned tables) receive the same treatment.
pub(super) fn adapt_markdown(body: &str) -> Result<String> {
    let mut events = Parser::new_ext(body, Options::ENABLE_TABLES).into_offset_iter();
    let mut replacements = Vec::new();
    while let Some((event, span)) = events.next() {
        match event {
            Event::Start(Tag::CodeBlock(pulldown_cmark::CodeBlockKind::Fenced(info)))
                if info.split_whitespace().next() == Some("mermaid") =>
            {
                let raw = &body[span.clone()];
                let opening = raw.lines().next().context("Missing Mermaid fence")?.trim();
                let marker = opening.chars().next().context("Empty Mermaid fence")?;
                let width = opening.chars().take_while(|c| *c == marker).count();
                let closing = raw.lines().last().unwrap_or("").trim();
                ensure!(
                    closing.chars().count() >= width && closing.chars().all(|c| c == marker),
                    "Unclosed Mermaid code fence"
                );
                let mut diagram = String::new();
                for (event, _) in events.by_ref() {
                    match event {
                        Event::Text(text) => diagram.push_str(&text),
                        Event::End(TagEnd::CodeBlock) => break,
                        _ => (),
                    }
                }
                replacements.push((span, flowchart_as_text(&diagram)?));
            }
            Event::Start(Tag::Table(columns)) => {
                ensure!(
                    columns.len() == 2,
                    "Only two-column guide tables have a terminal representation"
                );
                let mut rows = Vec::new();
                let mut row = Vec::new();
                for (event, cell) in events.by_ref() {
                    match event {
                        Event::Start(Tag::TableCell) => row.push(body[cell].trim().to_string()),
                        Event::End(TagEnd::TableHead | TagEnd::TableRow) => {
                            ensure!(row.len() == 2, "Malformed guide table row");
                            rows.push(std::mem::take(&mut row));
                        }
                        Event::End(TagEnd::Table) => break,
                        _ => (),
                    }
                }
                let headers = rows.first().context("Missing table header")?;
                let mut text = String::new();
                for row in rows.iter().skip(1) {
                    text.push_str(&format!(
                        "- {}: {}; {}: {}\n",
                        headers[0], row[0], headers[1], row[1]
                    ));
                }
                text.push('\n');
                replacements.push((span, text));
            }
            _ => (),
        }
    }
    let mut result = body.to_string();
    for (span, replacement) in replacements.into_iter().rev() {
        result.replace_range(span, &replacement);
    }
    Ok(result)
}

fn flowchart_as_text(diagram: &str) -> Result<String> {
    // This adapter handles edge-per-line flowcharts only. Standalone node
    // declarations and other Mermaid constructs must fail rather than vanish.
    let mut lines = diagram
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    ensure!(
        lines
            .next()
            .is_some_and(|line| line.starts_with("flowchart ")),
        "Only Mermaid flowcharts have a terminal representation"
    );
    let lines: Vec<_> = lines.collect();
    let mut labels = BTreeMap::new();
    for edge in &lines {
        let (source, target) = if let Some((source, rest)) = split_outside_node_label(edge, "-. ") {
            let (label, target) = split_outside_node_label(rest, " .->")
                .with_context(|| format!("Unsupported Mermaid dotted edge: {edge}"))?;
            ensure!(!label.trim().is_empty(), "Unsupported Mermaid edge: {edge}");
            (source, target)
        } else if let Some((source, rest)) = split_outside_node_label(edge, "-->") {
            let target = if let Some(labelled) = rest.strip_prefix('|') {
                let (label, target) = labelled
                    .split_once('|')
                    .with_context(|| format!("Unsupported Mermaid branch label: {edge}"))?;
                ensure!(!label.trim().is_empty(), "Unsupported Mermaid edge: {edge}");
                target
            } else {
                rest
            };
            (source, target)
        } else {
            continue;
        };
        for node in [source, target] {
            let (id, label) = node_parts(node)?;
            if let Some(label) = label {
                labels.insert(id, label);
            }
        }
    }

    let mut text = String::from("Edges and connections:\n\n");
    for edge in lines {
        if let Some((source, rest)) = split_outside_node_label(edge, "-. ") {
            let (label, target) = split_outside_node_label(rest, " .->")
                .with_context(|| format!("Unsupported Mermaid dotted edge: {edge}"))?;
            ensure!(
                !label.trim().is_empty(),
                "Unsupported Mermaid dotted edge: {edge}"
            );
            text.push_str(&format!(
                "- {} -. {} .-> {}\n",
                node_label(source, &labels)?,
                label.trim(),
                node_label(target, &labels)?
            ));
        } else if let Some((source, rest)) = split_outside_node_label(edge, "-->") {
            let (branch, target) = if let Some(labelled) = rest.strip_prefix('|') {
                let (label, target) = labelled
                    .split_once('|')
                    .with_context(|| format!("Unsupported Mermaid branch label: {edge}"))?;
                ensure!(!label.trim().is_empty(), "Unsupported Mermaid edge: {edge}");
                (Some(label.trim()), target)
            } else {
                (None, rest)
            };
            let source = node_label(source, &labels)?;
            let target = node_label(target, &labels)?;
            match branch {
                Some(label) => text.push_str(&format!("- {source} --{label}--> {target}\n")),
                None => text.push_str(&format!("- {source} --> {target}\n")),
            }
        } else if let Some(parts) = split_all_outside_node_labels(edge, "---") {
            let nodes: Vec<_> = parts
                .into_iter()
                .map(legacy_node_label)
                .collect::<Option<_>>()
                .context("Unsupported Mermaid node syntax")?;
            ensure!(nodes.len() >= 2, "Unsupported Mermaid edge: {edge}");
            text.push_str(&format!("- {}\n", nodes.join(" — ")));
        } else {
            anyhow::bail!("Unsupported Mermaid edge: {edge}");
        }
    }
    text.push('\n');
    Ok(text)
}

// Mermaid node labels may contain connector-like text. Only recognize edge
// tokens after leaving a supported square- or curly-bracket node label.
fn split_outside_node_label<'a>(line: &'a str, token: &str) -> Option<(&'a str, &'a str)> {
    let index = outside_node_label_tokens(line, token).into_iter().next()?;
    Some((&line[..index], &line[index + token.as_bytes().len()..]))
}

fn split_all_outside_node_labels<'a>(line: &'a str, token: &str) -> Option<Vec<&'a str>> {
    let indices = outside_node_label_tokens(line, token);
    if indices.is_empty() {
        return None;
    }
    let mut parts = Vec::with_capacity(indices.len() + 1);
    let mut start = 0;
    for index in indices {
        parts.push(&line[start..index]);
        start = index + token.as_bytes().len();
    }
    parts.push(&line[start..]);
    Some(parts)
}

fn outside_node_label_tokens(line: &str, token: &str) -> Vec<usize> {
    let mut closing = None;
    let mut quoted = false;
    let mut in_branch_label = false;
    let mut indices = Vec::new();
    for (index, character) in line.char_indices() {
        if let Some(end) = closing {
            if character == '"' {
                quoted = !quoted;
            } else if !quoted && character == end {
                closing = None;
            }
            continue;
        }
        if character == '|' {
            in_branch_label = !in_branch_label;
            continue;
        }
        if in_branch_label {
            continue;
        }
        match character {
            '[' => closing = Some(']'),
            '{' => closing = Some('}'),
            _ if line[index..].starts_with(token) => indices.push(index),
            _ => (),
        }
    }
    indices
}

fn legacy_node_label(node: &str) -> Option<String> {
    let node = node.trim();
    if let Some((_, label)) = node.split_once("[\"") {
        label.strip_suffix("\"]").map(str::to_string)
    } else if !node.is_empty()
        && node
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/'))
    {
        Some(node.to_string())
    } else {
        None
    }
}

fn node_parts(node: &str) -> Result<(String, Option<String>)> {
    let node = node.trim();
    let id_end = node
        .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '/'))
        .unwrap_or(node.as_bytes().len());
    let (id, label) = node.split_at(id_end);
    ensure!(!id.is_empty(), "Unsupported Mermaid node syntax: {node}");
    if label.is_empty() {
        return Ok((id.to_string(), None));
    }
    let label = if let Some(label) = label.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        label
    } else if let Some(label) = label.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        label
    } else {
        anyhow::bail!("Unsupported Mermaid node syntax: {node}");
    };
    let label = label
        .strip_prefix('"')
        .and_then(|label| label.strip_suffix('"'))
        .unwrap_or(label);
    ensure!(!label.is_empty(), "Unsupported Mermaid node syntax: {node}");
    Ok((id.to_string(), Some(label.to_string())))
}

fn node_label(node: &str, labels: &BTreeMap<String, String>) -> Result<String> {
    let (id, label) = node_parts(node)?;
    Ok(label.or_else(|| labels.get(&id).cloned()).unwrap_or(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagrams_and_tables_have_terminal_text() {
        let input = "```mermaid\nflowchart TD\nbootc --- image[\"containers/storage\"]\n```\n\n| Mode | Method |\n|---|---|\n| `to-disk` | UUID |\n";
        let output = adapt_markdown(input).unwrap();
        assert!(output.contains("bootc — containers/storage"));
        assert!(output.contains("Mode: `to-disk`; Method: UUID"));
        assert!(!output.contains("```mermaid"));
        assert_eq!(
            adapt_markdown(&input.replace("```", "~~~~")).unwrap(),
            output
        );
        assert_eq!(
            adapt_markdown(&input.replace("|---|---|", "| :--- | ---: |")).unwrap(),
            output
        );
        let example = "````markdown\n```mermaid\nnot a real diagram\n```\n````\n";
        assert_eq!(adapt_markdown(example).unwrap(), example);
        for bad in [
            "```mermaid\nsequenceDiagram\nA->>B: hello\n```\n",
            "```mermaid\nflowchart TD\nA -->|label B\n```\n",
            "```mermaid\nflowchart TD\nA --- B\n",
            "```mermaid\nflowchart TD\nA -. label -> B\n```\n",
            "```mermaid\nflowchart TD\nA ==> B\n```\n",
            "```mermaid\nflowchart TD\nX[Optional]\n```\n",
        ] {
            assert!(adapt_markdown(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn flowcharts_preserve_direction_and_branch_labels() {
        let input = "```mermaid\nflowchart TD\nA[Install] --> B{Compatible?}\nB -->|No| X[Reject options]\nB -->|Yes| C[Mount image]\nC -. per-path rules .-> S{Path case}\n```\n";
        let output = adapt_markdown(input).unwrap();
        assert!(output.contains("Edges and connections:"));
        for expected in [
            "- Install --> Compatible?",
            "- Compatible? --No--> Reject options",
            "- Compatible? --Yes--> Mount image",
            "- Mount image -. per-path rules .-> Path case",
        ] {
            assert!(
                output.contains(expected),
                "missing {expected:?} in:\n{output}"
            );
        }
    }

    #[test]
    fn connector_like_text_in_node_labels_is_not_an_edge() {
        let input =
            "```mermaid\nflowchart TD\nA[\"Install --> before reboot\"] --> B[Ready]\n```\n";
        let output = adapt_markdown(input).unwrap();
        assert!(output.contains("- Install --> before reboot --> Ready"));
        assert!(output.contains("Edges and connections:"));
    }
}
