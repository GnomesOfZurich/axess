//! The workspace README's quick start is the facade README's. The facade's
//! doc-tests compile the facade README's quick start; the workspace README
//! is in no crate, so nothing compiles its copy. Holding the two to the same
//! manifest lines and the same code keeps that copy compiling too. Comment
//! lines may differ: each page explains the code in its own words.

/// The body of the first fenced block whose info string is `info`.
fn fenced<'a>(name: &str, readme: &'a str, info: &str) -> Vec<&'a str> {
    let open = format!("```{info}");
    let mut lines = readme.lines().skip_while(|line| line.trim_end() != open);
    assert!(lines.next().is_some(), "{name} has no {open} block");
    lines.take_while(|line| line.trim_end() != "```").collect()
}

/// The lines that are code, without the comment lines.
fn code<'a>(lines: &[&'a str]) -> Vec<&'a str> {
    lines
        .iter()
        .copied()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect()
}

fn the_quick_starts_agree(workspace: &str, facade: &str) {
    let (w, f) = ("README.md", "axess/README.md");
    assert_eq!(
        fenced(w, workspace, "toml"),
        fenced(f, facade, "toml"),
        "the quick starts' manifests differ"
    );
    assert_eq!(
        code(&fenced(w, workspace, "rust,no_run")),
        code(&fenced(f, facade, "rust,no_run")),
        "the quick starts' code differs"
    );
}

#[test]
fn the_workspace_readme_quick_start_is_the_one_the_facade_compiles() {
    the_quick_starts_agree(
        include_str!("../../README.md"),
        include_str!("../README.md"),
    );
}
