//! Guards on the lab's own files that need no container, so they run in the
//! ordinary suite rather than only when the lab does.

use crate::common::LAB_TSIG_SECRET;

fn read(path: &str) -> String {
    std::fs::read_to_string(format!("{}/{path}", env!("CARGO_MANIFEST_DIR")))
        .unwrap_or_else(|error| panic!("{path}: {error}"))
}

/// The runtime stage: everything from the last `FROM`.
fn runtime_stage(containerfile: &str) -> &str {
    let start = containerfile.rfind("\nFROM ").map_or(0, |index| index + 1);
    &containerfile[start..]
}

/// The logical lines (backslash continuations joined) that start with one of
/// `prefixes`, comments dropped.
fn instructions(stage: &str, prefixes: &[&str]) -> Vec<String> {
    let mut joined = Vec::new();
    let mut current = String::new();
    for line in stage
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
    {
        let line = line.trim();
        if let Some(head) = line.strip_suffix('\\') {
            current.push_str(head.trim_end());
            current.push(' ');
        } else {
            current.push_str(line);
            joined.push(std::mem::take(&mut current));
        }
    }
    joined
        .into_iter()
        .filter(|line| prefixes.iter().any(|prefix| line.starts_with(prefix)))
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

/// The packages an `apt-get install` line names.
fn packages(stage: &str) -> Vec<String> {
    instructions(stage, &["RUN apt-get"])
        .iter()
        .flat_map(|line| {
            line.split("--no-install-recommends")
                .nth(1)
                .unwrap_or("")
                .split("&&")
                .next()
                .unwrap_or("")
                .split_whitespace()
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .collect()
}

/// `proxy.Containerfile` restates the root Containerfile's runtime stage
/// rather than layering on the published image (its header says why), so the
/// two can drift apart without anything failing: the lab would then test an
/// image other than the one released. The base, the user and its
/// directories, and how the binary starts must match, and the lab may only
/// add packages.
#[test]
fn the_lab_image_restates_the_released_runtime_stage() {
    let root = read("Containerfile");
    let lab = read("tests/e2e/proxy.Containerfile");
    let (root, lab) = (runtime_stage(&root), runtime_stage(&lab));

    for prefixes in [
        &["FROM "][..],
        &["RUN groupadd"],
        &["WORKDIR ", "USER ", "ENTRYPOINT ", "CMD "],
    ] {
        assert_eq!(
            instructions(root, prefixes),
            instructions(lab, prefixes),
            "tests/e2e/proxy.Containerfile has drifted from the root Containerfile's \
             runtime stage ({prefixes:?})"
        );
    }

    let lab_packages = packages(lab);
    for package in packages(root) {
        assert!(
            lab_packages.contains(&package),
            "the released image installs `{package}` and the lab image does not"
        );
    }
}

/// The lab's nameserver and every client sign with one TSIG secret, spelled
/// once in Rust and once in `bind/named.conf`.
#[test]
fn the_lab_tsig_secret_is_the_one_bind_holds() {
    let named = read("tests/e2e/bind/named.conf");
    assert!(
        named.contains(&format!("secret \"{LAB_TSIG_SECRET}\"")),
        "tests/e2e/bind/named.conf does not hold LAB_TSIG_SECRET"
    );
}
