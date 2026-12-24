// SPDX-License-Identifier: MIT
//! Strict persistent-system user-unit subset for the five-role fixture.

use std::collections::{BTreeMap, BTreeSet};

use super::{MAINS, SERVICES, UNIT_DIRS, unit_path};
use crate::loader_preflight::{
    Budget, Status, metadata,
    root::{Leaves, Root},
};

const TARGET: &str = "gamescope-session.target";
const MAX_ENTRIES: usize = 64;
const MAX_UNIT: u64 = 16 * 1024;

type Check<T> = Result<T, &'static str>;

fn directory(root: &Root, path: &str, budget: &mut Budget) -> Check<Option<rustix::fs::Dir>> {
    match root.unit_directory(path, budget) {
        Ok(dir) => Ok(Some(dir)),
        Err(Status::Missing) => Ok(None),
        Err(_) => Err("unit_path"),
    }
}

fn names(dir: rustix::fs::Dir) -> Check<Vec<String>> {
    let mut names = Vec::new();
    for entry in dir {
        let entry = entry.map_err(|_| "unit_path")?;
        let name = entry.file_name().to_str().map_err(|_| "unit_path")?;
        if matches!(name, "." | "..") {
            continue;
        }
        if names.len() >= MAX_ENTRIES
            || name.len() > 96
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        {
            return Err("unit_path");
        }
        names.push(name.to_owned());
    }
    Ok(names)
}

fn unit_file(root: &Root, dir: &str, suffix: &str, budget: &mut Budget) -> Check<Option<String>> {
    let path = format!("{dir}/{suffix}");
    match root.resolve(&path, Leaves::Unit { suffix }, budget) {
        Err(Status::Missing) => Ok(None),
        Err(Status::Masked) => Ok(Some(String::new())),
        Err(_) => Err("unit_path"),
        Ok(node) => {
            if node.len > MAX_UNIT {
                return Err("unit_size");
            }
            String::from_utf8(
                metadata::read(&node, 0, node.len as usize, budget).map_err(|_| "unit_size")?,
            )
            .map(Some)
            .map_err(|_| "unit_syntax")
        }
    }
}

fn effective(root: &Root, unit: &str, budget: &mut Budget) -> Check<Vec<String>> {
    let mut main = None;
    for dir in UNIT_DIRS.iter().rev() {
        main = unit_file(root, dir, unit, budget)?;
        if main.is_some() {
            break;
        }
    }
    let main = main.ok_or("unit_missing")?;
    if main.is_empty() {
        return Err("unit_masked");
    }
    let kind = unit.rsplit_once('.').ok_or("unit_syntax")?.1;
    let stem = unit.rsplit_once('-').map(|(stem, _)| stem);
    let mut winners = BTreeMap::new();
    for dir in UNIT_DIRS {
        if directory(root, &format!("{dir}/{kind}.d"), budget)?.is_some()
            || (if let Some(stem) = stem {
                directory(root, &format!("{dir}/{stem}-.{kind}.d"), budget)?.is_some()
            } else {
                false
            })
        {
            return Err("unsupported_override");
        }
        if let Some(folder) = directory(root, &format!("{dir}/{unit}.d"), budget)? {
            for name in names(folder)? {
                if name.ends_with(".conf") {
                    winners.insert(name, *dir);
                }
            }
        }
    }
    if winners.len() > MAX_ENTRIES {
        return Err("unit_size");
    }
    let mut files = vec![main];
    for (name, dir) in winners {
        // A higher same-name mask suppresses that drop-in, not the main unit.
        let content =
            unit_file(root, dir, &format!("{unit}.d/{name}"), budget)?.ok_or("unit_path")?;
        files.push(content);
    }
    Ok(files)
}

#[derive(Default)]
struct Parsed {
    exec: Vec<String>,
    edges: BTreeSet<String>,
}

fn directives(files: Vec<String>, target: bool) -> Check<Parsed> {
    let mut output = Parsed::default();
    for text in files {
        if text
            .bytes()
            .any(|byte| !(byte.is_ascii_graphic() || matches!(byte, b' ' | b'\t' | b'\n' | b'\r')))
        {
            return Err("unit_syntax");
        }
        let mut section = "";
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with(['#', ';']) {
                continue;
            }
            if line.ends_with('\\') {
                return Err("unsupported_override");
            }
            if line.starts_with('[') {
                if line != "[Unit]" && (target || line != "[Service]") {
                    return Err("unsupported_override");
                }
                section = line;
                continue;
            }
            let (key, value) = line.split_once('=').ok_or("unit_syntax")?;
            match (section, key.trim(), value.trim()) {
                ("[Unit]", "Description", _) => {}
                ("[Unit]", "Wants" | "Requires", value) if target => {
                    for edge in value.split_ascii_whitespace() {
                        if !SERVICES.contains(&edge) {
                            return Err("target_edge");
                        }
                        output.edges.insert(edge.to_owned());
                    }
                }
                ("[Service]", "Type", "simple" | "exec") => {}
                ("[Service]", "ExecStart", "") => output.exec.clear(),
                ("[Service]", "ExecStart", value) => output.exec.push(value.to_owned()),
                _ => return Err("unsupported_override"),
            }
        }
    }
    Ok(output)
}

fn target_links(root: &Root, edges: &mut BTreeSet<String>, budget: &mut Budget) -> Check<()> {
    for dir in UNIT_DIRS {
        for kind in ["wants", "requires"] {
            let path = format!("{dir}/{TARGET}.{kind}");
            if let Some(folder) = directory(root, &path, budget)? {
                for service in names(folder)? {
                    if !SERVICES.contains(&service.as_str()) {
                        return Err("target_edge");
                    }
                    let link = root
                        .unit_link(&format!("{path}/{service}"), budget)
                        .map_err(|_| "target_edge")?;
                    let selected = if link == format!("../{service}") {
                        format!("{dir}/{service}")
                    } else {
                        link.strip_prefix('/').ok_or("target_edge")?.to_owned()
                    };
                    if !unit_path(&selected, &service)
                        || root
                            .resolve(&selected, Leaves::Unit { suffix: &service }, budget)
                            .is_err()
                    {
                        return Err("target_edge");
                    }
                    edges.insert(service);
                }
            }
        }
    }
    if edges.len() != SERVICES.len() {
        return Err("target_edge");
    }
    Ok(())
}

fn command(exec: &[String], service: usize) -> Check<String> {
    let [line] = exec else {
        return Err("exec_start");
    };
    let mut words = line.split_ascii_whitespace();
    let program = words
        .next()
        .and_then(|p| p.strip_prefix('/'))
        .ok_or("exec_start")?;
    let canonical = MAINS[service];
    let allowed_alias = match service {
        0 => Some("bin/gamescope"),
        1 => None,
        _ => Some("usr/bin/steam"),
    };
    if program != canonical && Some(program) != allowed_alias {
        return Err("wrong_main");
    }
    let args: Vec<_> = words.collect();
    let valid = match service {
        0 => matches!(
            args.as_slice(),
            ["--backend", "openvr"]
                | ["--backend=openvr"]
                | ["--backend", "openvr", "--xwayland-count", "2"]
        ),
        1 => args.is_empty(),
        _ => matches!(
            args.as_slice(),
            ["-vrgamepadui"] | ["-deckard", "-steamos3", "-vrgamepadui"]
        ),
    };
    if !valid {
        return Err("exec_args");
    }
    Ok(program.to_owned())
}

pub(super) fn select(root: &Root, budget: &mut Budget) -> Check<[String; 3]> {
    for path in ["run/user", "run/systemd/user", "run/systemd/user.control"] {
        if directory(root, path, budget)?.is_some() {
            return Err("unsupported_override");
        }
    }
    let mut edges = directives(effective(root, TARGET, budget)?, true)?.edges;
    target_links(root, &mut edges, budget)?;
    let mut paths = [String::new(), String::new(), String::new()];
    for (index, service) in SERVICES.iter().enumerate() {
        let unit = directives(effective(root, service, budget)?, false)?;
        paths[index] = command(&unit.exec, index)?;
    }
    Ok(paths)
}
