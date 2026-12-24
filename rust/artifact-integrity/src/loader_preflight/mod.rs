// SPDX-License-Identifier: MIT
//! Static loader preflight for the opt-in synthetic Steam session layout.
//!
//! No graph/launcher discovery, archive extraction, or load-time execution.
//! The search model is explicit and deliberately smaller than glibc's.

mod metadata;
mod root;
mod session;

pub use session::{SESSION_POLICY, SessionPins, inspect_session_binding};

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use serde::Serialize;

use metadata::Kind;
use root::{DEFAULT_DIRS, Leaves, Node, Root, runpath_dirs};

const ARCHIVE: &str = "usr/lib/steam/steam.tar.zst";
const CLIENT: &str = "usr/lib/steam/steamrtarm64/steam";
const CLIENT_LAUNCHER: &str = "usr/bin/steam";
const MAX_LOOKUPS: usize = 2048;
const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_OBJECTS: usize = 64;
const MAX_EDGES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Present,
    NativeArm64,
    Satisfied,
    NotRequired,
    NotChecked,
    BootstrapOnly,
    Missing,
    MissingInterpreter,
    MissingLibrary,
    DanglingAlias,
    UnsupportedWrapper,
    MainNotSelected,
    Masked,
    TranslationRequired,
    WrongAbi,
    WrongKind,
    NotExecutable,
    UnsupportedElfFormat,
    MalformedElf,
    UnsupportedInterpreter,
    UnsupportedSearch,
    AmbiguousLibrary,
    InvalidArchiveHeader,
    UnsafeRoot,
    UnsafePath,
    LinkLimit,
    BudgetExceeded,
    Unreadable,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::NativeArm64 => "native_arm64",
            Self::Satisfied => "satisfied",
            Self::NotRequired => "not_required",
            Self::NotChecked => "not_checked",
            Self::BootstrapOnly => "bootstrap_only",
            Self::Missing => "missing",
            Self::MissingInterpreter => "missing_interpreter",
            Self::MissingLibrary => "missing_library",
            Self::DanglingAlias => "dangling_alias",
            Self::UnsupportedWrapper => "unsupported_wrapper",
            Self::MainNotSelected => "main_not_selected",
            Self::Masked => "masked",
            Self::TranslationRequired => "translation_required",
            Self::WrongAbi => "wrong_abi",
            Self::WrongKind => "wrong_kind",
            Self::NotExecutable => "not_executable",
            Self::UnsupportedElfFormat => "unsupported_elf_format",
            Self::MalformedElf => "malformed_elf",
            Self::UnsupportedInterpreter => "unsupported_interpreter",
            Self::UnsupportedSearch => "unsupported_search",
            Self::AmbiguousLibrary => "ambiguous_library",
            Self::InvalidArchiveHeader => "invalid_archive_header",
            Self::UnsafeRoot => "unsafe_root",
            Self::UnsafePath => "unsafe_path",
            Self::LinkLimit => "link_limit",
            Self::BudgetExceeded => "budget_exceeded",
            Self::Unreadable => "unreadable",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientEntry {
    #[default]
    Direct,
    UsrBinSteam,
}

#[derive(Debug, Serialize)]
pub struct ProgramReport {
    pub role: &'static str,
    pub launcher: Status,
    pub main: Status,
    pub interpreter: Status,
    pub closure: Status,
    pub objects_checked: usize,
    pub dependency_edges_checked: usize,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub policy: &'static str,
    pub client_entry: ClientEntry,
    pub archive: Status,
    pub programs: Vec<ProgramReport>,
    pub passed: bool,
    pub installed_system_verified: bool,
    pub symbol_binding_verified: bool,
    pub inputs_executed: bool,
    pub runtime_verified: bool,
}

#[derive(Default)]
struct Budget {
    lookups: usize,
    bytes: usize,
}

impl Budget {
    fn lookup(&mut self) -> Result<(), Status> {
        self.lookups += 1;
        (self.lookups <= MAX_LOOKUPS)
            .then_some(())
            .ok_or(Status::BudgetExceeded)
    }

    fn bytes(&mut self, bytes: usize) -> Result<(), Status> {
        self.bytes += bytes;
        (self.bytes <= MAX_BYTES)
            .then_some(())
            .ok_or(Status::BudgetExceeded)
    }
}

/// The sole supported policy. A successful result establishes only the
/// declared synthetic native loader prerequisites in this explicit tree.
pub fn inspect_synthetic_arm64_v1(
    path: &Path,
    client_entry: ClientEntry,
) -> Result<Report, Status> {
    let root = Root::open(path)?;
    let mut budget = Budget::default();
    let archive = archive_header(&root, &mut budget);
    let client_launcher = match client_entry {
        ClientEntry::Direct => CLIENT,
        ClientEntry::UsrBinSteam => CLIENT_LAUNCHER,
    };
    let mut programs = Vec::new();
    for (role, path) in [
        ("gamescope", "usr/bin/gamescope"),
        ("steamvr_launcher", "opt/steamvr/bin/linuxarm64/vrstartup"),
        ("steamvr_server", "opt/steamvr/bin/linuxarm64/vrserver"),
        (
            "steamvr_compositor",
            "opt/steamvr/bin/linuxarm64/vrcompositor",
        ),
        ("steam_client", CLIENT),
    ] {
        let launcher = if path == CLIENT {
            client_launcher
        } else {
            path
        };
        let mut report = ProgramReport {
            role,
            launcher: Status::NotChecked,
            main: Status::NotChecked,
            interpreter: Status::NotChecked,
            closure: Status::NotChecked,
            objects_checked: 0,
            dependency_edges_checked: 0,
        };
        if let Err(error) = check_program(&root, launcher, path, &mut budget, &mut report) {
            report.closure = if error == Status::Missing
                && path == CLIENT
                && launcher == path
                && archive == Status::Present
            {
                Status::BootstrapOnly
            } else {
                error
            };
        } else {
            report.closure = Status::Satisfied;
        }
        programs.push(report);
    }
    let passed = matches!(archive, Status::Missing | Status::Present)
        && programs
            .iter()
            .all(|item| item.closure == Status::Satisfied);
    Ok(Report {
        schema_version: 1,
        policy: "synthetic-arm64-v1",
        client_entry,
        archive,
        programs,
        passed,
        installed_system_verified: false,
        symbol_binding_verified: false,
        inputs_executed: false,
        runtime_verified: false,
    })
}

fn archive_header(root: &Root, budget: &mut Budget) -> Status {
    match root.resolve(ARCHIVE, Leaves::Archive, budget) {
        Ok(node) if node.len < 5 => Status::InvalidArchiveHeader,
        Ok(node) => match metadata::read(&node, 0, 5, budget) {
            Ok(bytes) if bytes.starts_with(b"\x28\xb5\x2f\xfd") => Status::Present,
            Ok(_) => Status::InvalidArchiveHeader,
            Err(error) => error,
        },
        Err(error) => error,
    }
}

fn check_program(
    root: &Root,
    launcher: &str,
    main: &str,
    budget: &mut Budget,
    report: &mut ProgramReport,
) -> Result<(), Status> {
    let node = root
        .resolve(
            launcher,
            Leaves::Program {
                requested: launcher,
                main,
            },
            budget,
        )
        .inspect_err(|&error| report.launcher = error)?;
    report.launcher = Status::Present;
    if node.mode & 0o111 == 0 {
        report.launcher = Status::NotExecutable;
        return Err(Status::NotExecutable);
    }
    if node.len >= 2 && metadata::read(&node, 0, 2, budget)? == b"#!" {
        report.launcher = Status::UnsupportedWrapper;
        return Err(Status::UnsupportedWrapper);
    }
    if node.path != main {
        return Err(Status::MainNotSelected);
    }
    let meta = metadata::inspect(&node, Kind::Program, budget)
        .inspect_err(|&error| report.main = error)?;
    report.main = Status::NativeArm64;
    inspect_closure(root, node.path, meta, budget, report)
}

fn inspect_closure(
    root: &Root,
    path: String,
    meta: metadata::Metadata,
    budget: &mut Budget,
    report: &mut ProgramReport,
) -> Result<(), Status> {
    let mut seen = BTreeSet::from([path.clone()]);
    let mut graph = VecDeque::from([(path, meta)]);
    let mut names = BTreeMap::new();
    report.objects_checked = 1;
    if let Some(path) = graph[0].1.interpreter.as_ref() {
        let loader = root
            .resolve(path, Leaves::Interpreter, budget)
            .map_err(|error| {
                if error == Status::Missing {
                    Status::MissingInterpreter
                } else {
                    error
                }
            })
            .inspect_err(|&error| report.interpreter = error)?;
        let meta = metadata::inspect(&loader, Kind::Interpreter, budget)
            .inspect_err(|&error| report.interpreter = error)?;
        seen.insert(loader.path.clone());
        graph.push_back((loader.path, meta));
        report.objects_checked += 1;
        report.interpreter = Status::NativeArm64;
    } else if graph[0].1.requires_interpreter {
        report.interpreter = Status::MissingInterpreter;
        return Err(Status::MissingInterpreter);
    } else {
        report.interpreter = Status::NotRequired;
    }
    while let Some((path, meta)) = graph.pop_front() {
        let origin = path.rsplit_once('/').ok_or(Status::UnsafePath)?.0;
        let dirs = meta
            .runpath
            .as_deref()
            .map(|s| runpath_dirs(s, origin))
            .transpose()?
            .unwrap_or_default();
        for name in meta.needed {
            report.dependency_edges_checked += 1;
            if report.dependency_edges_checked > MAX_EDGES {
                return Err(Status::BudgetExceeded);
            }
            let node = library(root, &dirs, &name, budget)?;
            if let Some(prior) = names.get(&name)
                && prior != &node.path
            {
                return Err(Status::AmbiguousLibrary);
            }
            names.insert(name, node.path.clone());
            if seen.insert(node.path.clone()) {
                if seen.len() > MAX_OBJECTS {
                    return Err(Status::BudgetExceeded);
                }
                let meta = metadata::inspect(&node, Kind::Library, budget)?;
                report.objects_checked += 1;
                graph.push_back((node.path, meta));
            }
        }
    }
    Ok(())
}

fn library(root: &Root, dirs: &[String], name: &str, budget: &mut Budget) -> Result<Node, Status> {
    let mut selected: Option<Node> = None;
    for dir in dirs.iter().map(String::as_str).chain(DEFAULT_DIRS) {
        match root.resolve(&format!("{dir}/{name}"), Leaves::Library, budget) {
            Ok(node) => {
                if let Some(prior) = &selected {
                    if prior.path != node.path {
                        return Err(Status::AmbiguousLibrary);
                    }
                } else {
                    selected = Some(node);
                }
            }
            Err(Status::Missing) => {}
            Err(error) => return Err(error),
        }
    }
    selected.ok_or(Status::MissingLibrary)
}
