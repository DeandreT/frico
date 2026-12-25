// SPDX-License-Identifier: MIT
//! Static launch policy over confined observations. No paths are opened here.

use serde::{Deserialize, Serialize};

use crate::common::FricoError;

use super::invalid_request;

#[cfg(test)]
mod tests;

const MAX_DOCUMENT: usize = 2 * 1024 * 1024;
const MAX_REQUEST: usize = 13 * 1024 * 1024;
const MAX_VERDICT_REQUEST: usize = 16 * 1024;
const WANTS: u8 = 1;
const REQUIRES: u8 = 2;

const SERVICES: [&str; 3] = [
    "gamescope-session.service",
    "steamvr.service",
    "steam.service",
];
const MAIN: [&str; 3] = [
    "/usr/bin/gamescope",
    "/opt/steamvr/bin/linuxarm64/vrstartup",
    "/usr/lib/steam/steamrtarm64/steam",
];
const USR_BIN: [&str; 3] = ["/usr/bin/gamescope", "/usr/bin/vrstartup", "/usr/bin/steam"];
const BIN: [&str; 3] = ["/bin/gamescope", "/bin/vrstartup", "/bin/steam"];

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    #[default]
    Ok,
    OkAarch64,
    Missing,
    Masked,
    Dir,
    Special,
    NonDirectoryParent,
    ExcludedPath,
    UnresolvedSymlink,
    EscapingSymlink,
    SymlinkLoop,
    InvalidUnit,
    InvalidDropinDirectory,
    InvalidDependencyDirectory,
    InvalidDependencyLink,
    MissingDependency,
    MissingExecStart,
    UnusableLauncher,
    WrongGamescopeBackend,
    MissingSteamVrUiArgument,
    Unreadable,
    NotExecutable,
    NotElf,
    WrongElfFormat,
    WrongElfArch,
    WrongElfType,
    InvalidElfStructure,
    TruncatedElf,
    InvalidElfEntry,
    MissingBinaryMarkers,
    UnsupportedUnitAlias,
    UnsupportedBroadDropins,
    UnsupportedDropinCount,
    UnsupportedUnitDirective,
    UnsupportedDependencySyntax,
    UnsupportedServiceDirective,
    UnsupportedExecStart,
    UnsupportedLauncher,
    UnsupportedPayloadLink,
}

impl Status {
    fn vfs(self) -> bool {
        matches!(
            self,
            Self::Missing
                | Self::Dir
                | Self::Special
                | Self::NonDirectoryParent
                | Self::ExcludedPath
                | Self::UnresolvedSymlink
                | Self::EscapingSymlink
                | Self::SymlinkLoop
        )
    }

    fn unit_observation(self) -> bool {
        self.vfs()
            || matches!(
                self,
                Self::Ok
                    | Self::Masked
                    | Self::InvalidUnit
                    | Self::InvalidDropinDirectory
                    | Self::UnsupportedUnitAlias
                    | Self::UnsupportedBroadDropins
                    | Self::UnsupportedDropinCount
            )
    }

    fn payload_observation(self) -> bool {
        self.vfs()
            || matches!(
                self,
                Self::OkAarch64
                    | Self::Unreadable
                    | Self::NotExecutable
                    | Self::NotElf
                    | Self::WrongElfFormat
                    | Self::WrongElfArch
                    | Self::WrongElfType
                    | Self::InvalidElfStructure
                    | Self::TruncatedElf
                    | Self::InvalidElfEntry
                    | Self::MissingBinaryMarkers
                    | Self::UnsupportedPayloadLink
            )
    }

    fn unsupported(self) -> bool {
        matches!(
            self,
            Self::UnsupportedUnitAlias
                | Self::UnsupportedBroadDropins
                | Self::UnsupportedDropinCount
                | Self::UnsupportedUnitDirective
                | Self::UnsupportedDependencySyntax
                | Self::UnsupportedServiceDirective
                | Self::UnsupportedExecStart
                | Self::UnsupportedLauncher
                | Self::UnsupportedPayloadLink
        )
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Unit {
    Target,
    Gamescope,
    Steamvr,
    Steam,
}

impl Unit {
    fn service(self) -> Option<usize> {
        match self {
            Self::Target => None,
            Self::Gamescope => Some(0),
            Self::Steamvr => Some(1),
            Self::Steam => Some(2),
        }
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum PathChoice {
    Main,
    UsrBin,
    Bin,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Exec {
    #[default]
    Missing,
    Multiple,
    Invalid,
    UnsupportedLauncher,
    Candidate {
        path: PathChoice,
        argument_status: Status,
    },
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Directives {
    status: Status,
    edges: [u8; 3],
    exec: Exec,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum EdgeKind {
    Wants,
    Requires,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum EdgeObservation {
    Link { service: usize, edge: EdgeKind },
    InvalidDirectory,
    InvalidLink,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Launcher {
    NotObserved,
    NonFile,
    WrongPath,
    Matched,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Service {
    unit: Status,
    directives: Directives,
    launcher: Launcher,
    payload: Option<Status>,
    shebang: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Bootstrap {
    NotObserved,
    Missing,
    Incompatible,
    ZstdPrefix,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Graph {
    target_unit: Status,
    target: Directives,
    links: Vec<EdgeObservation>,
    services: [Service; 3],
    vr_payloads: [Status; 2],
    client_binary: Status,
    bootstrap: Bootstrap,
}

#[derive(Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case", deny_unknown_fields)]
enum Phase {
    Directives {
        unit: Unit,
        previous: Option<Directives>,
        documents: Vec<String>,
    },
    Verdict {
        graph: Graph,
    },
}

#[derive(Deserialize)]
#[serde(transparent)]
pub(super) struct Input(Phase);

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum Report {
    Directives(Directives),
    Verdict(Verdict),
}

#[derive(Serialize)]
struct PerService<T> {
    #[serde(rename = "gamescope-session.service")]
    gamescope: T,
    #[serde(rename = "steamvr.service")]
    steamvr: T,
    #[serde(rename = "steam.service")]
    steam: T,
}

impl<T> From<[T; 3]> for PerService<T> {
    fn from([gamescope, steamvr, steam]: [T; 3]) -> Self {
        Self {
            gamescope,
            steamvr,
            steam,
        }
    }
}

#[derive(Serialize)]
struct Target {
    status: Status,
    edges: PerService<Vec<&'static str>>,
}

#[derive(Serialize)]
struct VrBinaries {
    vrserver: Status,
    vrcompositor: Status,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Client {
    Arm64Present,
    BootstrapOnly,
    Missing,
    Incompatible,
}

#[derive(Serialize)]
pub(super) struct Verdict {
    status: &'static str,
    passed: bool,
    runtime_verified: bool,
    inputs_executed: bool,
    issue: Option<()>,
    target: Target,
    services: PerService<Status>,
    steamvr_binaries: VrBinaries,
    steam_client: Client,
}

impl Input {
    pub(super) fn evaluate(self, request_size: usize) -> Result<Report, FricoError> {
        match self.0 {
            Phase::Directives {
                unit,
                previous,
                documents,
            } => {
                // The producer may batch documents, but each original file keeps its read cap.
                if request_size > MAX_REQUEST
                    || documents.len() > 129
                    || documents
                        .iter()
                        .any(|doc| doc.len() > MAX_DOCUMENT || doc.contains('\0'))
                {
                    return Err(invalid_request());
                }
                let mut state = previous.unwrap_or_default();
                state.validate(unit)?;
                for document in documents {
                    if state.status != Status::Ok {
                        break;
                    }
                    state.parse_document(unit, &document);
                }
                Ok(Report::Directives(state))
            }
            Phase::Verdict { graph } => {
                if request_size > MAX_VERDICT_REQUEST {
                    return Err(invalid_request());
                }
                graph.evaluate().map(Report::Verdict)
            }
        }
    }
}

fn whitespace(c: char) -> bool {
    // Python's str.strip()/split() also classify these four separators as whitespace.
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

fn trim(text: &str) -> &str {
    text.trim_matches(whitespace)
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(whitespace).filter(|word| !word.is_empty())
}

fn token(word: &str) -> bool {
    word.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"_./@+=:-".contains(&b))
}

impl Directives {
    fn validate(&self, unit: Unit) -> Result<(), FricoError> {
        let allowed_status = match unit {
            Unit::Target => matches!(
                self.status,
                Status::Ok
                    | Status::InvalidUnit
                    | Status::UnsupportedUnitDirective
                    | Status::UnsupportedDependencySyntax
            ),
            _ => matches!(
                self.status,
                Status::Ok
                    | Status::InvalidUnit
                    | Status::UnsupportedUnitDirective
                    | Status::UnsupportedServiceDirective
            ),
        };
        let valid_exec = match (unit, self.exec) {
            (Unit::Target, Exec::Missing) => true,
            (Unit::Target, _) => false,
            (
                _,
                Exec::Candidate {
                    argument_status, ..
                },
            ) => {
                argument_status == Status::Ok
                    || matches!(
                        (unit, argument_status),
                        (Unit::Gamescope, Status::WrongGamescopeBackend)
                            | (Unit::Steam, Status::MissingSteamVrUiArgument)
                    )
            }
            _ => true,
        };
        if !allowed_status
            || !valid_exec
            || self
                .edges
                .iter()
                .any(|&bits| bits > 3 || (unit.service().is_some() && bits != 0))
        {
            return Err(invalid_request());
        }
        Ok(())
    }

    fn parse_document(&mut self, unit: Unit, text: &str) {
        let mut section = String::new();
        let mut pending = String::new();
        for raw in text.split('\n') {
            let line = raw.trim_end_matches('\r');
            let stripped = trim(line);
            if stripped.starts_with(['#', ';']) {
                continue;
            }
            if !stripped.is_empty() {
                if let Some(prefix) = line.strip_suffix('\\') {
                    pending.push_str(prefix);
                    pending.push(' ');
                    continue;
                }
                if pending.is_empty() {
                    self.status = self.line(unit, &mut section, stripped);
                } else {
                    pending.push_str(line);
                }
            }
            if !pending.is_empty() {
                self.status = self.line(unit, &mut section, trim(&pending));
                pending.clear();
            }
            if self.status != Status::Ok {
                return;
            }
        }
        if !pending.is_empty() {
            self.status = self.line(unit, &mut section, trim(&pending));
        }
    }

    fn line(&mut self, unit: Unit, section: &mut String, line: &str) -> Status {
        if line.is_empty() {
            return Status::Ok;
        }
        if line.starts_with('[') && line.ends_with(']') {
            line.clone_into(section);
            return Status::Ok;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Status::InvalidUnit;
        };
        let (key, value) = (trim(key), trim(value));
        if key.is_empty() || section.is_empty() {
            return Status::InvalidUnit;
        }
        match section.as_str() {
            "[Unit]" => {
                if key.starts_with("Condition")
                    || key.starts_with("Assert")
                    || matches!(key, "Conflicts" | "Requisite" | "BindsTo" | "Upholds")
                {
                    return Status::UnsupportedUnitDirective;
                }
                if matches!(unit, Unit::Target) && matches!(key, "Wants" | "Requires") {
                    for word in words(value) {
                        if !token(word) {
                            return Status::UnsupportedDependencySyntax;
                        }
                        if let Some(index) = SERVICES.iter().position(|&name| name == word) {
                            self.edges[index] |= if key == "Wants" { WANTS } else { REQUIRES };
                        }
                    }
                }
            }
            "[Service]" => {
                if let Some(index) = unit.service() {
                    match key {
                        "ExecStart" if value.is_empty() => self.exec = Exec::Missing,
                        "ExecStart" if matches!(self.exec, Exec::Missing) => {
                            self.exec = command(index, value)
                        }
                        "ExecStart" => self.exec = Exec::Multiple,
                        "ExecCondition" | "ExecStartPre" | "RootDirectory" | "RootImage"
                        | "ExecSearchPath" => {
                            return Status::UnsupportedServiceDirective;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        Status::Ok
    }
}

fn command(index: usize, value: &str) -> Exec {
    let mut tokens = words(value);
    let Some(binary) = tokens.next() else {
        return Exec::Invalid;
    };
    let args: Vec<_> = tokens.collect();
    if !token(binary)
        || !args.iter().all(|arg| token(arg))
        || !binary
            .strip_prefix('/')
            .is_some_and(|path| path.split('/').all(|part| !matches!(part, "" | "." | "..")))
    {
        return Exec::Invalid;
    }
    let path = if binary == MAIN[index] {
        PathChoice::Main
    } else if binary == USR_BIN[index] {
        PathChoice::UsrBin
    } else if binary == BIN[index] {
        PathChoice::Bin
    } else {
        return Exec::UnsupportedLauncher;
    };
    let argument_status = match index {
        0 => {
            let before_delimiter = args.split(|arg| *arg == "--").next().unwrap_or_default();
            let mut flags = before_delimiter
                .iter()
                .enumerate()
                .filter(|(_, arg)| **arg == "--backend" || arg.starts_with("--backend="));
            if flags.next().is_some_and(|(at, arg)| {
                (*arg == "--backend=openvr"
                    || (*arg == "--backend" && before_delimiter.get(at + 1) == Some(&"openvr")))
                    && flags.next().is_none()
            }) {
                Status::Ok
            } else {
                Status::WrongGamescopeBackend
            }
        }
        2 if !args.contains(&"-vrgamepadui") => Status::MissingSteamVrUiArgument,
        _ => Status::Ok,
    };
    Exec::Candidate {
        path,
        argument_status,
    }
}

impl Service {
    fn status(&self) -> Result<Status, FricoError> {
        if !self.unit.unit_observation()
            || self
                .payload
                .is_some_and(|status| !status.payload_observation())
            || (self.shebang && self.payload != Some(Status::NotElf))
        {
            return Err(invalid_request());
        }
        if self.unit != Status::Ok {
            return Ok(self.unit);
        }
        if self.directives.status != Status::Ok {
            return Ok(self.directives.status);
        }
        Ok(match self.directives.exec {
            Exec::Missing => Status::MissingExecStart,
            Exec::Multiple | Exec::Invalid => Status::UnsupportedExecStart,
            Exec::UnsupportedLauncher => Status::UnsupportedLauncher,
            Exec::Candidate {
                argument_status, ..
            } => match self.launcher {
                Launcher::NonFile => Status::UnusableLauncher,
                Launcher::WrongPath => Status::UnsupportedLauncher,
                Launcher::Matched if argument_status != Status::Ok => argument_status,
                Launcher::Matched => {
                    let status = self.payload.ok_or_else(invalid_request)?;
                    if status == Status::NotElf && self.shebang {
                        Status::UnsupportedLauncher
                    } else {
                        status
                    }
                }
                Launcher::NotObserved => return Err(invalid_request()),
            },
        })
    }
}

impl Graph {
    fn evaluate(self) -> Result<Verdict, FricoError> {
        if !self.target_unit.unit_observation()
            || !self.client_binary.payload_observation()
            || self
                .vr_payloads
                .iter()
                .any(|status| !status.payload_observation())
        {
            return Err(invalid_request());
        }
        self.target.validate(Unit::Target)?;
        for (service, unit) in
            self.services
                .iter()
                .zip([Unit::Gamescope, Unit::Steamvr, Unit::Steam])
        {
            service.directives.validate(unit)?;
        }
        let mut target_status = if self.target_unit == Status::Ok {
            self.target.status
        } else {
            self.target_unit
        };
        let mut edges = self.target.edges;
        // Six directory tiers times two edge kinds times the three fixed services.
        if self.links.len() > 36 {
            return Err(invalid_request());
        }
        if target_status == Status::Ok {
            for link in self.links {
                match link {
                    EdgeObservation::Link { service, edge } => {
                        *edges.get_mut(service).ok_or_else(invalid_request)? |= match edge {
                            EdgeKind::Wants => WANTS,
                            EdgeKind::Requires => REQUIRES,
                        };
                    }
                    EdgeObservation::InvalidDirectory => {
                        target_status = Status::InvalidDependencyDirectory;
                        break;
                    }
                    EdgeObservation::InvalidLink => {
                        target_status = Status::InvalidDependencyLink;
                        break;
                    }
                }
            }
            if target_status == Status::Ok && edges.contains(&0) {
                target_status = Status::MissingDependency;
            }
        }
        let services = [
            self.services[0].status()?,
            self.services[1].status()?,
            self.services[2].status()?,
        ];
        let [vrserver, vrcompositor] = self.vr_payloads;
        let steam_client = match (self.client_binary, self.bootstrap) {
            (Status::OkAarch64, Bootstrap::NotObserved) => Client::Arm64Present,
            (Status::Missing, Bootstrap::Missing) => Client::Missing,
            (Status::Missing, Bootstrap::ZstdPrefix) => Client::BootstrapOnly,
            (Status::Missing, Bootstrap::Incompatible) => Client::Incompatible,
            (Status::Missing | Status::OkAarch64, _) => return Err(invalid_request()),
            (_, Bootstrap::NotObserved) => Client::Incompatible,
            _ => return Err(invalid_request()),
        };
        let failures = [target_status, vrserver, vrcompositor]
            .into_iter()
            .chain(services)
            .filter(|status| !matches!(status, Status::Ok | Status::OkAarch64));
        let status = if failures.clone().any(|status| !status.unsupported())
            || matches!(steam_client, Client::Missing | Client::Incompatible)
        {
            "blocked"
        } else if failures.count() > 0 || matches!(steam_client, Client::BootstrapOnly) {
            "inconclusive"
        } else {
            "static_launch_contract_satisfied"
        };
        Ok(Verdict {
            status,
            passed: status == "static_launch_contract_satisfied",
            runtime_verified: false,
            inputs_executed: false,
            issue: None,
            target: Target {
                status: target_status,
                edges: edges
                    .map(|bits| {
                        [(REQUIRES, "requires"), (WANTS, "wants")]
                            .into_iter()
                            .filter_map(|(flag, label)| (bits & flag != 0).then_some(label))
                            .collect()
                    })
                    .into(),
            },
            services: services.into(),
            steamvr_binaries: VrBinaries {
                vrserver,
                vrcompositor,
            },
            steam_client,
        })
    }
}
