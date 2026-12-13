use security_gateway::config::{Config, FeatureSettings, FeatureSpecSettings, ports::Port};
use security_gateway::datapath::{CORE_PROGRAM_NAME, CoreProgram};
use security_gateway::features::{
    builtin::Output,
    check::{Problem, check},
    definition::{Definition, Derived, Layout, Op},
    elf::{self, Elf},
    hook::{Hook, XdpMode},
    load::{self, LoadError},
    spec::{Spec, codegen, compile::compile},
};
use security_gateway::issue::Issue;
use security_gateway::kernel::netdev::Netdev;

use super::{Finding, Severity};

pub(super) async fn check_features(config: &Config, ports: &[Port]) -> Vec<Finding> {
    if config.features.is_empty() && config.builtin_features.is_empty() && config.feature_specs.is_empty() {
        out!("features: none");
        return Vec::new();
    }
    let mut findings = xdp_conflicts(&config.features, ports);
    for feature in &config.features {
        findings.extend(check_one(feature, ports).await);
    }
    findings.extend(check_builtins(&config.builtin_features));
    findings.extend(check_specs(&config.feature_specs));
    findings
}

/// The feature specs (DECISIONS.md §26): each read and checked, then all compiled together, as run does.
fn check_specs(settings: &[FeatureSpecSettings]) -> Vec<Finding> {
    let invalid = |message: String| Finding { severity: Severity::Error, issue: Issue::FeatureDefinitionInvalid, message };
    let mut findings = Vec::new();
    let mut specs = Vec::new();
    for f in settings {
        let path = f.spec.as_path();
        out!("feature spec {}: {}, in the core ebpf program (tcx ingress, before the trust lookup)", f.name, path.display());
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) => {
                findings.push(invalid(format!("feature {}: cannot read {}: {e}", f.name, path.display())));
                continue;
            }
        };
        match Spec::parse(&text, &f.name) {
            Ok(spec) => {
                crate::cli::features::print_spec(&f.name, &spec);
                specs.push(spec);
            }
            Err(e) => findings.push(invalid(format!("feature {}: {}: {e}", f.name, path.display()))),
        }
    }
    match compile(&specs.iter().collect::<Vec<_>>()) {
        Err(e) => findings.push(invalid(format!("feature specs: they do not fit in one program: {e}"))),
        Ok(c) if !specs.is_empty() => {
            // Map fds are only known when loading; any number stands in for them here.
            match codegen::generate(&c, |_| Some(0)) {
                Ok(insns) => out!("feature specs: {} instructions generated, tail-called by the core program", insns.len()),
                Err(e) => findings.push(invalid(format!("feature specs: cannot generate their instructions: {e}"))),
            }
        }
        Ok(_) => {}
    }
    findings
}

/// The built-in outputs' definitions against the core program they are compiled into (a mismatch
/// here is a wnc-gw build error, not the administrator's).
fn check_builtins(outputs: &[Output]) -> Vec<Finding> {
    if outputs.is_empty() {
        return Vec::new();
    }
    let elf = match elf::inspect(CoreProgram::features_elf()) {
        Ok(elf) => elf,
        Err(e) => {
            return vec![Finding {
                severity: Severity::Error,
                issue: Issue::FeatureProgramInvalid,
                message: format!("built-in features: the core program cannot be read: {e}"),
            }];
        }
    };
    let mut findings = Vec::new();
    for output in outputs {
        let name = output.name();
        let read = match elf.maps.get(output.map()) {
            Some(info) if info.kind.is_events() => "read as records arrive".to_string(),
            _ => format!("read every {} s", output.interval().as_secs()),
        };
        out!("built-in feature {name}: in the core ebpf program (tcx ingress, before the trust lookup), {read}");
        match Definition::parse(output.definition()) {
            Ok(definition) => {
                print_loaded(&definition, &elf);
                findings.extend(problem_findings(name, &check(&definition, &elf, CORE_PROGRAM_NAME, Hook::TcIngress)));
            }
            Err(e) => findings.push(Finding {
                severity: Severity::Error,
                issue: Issue::FeatureDefinitionInvalid,
                message: format!("built-in feature {name}: {e}"),
            }),
        }
    }
    findings
}

/// A port holds one XDP program at a time (native and generic cannot both be attached either),
/// so a second one fails with EEXIST when run attaches it.
fn xdp_conflicts(features: &[FeatureSettings], ports: &[Port]) -> Vec<Finding> {
    let xdp: Vec<&str> = features.iter().filter(|f| matches!(f.hook, Hook::Xdp(_))).map(|f| f.name.as_str()).collect();
    let mut findings = Vec::new();
    if xdp.len() > 1 {
        findings.push(Finding {
            severity: Severity::Error,
            issue: Issue::FeatureXdpConflict,
            message: format!(
                "features {} all use hook = \"xdp\", but a port holds only one XDP program; merge them into one \
                 program or move the others to tc-ingress or tc-egress",
                xdp.join(", ")
            ),
        });
    }
    if !xdp.is_empty() {
        for port in ports {
            if let Some(attached) = port.interface.xdp {
                let program = attached.prog_id.map_or("an XDP program".to_string(), |id| format!("XDP program {id}"));
                findings.push(Finding {
                    severity: Severity::Error,
                    issue: Issue::FeatureXdpConflict,
                    message: format!(
                        "feature {}: {} ({}) already has {program} attached, so another one cannot be attached",
                        xdp[0], port.role, port.interface.name
                    ),
                });
            }
        }
    }
    findings
}

async fn check_one(feature: &FeatureSettings, ports: &[Port]) -> Vec<Finding> {
    out!(
        "feature {}: {} (entry {}, hook {}), definition {}, read every {} s",
        feature.name,
        feature.program,
        feature.entry,
        feature.hook,
        feature.definition,
        feature.interval.as_secs()
    );
    let name = &feature.name;
    let mut findings = match load::load(feature.program.as_path(), feature.definition.as_path(), &feature.entry, feature.hook) {
        Ok(loaded) => {
            print_loaded(&loaded.definition, &loaded.elf);
            problem_findings(name, &loaded.problems)
        }
        Err(e) => {
            let issue = match e {
                LoadError::Definition(_) => Issue::FeatureDefinitionInvalid,
                _ => Issue::FeatureProgramInvalid,
            };
            vec![Finding { severity: Severity::Error, issue, message: format!("feature {name}: {e}") }]
        }
    };
    findings.extend(xdp_findings(name, feature.hook, ports).await);
    findings
}

pub(super) fn problem_findings(name: &str, problems: &[Problem]) -> Vec<Finding> {
    problems
        .iter()
        .map(|problem| {
            let (severity, issue) = match problem {
                Problem::EntryMissing { .. } | Problem::EntryWrongKind { .. } => (Severity::Error, Issue::FeatureEntry),
                Problem::MapMissing { .. } | Problem::MapUnsupported { .. } => (Severity::Error, Issue::FeatureMap),
                Problem::Shape(_) => (Severity::Error, Issue::FeatureShape),
                Problem::BtfMismatch { .. } => (Severity::Error, Issue::FeatureBtfMismatch),
                Problem::NoBtf(_) => (Severity::Warning, Issue::FeatureNoBtf),
                Problem::Undescribed { .. } => (Severity::Note, Issue::FeatureUndescribed),
            };
            Finding { severity, issue, message: format!("feature {name}: {problem}") }
        })
        .collect()
}

async fn xdp_findings(name: &str, hook: Hook, ports: &[Port]) -> Vec<Finding> {
    match hook {
        Hook::Xdp(XdpMode::Generic) => vec![Finding {
            severity: Severity::Warning,
            issue: Issue::FeatureXdpGeneric,
            message: format!("feature {name}: xdp_mode = \"generic\" turns off GRO on every port it is attached to"),
        }],
        Hook::Xdp(XdpMode::Native) => {
            let netdev = Netdev::connect();
            let mut findings = Vec::new();
            for port in ports {
                let native = match &netdev {
                    Ok(netdev) => netdev.xdp_features(port.interface.index).await.map(|f| f.basic()).map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                };
                let (role, iface) = (port.role, &port.interface.name);
                let reason = match native {
                    Ok(true) => continue,
                    Ok(false) => "has no native XDP".to_string(),
                    Err(e) => format!("native XDP support cannot be detected ({e})"),
                };
                findings.push(Finding {
                    severity: Severity::Error,
                    issue: Issue::FeatureXdpNative,
                    message: format!(
                        "feature {name}: {role} ({iface}) {reason}; use a TC program or set xdp_mode = \"generic\""
                    ),
                });
            }
            findings
        }
        Hook::TcIngress | Hook::TcEgress => Vec::new(),
    }
}

fn print_loaded(def: &Definition, elf: &Elf) {
    match elf.maps.get(&def.map) {
        Some(info) if info.kind.is_events() => out!(
            "  map {}: ringbuf, {} bytes, {}",
            def.map,
            info.max_entries,
            match info.value_size {
                0 => "record type not declared (each record's length is checked when read)".to_string(),
                n => format!("records of {n} bytes"),
            }
        ),
        Some(info) => out!(
            "  map {}: {}, key {} bytes, value {} bytes, {} entries",
            def.map,
            info.kind,
            info.key_size,
            info.value_size,
            info.max_entries
        ),
        None => out!("  map {}: not in the program", def.map),
    }
    if let Some(key) = &def.key {
        print_layout("key", key);
    }
    print_layout("value", &def.value);
    for derived in &def.derived {
        out!("  derived {} = {}", derived.name, describe(def, derived));
    }
}

fn print_layout(part: &str, layout: &Layout) {
    let fields: Vec<String> = layout
        .fields
        .iter()
        .map(|f| {
            let ty = match f.len {
                Some(len) => format!("{:?}[{len}]", f.scalar).to_lowercase(),
                None => format!("{:?}", f.scalar).to_lowercase(),
            };
            format!("{}@{} {ty}", f.name, f.offset)
        })
        .collect();
    out!("  {part} ({} bytes): {}", layout.size, fields.join(", "));
}

fn describe(def: &Definition, derived: &Derived) -> String {
    let names: Vec<&str> = def.names().collect();
    let n = |i: &usize| names.get(*i).copied().unwrap_or("?");
    match &derived.op {
        Op::Add(a, b) => format!("{} + {}", n(a), n(b)),
        Op::Sub(a, b) => format!("{} - {}", n(a), n(b)),
        Op::Mul(a, b) => format!("{} * {}", n(a), n(b)),
        Op::Div(a, b) => format!("{} / {}", n(a), n(b)),
        Op::Mean { sum, count } => format!("mean({}, {})", n(sum), n(count)),
        Op::Var { sum, sumsq, count, sample } => format!("var({}, {}, {}{})", n(sum), n(sumsq), n(count), sampled(*sample)),
        Op::Std { sum, sumsq, count, sample } => format!("std({}, {}, {}{})", n(sum), n(sumsq), n(count), sampled(*sample)),
        Op::Delta(i) => format!("delta({})", n(i)),
        Op::Rate(i) => format!("rate({})", n(i)),
        Op::Scale { of, by } => format!("{} * {by}", n(of)),
        Op::Bucket { of, edges } => format!("bucket({}, {} edges)", n(of), edges.len()),
        Op::Percentile { of, p, .. } => format!("p{p}({})", n(of)),
        Op::Enum { of, values, .. } => format!("enum({}, {} values)", n(of), values.len()),
    }
}

fn sampled(sample: bool) -> &'static str {
    if sample { ", sample" } else { "" }
}

#[cfg(test)]
mod tests;
