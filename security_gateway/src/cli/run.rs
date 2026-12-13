use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::Args;
use security_gateway::agent::{
    LocalPrivd, Privd, PrivdError, control::{self, ControlServer, Flow, Incoming, Request, Response, Tuple},
    idle::IdleSweep, nexthop::NextHops, trust::{TrustAgent, TrustPolicy},
};
use security_gateway::config::{self, Config, Overrides, TrustSettings, ports::{self, Port, Role}};
use security_gateway::datapath::{
    CORE_PROGRAM_NAME, CoreProgram, TrustBackend,
    firewall::{self, Crossing, FAMILY, FORWARDED_MARK, Inspection, TABLE, WhenUnavailable},
};
use security_gateway::ids::{
    delivery::Delivery, lifecycle::{Event, Lifecycle}, spawned::{self, Options, SpawnedSuricata}, suricata::Suricata,
};
use security_gateway::features::{
    elf,
    runtime::{Builtins, Features, Spec, SpecOutput},
    spec::{
        Spec as FeatureSpec,
        compile::{Compiled, compile},
    },
};
use security_gateway::issue::Issue;
use security_gateway::forwarding::Mode;
use security_gateway::kernel::{
    bpf, conntrack::{Conntrack, ConntrackError}, netif::{Netlink, RouteChanges}, nflog, nft::Nft,
};
use security_gateway::monitor::{
    alerts::AlertWatch, conntrack::ConntrackMonitor, nflog::CopyMonitor, tcx::{CoreWatch, WatchedPort},
};
use security_gateway::platform::{Current, Dirs};
use security_gateway::system::instance::{self, InstanceError};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::time::{self, MissedTickBehavior};
use tracing::{error, info, warn};

use super::doctor;
use super::logging::{self, LogFormat, LogLevel};

#[derive(Debug, Args)]
pub struct RunArgs {}

pub async fn run(
    config_path: Option<&Path>,
    overrides: Overrides,
    log_format: LogFormat,
    log_level: LogLevel,
    _args: RunArgs,
) -> ExitCode {
    logging::init(log_format, log_level);
    info!(version = env!("CARGO_PKG_VERSION"), "starting");
    let config = match config::load(config_path, overrides) {
        Ok(config) => config,
        Err(e) => {
            error!(code = %doctor::config_issue(&e), error = %e, "cannot load the config file");
            return ExitCode::FAILURE;
        }
    };
    let _lock = match instance::lock(Current.runtime_dir()) {
        Ok(lock) => lock,
        Err(e) => {
            let issue = match e {
                InstanceError::AlreadyRunning { .. } => Issue::AlreadyRunning,
                InstanceError::Io { .. } => Issue::LockFailed,
            };
            error!(code = %issue, error = %e, "not starting");
            return ExitCode::FAILURE;
        }
    };
    if !doctor::passes(&config, true).await {
        error!(code = %Issue::ChecksFailed, "not starting because the checks above found errors");
        return ExitCode::FAILURE;
    }
    out!();
    let alert_file = alert_file(&config).await;

    let mut signals = match StopSignals::listen() {
        Ok(signals) => signals,
        Err(e) => {
            error!(code = %Issue::SignalsUnavailable, error = %e, "failed to listen for signals");
            return ExitCode::FAILURE;
        }
    };

    let table = format!("{FAMILY} {TABLE}");
    let nft = Nft::new(config.nftables.path.value.as_path());
    let inspection = Inspection {
        delivery: config.delivery(),
        when_unavailable: config.suricata.when_unavailable.value,
    };
    let backend = config.trust_backend.value;
    if backend == TrustBackend::CtMark {
        clear_earlier_trust();
    }
    let crossings = match crossings(&config).await {
        Ok(crossings) => crossings,
        Err(e) => {
            error!(code = %Issue::TableInstallFailed, table = table.as_str(), error = %e, "cannot find the interfaces between LAN and WAN");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = firewall::install(&nft, inspection, backend, &crossings).await {
        error!(code = %Issue::TableInstallFailed, table = table.as_str(), error = %e, "failed to install table");
        return ExitCode::FAILURE;
    }
    info!(table = table.as_str(), "table installed; waiting for SIGINT, SIGTERM or SIGHUP");
    log_uninspected(inspection.when_unavailable);
    let specs = load_specs(&config);
    let (mut core, core_watch) = match attach_core(&config, backend, specs.as_ref().map(|s| &s.compiled)).await {
        Some((core, watch)) => (Some(core), Some(watch)),
        None => (None, None),
    };
    let builtins = take_builtins(&config, core.as_mut());
    let spec_outputs = take_spec_outputs(specs, core.as_mut());
    let mut privd = LocalPrivd::new(core, backend);
    let control = match ControlServer::bind(&control::socket_path(Current.runtime_dir())) {
        Ok(server) => Some(server),
        Err(e) => {
            warn!(
                code = %Issue::ControlUnavailable,
                error = %e,
                "cannot listen for wnc-gw trust requests; trust add, del and list do not work"
            );
            None
        }
    };

    let mut code =
        serve(&config, &nft, inspection, alert_file, &mut privd, core_watch, control.as_ref(), &mut signals, builtins, spec_outputs).await;

    drop(control);
    if let Some(core) = privd.into_core() {
        detach_core(core);
    }

    match firewall::remove(&nft).await {
        Ok(()) => warn!(
            code = %Issue::TableRemoved,
            table = table.as_str(),
            "table removed; forwarded traffic passes without inspection"
        ),
        Err(e) => {
            error!(code = %Issue::TableRemoveFailed, table = table.as_str(), error = %e, "failed to remove table");
            code = ExitCode::FAILURE;
        }
    }
    code
}

async fn attach_core(config: &Config, backend: TrustBackend, specs: Option<&Compiled>) -> Option<(CoreProgram, CoreWatch)> {
    let attached = match resolve_ports(config).await {
        Ok(ports) => {
            let features = !config.builtin_features.is_empty() || specs.is_some();
            match CoreProgram::attach(&ports, config.mode.value, &config.builtin_features, specs) {
                Ok(core) => Ok((core, ports)),
                // A feature the kernel refuses (a map too big, say) must not take the fast path and trust with it.
                Err(e) if features => {
                    error!(
                        code = %Issue::FeatureLoadFailed,
                        error = %e,
                        "cannot attach the core ebpf program with its features; attaching it without them (trust is not affected)"
                    );
                    CoreProgram::attach(&ports, config.mode.value, &[], None).map(|core| (core, ports)).map_err(|e| e.to_string())
                }
                Err(e) => Err(e.to_string()),
            }
        }
        Err(e) => Err(e),
    };
    match attached {
        Ok((core, ports)) => {
            let interfaces: Vec<&str> = ports.iter().map(|port| port.interface.name.as_str()).collect();
            let interfaces = interfaces.join(",");
            info!(
                prog_id = core.id(),
                interfaces = interfaces.as_str(),
                "core ebpf program attached first on tcx ingress"
            );
            let watched = ports
                .into_iter()
                .map(|port| WatchedPort {
                    name: port.interface.name,
                    ifindex: port.interface.index,
                })
                .collect();
            let watch = CoreWatch::new(core.id(), watched);
            Some((core, watch))
        }
        Err(e) => {
            match backend {
                TrustBackend::Tc => error!(
                    code = %Issue::CoreProgramFailed,
                    error = e.as_str(),
                    "cannot attach the core ebpf program; running without it, so no connection is trusted; \
                     set [trust] backend = \"ctmark\" to trust with conntrack marks instead"
                ),
                TrustBackend::CtMark => error!(
                    code = %Issue::CoreProgramFailed,
                    error = e.as_str(),
                    "cannot attach the core ebpf program; running without it; trust uses conntrack marks and \
                     still works"
                ),
            }
            None
        }
    }
}

/// Takes the built-in outputs' maps out of the core program before privd owns it.
fn take_builtins(config: &Config, core: Option<&mut CoreProgram>) -> Option<Builtins> {
    if config.builtin_features.is_empty() {
        return None;
    }
    let not_started = |name: &str, e: &dyn std::fmt::Display| {
        error!(
            code = %Issue::FeatureLoadFailed,
            feature = name,
            error = %e,
            "cannot start the built-in feature; running without it (forwarding and inspection are not affected)"
        )
    };
    let Some(core) = core else {
        for output in &config.builtin_features {
            not_started(output.name(), &"the core ebpf program is not attached");
        }
        return None;
    };
    let elf = match elf::inspect(CoreProgram::features_elf()) {
        Ok(elf) => elf,
        Err(e) => {
            config.builtin_features.iter().for_each(|output| not_started(output.name(), &e));
            return None;
        }
    };
    let mut maps = Vec::new();
    for &output in &config.builtin_features {
        match core.take_map(output.map()) {
            Ok(map) => maps.push((output, map)),
            Err(e) => not_started(output.name(), &e),
        }
    }
    Some(Builtins { elf, entry: CORE_PROGRAM_NAME, maps })
}

/// The feature specs, read, checked and compiled into one program for the core.
struct LoadedSpecs {
    specs: Vec<(String, FeatureSpec, Duration)>,
    compiled: Compiled,
}

fn load_specs(config: &Config) -> Option<LoadedSpecs> {
    let not_started = |name: &str, e: &dyn std::fmt::Display| {
        error!(
            code = %Issue::FeatureLoadFailed,
            feature = name,
            error = %e,
            "cannot start the feature spec; running without it (forwarding and inspection are not affected)"
        )
    };
    let mut specs = Vec::new();
    for f in &config.feature_specs {
        let parsed = std::fs::read_to_string(f.spec.as_path())
            .map_err(|e| format!("cannot read {}: {e}", f.spec.as_path().display()))
            .and_then(|text| FeatureSpec::parse(&text, &f.name).map_err(|e| e.to_string()));
        match parsed {
            Ok(spec) => specs.push((f.name.clone(), spec, f.interval)),
            Err(e) => not_started(&f.name, &e),
        }
    }
    if specs.is_empty() {
        return None;
    }
    match compile(&specs.iter().map(|(_, spec, _)| spec).collect::<Vec<_>>()) {
        Ok(compiled) => Some(LoadedSpecs { specs, compiled }),
        Err(e) => {
            specs.iter().for_each(|(name, _, _)| not_started(name, &e));
            None
        }
    }
}

fn take_spec_outputs(specs: Option<LoadedSpecs>, core: Option<&mut CoreProgram>) -> Vec<SpecOutput> {
    let Some(loaded) = specs else { return Vec::new() };
    let Some(core) = core else {
        for (name, _, _) in &loaded.specs {
            error!(
                code = %Issue::FeatureLoadFailed,
                feature = name.as_str(),
                error = "the core ebpf program is not attached",
                "cannot start the feature spec; running without it (forwarding and inspection are not affected)"
            );
        }
        return Vec::new();
    };
    let mut outputs = Vec::new();
    for ((name, spec, interval), out) in loaded.specs.into_iter().zip(&loaded.compiled.outputs) {
        match core.take_map(&out.map) {
            Ok(map) => outputs.push(SpecOutput {
                name,
                definition: spec.definition,
                map,
                ring: out.ring,
                per_cpu: out.per_cpu,
                entries: out.entries,
                interval,
            }),
            Err(e) => error!(code = %Issue::FeatureLoadFailed, feature = name.as_str(), error = %e, "cannot start the feature spec"),
        }
    }
    outputs
}

async fn resolve_ports(config: &Config) -> Result<Vec<Port>, String> {
    let netlink = Netlink::connect().map_err(|e| e.to_string())?;
    let interfaces = netlink.interfaces().await.map_err(|e| e.to_string())?;
    ports::resolve(&config.port_specs(), &interfaces)
        .into_iter()
        .map(|port| port.map_err(|e| e.to_string()))
        .collect()
}

/// The interfaces the forward hook sees on a connection between LAN and WAN (firewall::Crossing).
async fn crossings(config: &Config) -> Result<Vec<Crossing>, String> {
    let netlink = Netlink::connect().map_err(|e| e.to_string())?;
    let interfaces = netlink.interfaces().await.map_err(|e| e.to_string())?;
    let ports: Vec<Port> = ports::resolve(&config.port_specs(), &interfaces)
        .into_iter()
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    let port = |role| ports.iter().find(|p| p.role == role).map(|p| &p.interface).ok_or(format!("no {role} port"));
    let (lan, wan) = (port(Role::Lan)?, port(Role::Wan)?);
    let crossing = |input: &str, output: &str| Crossing { input: input.to_owned(), output: output.to_owned() };
    match config.mode.value {
        Mode::Routed => Ok(vec![crossing(&lan.name, &wan.name), crossing(&wan.name, &lan.name)]),
        Mode::Bridge => {
            let bridge = lan
                .master
                .and_then(|index| interfaces.iter().find(|i| i.index == index))
                .ok_or(format!("{} is not in a bridge", lan.name))?;
            Ok(vec![crossing(&bridge.name, &bridge.name)])
        }
    }
}

fn clear_earlier_trust() {
    let start = Instant::now();
    match Conntrack::connect().and_then(|mut conntrack| firewall::untrust_all(&mut conntrack)) {
        Ok(untrusted) => {
            if untrusted.cleared + untrusted.gone > 0 {
                info!(
                    cleared = untrusted.cleared,
                    gone = untrusted.gone,
                    clear_ms = start.elapsed().as_millis() as u64,
                    "cleared trust left by an earlier run"
                );
            }
            for (tuple, e) in &untrusted.failed {
                let connection = tuple.to_string();
                error!(
                    code = %Issue::EarlierTrustKept,
                    connection = connection.as_str(),
                    error = %e,
                    "cannot clear trust left by an earlier run; this connection skips inspection until it ends"
                );
            }
        }
        Err(e) => error!(
            code = %Issue::EarlierTrustKept,
            error = %e,
            "cannot clear trust left by an earlier run; those connections skip inspection until they end"
        ),
    }
}

fn detach_core(core: CoreProgram) {
    let (prog_id, packets, redirected) = (core.id(), core.packets(), core.redirected());
    drop(core);
    match (packets, redirected) {
        (Ok(packets), Ok(redirected)) => info!(prog_id, packets, redirected, "core ebpf program detached"),
        (Err(e), _) | (_, Err(e)) => info!(prog_id, error = %e, "core ebpf program detached"),
    }
}

struct StopSignals {
    interrupt: Signal,
    terminate: Signal,
    hangup: Signal,
}

impl StopSignals {
    fn listen() -> io::Result<Self> {
        Ok(Self {
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
            hangup: signal(SignalKind::hangup())?,
        })
    }

    async fn recv(&mut self) -> &'static str {
        tokio::select! {
            _ = self.interrupt.recv() => "SIGINT",
            _ = self.terminate.recv() => "SIGTERM",
            _ = self.hangup.recv() => "SIGHUP",
        }
    }
}

async fn serve(
    config: &Config,
    nft: &Nft,
    inspection: Inspection,
    alert_file: Option<PathBuf>,
    privd: &mut LocalPrivd,
    core_watch: Option<CoreWatch>,
    control: Option<&ControlServer>,
    signals: &mut StopSignals,
    builtins: Option<Builtins>,
    spec_outputs: Vec<SpecOutput>,
) -> ExitCode {
    let mut core_watch = core_watch;
    let mut core_tick = time::interval(CoreWatch::INTERVAL);
    core_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut idle = IdleSweep::default();
    let mut idle_tick = time::interval(IdleSweep::INTERVAL);
    idle_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let (mut route_changes, mut next_hops, route_lookups) = next_hops(config, privd);
    privd.record_newly_trusted(next_hops.is_some());
    let mut hop_tick = time::interval(NextHops::INTERVAL);
    hop_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut suricata = match SpawnedSuricata::start(suricata_options(config)) {
        Ok(suricata) => suricata,
        Err(e) => {
            error!(code = %Issue::SuricataStartFailed, error = %e, "failed to start suricata");
            return ExitCode::FAILURE;
        }
    };
    let mut alert_file = alert_file;
    let mut alerts: Option<AlertWatch> = None;
    let (mut trust_agent, mut trust_tick) = match trust_agent(config, alert_file.is_some(), privd.can_trust()) {
        Some((agent, check_interval)) => {
            let mut tick = time::interval(check_interval);
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            (Some(agent), Some(tick))
        }
        None => (None, None),
    };
    let mut uninspected_since = Some(Instant::now());
    let mut stop_failed = false;
    let mut conntrack_monitor = ConntrackMonitor::default();
    let mut monitor_tick = time::interval(ConntrackMonitor::INTERVAL);
    monitor_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut copying_to = None;
    let mut copy_monitor = CopyMonitor::default();
    let mut copy_tick = time::interval(CopyMonitor::INTERVAL);
    copy_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut features = start_features(config, builtins, spec_outputs).await;
    let mut code = loop {
        tokio::select! {
            _ = features.step(), if !features.is_empty() => {}
            signal = signals.recv() => {
                info!(signal, "stopping");
                break ExitCode::SUCCESS;
            }
            _ = monitor_tick.tick() => conntrack_monitor.check(Conntrack::connect().and_then(|mut c| c.stats())),
            incoming = async {
                match control {
                    Some(control) => control.accept().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok(incoming) = incoming {
                    handle_request(incoming, privd).await;
                }
            }
            _ = idle_tick.tick(), if privd.backend() == TrustBackend::Tc && privd.core().is_some() => {
                idle.check(privd, Instant::now())
            }
            changed = async {
                match route_changes.as_mut() {
                    Some(changes) => changes.next().await,
                    None => std::future::pending().await,
                }
            } => match (changed, next_hops.as_mut()) {
                (Some(()), Some(hops)) => hops.route_changed(privd, Instant::now()),
                _ => {
                    warn!(code = %Issue::NextHopsOff, "stopped following route changes; next hops are no longer used");
                    let _ = privd.invalidate_next_hops();
                    privd.record_newly_trusted(false);
                    route_changes = None;
                    next_hops = None;
                }
            },
            _ = hop_tick.tick(), if next_hops.is_some() => {
                if let (Some(hops), Some(netlink)) = (next_hops.as_mut(), route_lookups.as_ref()) {
                    hops.check(privd, netlink, Instant::now()).await;
                }
            }
            _ = core_tick.tick(), if core_watch.is_some() => {
                if let Some(watch) = core_watch.as_mut() {
                    watch.check(bpf::tcx_ingress);
                }
            }
            found = async {
                match alerts.as_mut() {
                    Some(alerts) => alerts.next().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(agent) = trust_agent.as_mut() {
                    for alert in &found {
                        agent.on_alert(alert, privd, std::time::Instant::now());
                    }
                    agent.set_alerts_current(alerts.as_ref().is_none_or(AlertWatch::is_current));
                    if let Some(read_started) = alerts.as_ref().and_then(AlertWatch::read_started) {
                        agent.alerts_read(privd, read_started);
                    }
                }
            }
            _ = tick(&mut trust_tick) => {
                if let Some(agent) = trust_agent.as_mut() {
                    agent.check(privd, std::time::Instant::now());
                }
            }
            _ = copy_tick.tick(), if copying_to.is_some() => {
                if let Some(pid) = copying_to {
                    copy_monitor.check(pid, nflog::netfilter_sockets(pid));
                }
            }
            event = suricata.next_event() => match event {
                None => {
                    error!(code = %Issue::SupervisionEnded, "suricata supervision ended unexpectedly");
                    break ExitCode::FAILURE;
                }
                Some(Event::Ready { pid, .. }) => {
                    if let Err(e) = firewall::start_inspection(nft, inspection).await {
                        error!(code = %Issue::StartInspectionFailed, error = %e, "failed to send forwarded traffic to suricata");
                        break ExitCode::FAILURE;
                    }
                    if let Delivery::Copy(_) = inspection.delivery {
                        copying_to = Some(pid);
                    }
                    if let Some(path) = alert_file.take() {
                        let settings = &config.suricata;
                        alerts = Some(AlertWatch::new(path, settings.eve_interval.value));
                    }
                    if let Some(agent) = trust_agent.as_mut() {
                        agent.set_inspecting(true);
                    }
                    let uninspected_ms = uninspected_since.take().map_or(0, |since| since.elapsed().as_millis() as u64);
                    info!(delivery = %inspection.delivery, uninspected_ms, "forwarded traffic is inspected");
                }
                Some(Event::Stopped { .. }) => {
                    copying_to = None;
                    if let Some(agent) = trust_agent.as_mut() {
                        agent.set_inspecting(false);
                    }
                    if uninspected_since.is_none() {
                        if let Err(e) = firewall::stop_inspection(nft, inspection).await {
                            error!(
                                code = %Issue::StopInspectionFailed,
                                error = %e,
                                "failed to stop sending forwarded traffic to suricata; not restarting suricata"
                            );
                            stop_failed = true;
                            break ExitCode::FAILURE;
                        }
                        uninspected_since = Some(Instant::now());
                        log_uninspected(inspection.when_unavailable);
                    }
                    suricata.allow_restart();
                }
            }
        }
    };
    if uninspected_since.is_none() {
        match firewall::stop_inspection(nft, inspection).await {
            Ok(()) => log_uninspected(inspection.when_unavailable),
            Err(e) => {
                if !stop_failed {
                    error!(code = %Issue::StopInspectionFailed, error = %e, "failed to stop sending forwarded traffic to suricata");
                }
                code = ExitCode::FAILURE;
            }
        }
    }
    suricata.stop().await;
    if let Some(alerts) = alerts.as_mut() {
        alerts.finish();
    }
    code
}

async fn start_features(config: &Config, builtins: Option<Builtins>, spec_outputs: Vec<SpecOutput>) -> Features {
    if config.features.is_empty() {
        return Features::start(&[], builtins, spec_outputs, &[], &Current.log_dir().join("features"));
    }
    let ports = match resolve_ports(config).await {
        Ok(ports) => ports,
        Err(e) => {
            error!(code = %Issue::FeatureLoadFailed, error = e.as_str(), "cannot find the ports, so no feature program is started");
            return Features::start(&[], builtins, spec_outputs, &[], &Current.log_dir().join("features"));
        }
    };
    let ifindexes: Vec<u32> = ports.iter().map(|port| port.interface.index).collect();
    let specs: Vec<Spec<'_>> = config
        .features
        .iter()
        .map(|f| Spec {
            name: &f.name,
            program: f.program.as_path(),
            entry: &f.entry,
            definition: f.definition.as_path(),
            hook: f.hook,
            interval: f.interval,
        })
        .collect();
    Features::start(&specs, builtins, spec_outputs, &ifindexes, &Current.log_dir().join("features"))
}

async fn tick(interval: &mut Option<time::Interval>) {
    match interval {
        Some(interval) => {
            interval.tick().await;
        }
        None => std::future::pending().await,
    }
}

fn next_hops(config: &Config, privd: &LocalPrivd) -> (Option<RouteChanges>, Option<NextHops>, Option<Netlink>) {
    let ports = match privd.core().map(|core| core.ports()) {
        Some(&[a, b]) if config.mode.value == Mode::Routed && privd.backend() == TrustBackend::Tc => [a, b],
        _ => return (None, None, None),
    };
    let subscribed = RouteChanges::subscribe().and_then(|changes| Ok((changes, Netlink::connect()?)));
    match subscribed {
        Ok((changes, netlink)) => (Some(changes), Some(NextHops::new(ports)), Some(netlink)),
        Err(e) => {
            warn!(
                code = %Issue::NextHopsOff,
                error = %e,
                "cannot follow route changes; trusted packets have the kernel look up their route"
            );
            (None, None, None)
        }
    }
}

fn trust_agent(config: &Config, alerts: bool, fast_path: bool) -> Option<(TrustAgent, Duration)> {
    let trust = match &config.trust {
        TrustSettings::Manual { .. } => return None,
        TrustSettings::Auto(auto) => auto,
    };
    if !fast_path {
        warn!(
            code = %Issue::AutoTrustNoFastPath,
            "automatic trust is off because the core ebpf program is not attached; every connection is inspected"
        );
        return None;
    }
    if !alerts {
        warn!(
            code = %Issue::AutoTrustOff,
            "automatic trust is off because wnc-gw cannot see suricata's alerts; every connection is inspected"
        );
        return None;
    }
    info!(
        backend = %config.trust_backend.value,
        min_packets = trust.min_packets.value,
        min_age_s = trust.min_age.value.as_secs(),
        ttl_s = trust.ttl.value.as_secs(),
        check_interval_s = trust.check_interval.value.as_secs(),
        "automatic trust is on"
    );
    let agent = TrustAgent::new(TrustPolicy {
        min_packets: trust.min_packets.value,
        min_age: trust.min_age.value,
        ttl: trust.ttl.value,
    });
    Some((agent, trust.check_interval.value))
}

async fn alert_file(config: &Config) -> Option<PathBuf> {
    let suricata = Suricata::new(config.suricata.path.value.as_path());
    let log_dir = spawned::log_dir(Current.log_dir());
    match suricata
        .dump_config(config.suricata.config.value.as_path(), &spawned::FORCED_SETTINGS)
        .await
    {
        Ok(dump) => {
            let file = dump.alert_file(&log_dir);
            if file.is_none() {
                warn!(
                    code = %Issue::NoAlertOutput,
                    "suricata does not write alerts to a regular EVE file; wnc-gw cannot see alerts"
                );
            }
            file
        }
        Err(e) => {
            warn!(code = %Issue::AlertFileUnknown, error = %e, "cannot read suricata's config; wnc-gw cannot see alerts");
            None
        }
    }
}

async fn handle_request(mut incoming: Incoming, privd: &mut LocalPrivd) {
    let uid = incoming.uid.map_or(-1, i64::from);
    if !incoming.allowed {
        warn!(code = %Issue::ControlRejected, uid, "rejected a trust request from another account");
        incoming
            .reply(&Response::Error {
                message: "permission denied".to_owned(),
            })
            .await;
        return;
    }
    let response = match incoming.read().await {
        Ok(request) => answer(request, privd, uid),
        Err(e) => Response::Error { message: e.to_string() },
    };
    incoming.reply(&response).await;
}

fn answer(request: Request, privd: &mut LocalPrivd, uid: i64) -> Response {
    let error = |message: String| Response::Error { message };
    match request {
        Request::List => match privd.trusted() {
            Ok(flows) => Response::Trusted {
                flows: flows
                    .iter()
                    .map(|flow| Flow {
                        connection: Tuple::of(&flow.tuple),
                        packets_original: flow.original.packets,
                        bytes_original: flow.original.bytes,
                        packets_reply: flow.reply.packets,
                        bytes_reply: flow.reply.bytes,
                        next_hop_original: flow.next_hop_original(privd.route_generation()),
                        next_hop_reply: flow.next_hop_reply(privd.route_generation()),
                    })
                    .collect(),
            },
            Err(e) => error(e.to_string()),
        },
        Request::Trust { connection } => {
            let tuple = match connection.five_tuple() {
                Ok(tuple) => tuple,
                Err(e) => return error(e),
            };
            match privd.connection(&tuple) {
                Ok(c) if c.mark & FORWARDED_MARK != 0 && c.translated() && !privd.keeps_nat() => {
                    return error(format!(
                        "{tuple} is translated by NAT, which trusted packets would skip with the tc backend; \
                         use [trust] backend = \"ctmark\" to trust translated connections"
                    ));
                }
                Ok(c) if c.mark & FORWARDED_MARK != 0 => {}
                Ok(_) => return error(format!("{tuple} is not forwarded by the gateway")),
                Err(ConntrackError::NotFound) => return error(format!("{tuple}: connection not found")),
                Err(e) => return error(format!("{tuple}: {e}")),
            }
            match privd.trust(&tuple) {
                Ok(()) => {
                    let connection = tuple.to_string();
                    info!(
                        connection = connection.as_str(),
                        uid,
                        "connection trusted by request; its packets other than syn/fin/rst skip inspection"
                    );
                    Response::Done
                }
                Err(e) => error(format!("{tuple}: {e}")),
            }
        }
        Request::Untrust { connection } => {
            let tuple = match connection.five_tuple() {
                Ok(tuple) => tuple,
                Err(e) => return error(e),
            };
            match privd.untrust(&tuple) {
                Ok(()) => {
                    let connection = tuple.to_string();
                    info!(
                        connection = connection.as_str(),
                        uid,
                        "connection no longer trusted by request; its packets go to inspection again"
                    );
                    Response::Done
                }
                Err(PrivdError::NotTrusted) => error(format!("{tuple}: connection is not trusted")),
                Err(e) => error(format!("{tuple}: {e}")),
            }
        }
    }
}

fn log_uninspected(when_unavailable: WhenUnavailable) {
    let when = when_unavailable.to_string();
    match when_unavailable {
        WhenUnavailable::Accept => warn!(
            code = %Issue::Uninspected,
            when_unavailable = when.as_str(),
            "forwarded traffic passes without inspection"
        ),
        WhenUnavailable::Drop => warn!(
            code = %Issue::DroppedUninspected,
            when_unavailable = when.as_str(),
            "forwarded traffic is dropped without inspection"
        ),
    }
}

fn suricata_options(config: &Config) -> Options {
    Options {
        path: config.suricata.path.value.as_path().to_path_buf(),
        config: config.suricata.config.value.as_path().to_path_buf(),
        delivery: config.delivery(),
        ready_timeout: config.suricata.ready_timeout.value,
        stop_timeout: config.suricata.stop_timeout.value,
        fail_open: config.suricata.when_unavailable.value == WhenUnavailable::Accept,
        runtime_dir: Current.runtime_dir().to_path_buf(),
        log_dir: spawned::log_dir(Current.log_dir()),
    }
}
