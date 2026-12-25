use std::path::PathBuf;
use std::time::Duration;

use security_gateway::config::ports::{MatchedBy, Role};
use security_gateway::features::hook::XdpMode;
use security_gateway::kernel::netif::{Interface, OperState, XdpAttachment, XdpMode as AttachedMode};

use super::*;

fn port(xdp: Option<XdpAttachment>) -> Port {
    Port {
        role: Role::Lan,
        interface: Interface {
            index: 2,
            name: "eth0".to_owned(),
            mac: None,
            perm_mac: None,
            admin_up: true,
            oper_state: OperState::Up,
            kind: None,
            master: None,
            driver: None,
            xdp,
        },
        matched_by: MatchedBy::Name,
    }
}

fn feature(name: &str, hook: Hook) -> FeatureSettings {
    FeatureSettings {
        name: name.to_owned(),
        program: "/f.o".parse().unwrap(),
        entry: "f".to_owned(),
        definition: "/f.json".parse().unwrap(),
        hook,
        interval: Duration::from_secs(1),
    }
}

#[test]
fn one_xdp_feature_per_port() {
    let one = [feature("a", Hook::Xdp(XdpMode::Native)), feature("b", Hook::TcEgress), feature("c", Hook::TcIngress)];
    assert_eq!(xdp_conflicts(&one, &[port(None)]), []);
    let two = [feature("a", Hook::Xdp(XdpMode::Native)), feature("b", Hook::Xdp(XdpMode::Generic))];
    let found = xdp_conflicts(&two, &[port(None)]);
    assert!(matches!(&found[..], [Finding { severity: Severity::Error, issue: Issue::FeatureXdpConflict, message }] if message.contains("a, b")));
}

#[test]
fn a_port_with_an_xdp_program_already() {
    let taken = port(Some(XdpAttachment { mode: AttachedMode::Generic, prog_id: Some(42) }));
    let found = xdp_conflicts(&[feature("a", Hook::Xdp(XdpMode::Generic))], &[taken.clone()]);
    assert!(matches!(&found[..], [Finding { message, .. }] if message.contains("XDP program 42")));
    assert_eq!(xdp_conflicts(&[feature("a", Hook::TcEgress)], &[taken]), [], "TC hooks are not limited");
}

/// Writes each (file name, contents) into a fresh directory; returns the directory.
fn spec_dir(test: &str, files: &[(&str, &str)]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wnc-gw-doctor-spec-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (name, text) in files {
        std::fs::write(dir.join(name), text).unwrap();
    }
    dir
}

fn spec_setting(name: &str, path: &std::path::Path) -> FeatureSpecSettings {
    FeatureSpecSettings { name: name.to_owned(), spec: path.to_str().unwrap().parse().unwrap(), interval: Duration::from_secs(1) }
}

fn errors(found: &[Finding]) -> Vec<&str> {
    found.iter().filter(|f| f.severity == Severity::Error && f.issue == Issue::FeatureDefinitionInvalid).map(|f| f.message.as_str()).collect()
}

#[test]
fn a_spec_that_cannot_be_read_is_reported_and_the_others_are_still_checked() {
    let dir = spec_dir("unreadable", &[("ok.json", security_gateway::features::spec::TEMPLATE_RING)]);
    let settings = [spec_setting("gone", &dir.join("gone.json")), spec_setting("folder", &dir), spec_setting("ok", &dir.join("ok.json"))];
    let found = check_specs(&settings);
    let errors = errors(&found);
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors[0].starts_with("feature gone: cannot read") && errors[1].starts_with("feature folder: cannot read"), "{errors:?}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_spec_that_does_not_parse_names_its_file() {
    let dir = spec_dir("bad", &[("bad.json", r#"{"ring": {}, "value": [{"name": "n", "from": "ip.nope"}]}"#), ("empty.json", "")]);
    let found = check_specs(&[spec_setting("bad", &dir.join("bad.json")), spec_setting("empty", &dir.join("empty.json"))]);
    let errors = errors(&found);
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert!(errors[0].contains("bad.json") && errors[0].contains("unknown packet field"), "{errors:?}");
    assert!(errors[1].contains("empty.json") && errors[1].contains("invalid spec"), "{errors:?}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn specs_that_each_pass_but_do_not_fit_together_are_one_finding() {
    let dir = spec_dir("five", &[("r.json", security_gateway::features::spec::TEMPLATE_RING)]);
    let five: Vec<FeatureSpecSettings> = (0..5).map(|i| spec_setting(&format!("r{i}"), &dir.join("r.json"))).collect();
    let found = check_specs(&five);
    assert_eq!(errors(&found), ["feature specs: they do not fit in one program: more than 4 ring and record specs"]);
    assert_eq!(errors(&check_specs(&five[..4])), Vec::<&str>::new());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_spec_that_parses_but_does_not_compile_is_reported() {
    let fields: Vec<String> = (0..16).map(|i| format!(r#"{{"name": "f{i}", "from": "ip.proto"}}"#)).collect();
    let dir = spec_dir("compile", &[("wide.json", &format!(r#"{{"ring": {{}}, "value": [{}]}}"#, fields.join(", ")))]);
    let found = check_specs(&[spec_setting("wide", &dir.join("wide.json"))]);
    let errors = errors(&found);
    assert!(matches!(&errors[..], [e] if e.contains("do not fit in one program") && e.contains("at most 16 fields")), "{errors:?}");
    std::fs::remove_dir_all(dir).unwrap();
}
