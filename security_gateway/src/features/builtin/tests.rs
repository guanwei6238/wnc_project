use std::collections::BTreeSet;

use super::*;
use crate::datapath::{CORE_PROGRAM_NAME, CoreProgram};
use crate::features::{check::check, definition::Definition, elf::inspect, hook::Hook};

const CORE_MAPS: [&str; 4] = ["COUNTERS", "TRUST", "PEER", "CONFIG"];

#[test]
fn names_round_trip_and_are_unique() {
    let names: BTreeSet<&str> = Output::ALL.iter().map(|o| o.name()).collect();
    assert_eq!(names.len(), Output::ALL.len());
    for output in Output::ALL {
        assert_eq!(output.name().parse::<Output>(), Ok(output));
        assert_eq!(output.to_string(), output.name());
    }
    assert!("flowend".parse::<Output>().is_err(), "a feature with several outputs is named by its outputs");
}

#[test]
fn every_definition_matches_the_core_program() {
    let elf = inspect(CoreProgram::features_elf()).unwrap();
    for output in Output::ALL {
        let definition = Definition::parse(output.definition()).unwrap_or_else(|e| panic!("{output}: {e}"));
        assert_eq!(definition.map, output.map(), "{output}: Output::map is not the definition's map");
        let owner = output.feature().maps().iter().any(|(map, _)| *map == output.map());
        assert!(owner, "{output}: {} is not among {:?}'s maps", output.map(), output.feature());
        let problems = check(&definition, &elf, CORE_PROGRAM_NAME, Hook::TcIngress);
        assert!(!problems.iter().any(|p| p.blocks_loading()), "{output}: {problems:?}");
    }
}

#[test]
fn every_feature_map_exists_and_nothing_else_stays_large_when_all_are_off() {
    let elf = inspect(CoreProgram::features_elf()).unwrap();
    let (globals, shrunk) = object_options(&[]);
    assert!(globals.is_empty());
    for map in shrunk.keys() {
        assert!(elf.maps.contains_key(map), "{map} is not in the core program");
    }
    for (map, info) in &elf.maps {
        // The feature specs' maps (SP_*, SPEC_PROGS) are sized by the specs, not by these switches.
        if CORE_MAPS.contains(&map.as_str()) || map.starts_with('.') || map.starts_with("SP_") || map == "SPEC_PROGS" {
            continue;
        }
        assert!(shrunk.contains_key(map), "{map} ({} entries) stays at full size with every feature off", info.max_entries);
    }
}

#[test]
fn switches_and_sizes_follow_the_outputs() {
    let (globals, shrunk) = object_options(&[Output::FlowendEnded, Output::FlowendOpen]);
    assert_eq!(globals.into_iter().collect::<Vec<_>>(), [("FEAT_FLOWEND".to_string(), 1)]);
    for map in ["FLOWS", "FL_ENDED", "SCRATCH", "LOST"] {
        assert!(!shrunk.contains_key(map), "{map} of a switched-on feature was shrunk");
    }
    assert_eq!(shrunk.get("CE_ENDED"), Some(&SMALLEST_RING));
    assert_eq!(shrunk.get("CONNS"), Some(&1));
    assert_eq!(shrunk.get("LAST"), Some(&1));
    assert_eq!(shrunk.get("FN_COUNT"), Some(&1));
}

#[test]
fn the_shared_maps_stay_while_a_feature_reads_them() {
    for outputs in [&[Output::Perpacket][..], &[Output::Timewindow], &[Output::Perpacket, Output::Timewindow]] {
        assert!(!object_options(outputs).1.contains_key(LAST), "{outputs:?}");
    }
    assert!(!object_options(&[Output::Firstn]).1.contains_key(FN_COUNT));
    let (globals, shrunk) = object_options(&[Output::Firstn, Output::Ladder]);
    assert_eq!(globals.len(), 2);
    assert_eq!(shrunk.get(FN_COUNT), Some(&1), "with ladder on, firstn counts with ladder's map");
}
