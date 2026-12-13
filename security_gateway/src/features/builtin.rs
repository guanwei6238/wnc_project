use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use serde::Deserialize;

/// The feature code compiled into the core program (gw-ebpf with builtin-features); each one is
/// switched on before loading by a .rodata global.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Feature {
    Perpacket,
    Firstn,
    Ladder,
    Timewindow,
    Window,
    Flowend,
    Connend,
}

/// One output of a feature: one map, read with its definition into features/<name>.jsonl.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Output {
    Perpacket,
    Firstn,
    Ladder,
    Timewindow,
    Window,
    WindowPartial,
    FlowendEnded,
    FlowendOpen,
    FlowendLost,
    ConnendEnded,
    ConnendConns,
    ConnendStats,
}

enum Size {
    Ring,
    Other,
}

/// Shared by perpacket and timewindow.
const LAST: &str = "LAST";
/// Unused when ladder is on: firstn then takes the index from ladder's count.
const FN_COUNT: &str = "FN_COUNT";
/// A ring buffer is a power of two and a multiple of the page size; 64 KiB is the largest page
/// size Linux uses (arm64).
const SMALLEST_RING: u32 = 64 * 1024;

impl Feature {
    pub const ALL: [Self; 7] = [Self::Perpacket, Self::Firstn, Self::Ladder, Self::Timewindow, Self::Window, Self::Flowend, Self::Connend];

    fn switch(self) -> &'static str {
        match self {
            Self::Perpacket => "FEAT_PERPACKET",
            Self::Firstn => "FEAT_FIRSTN",
            Self::Ladder => "FEAT_LADDER",
            Self::Timewindow => "FEAT_TIMEWINDOW",
            Self::Window => "FEAT_WINDOW",
            Self::Flowend => "FEAT_FLOWEND",
            Self::Connend => "FEAT_CONNEND",
        }
    }

    /// The maps only this feature uses (given the smallest size when it is off).
    fn maps(self) -> &'static [(&'static str, Size)] {
        match self {
            Self::Perpacket => &[("PP_STATS", Size::Other), ("PP_EVENTS", Size::Ring)],
            Self::Firstn => &[("FN_STATS", Size::Other), ("FN_EVENTS", Size::Ring)],
            Self::Ladder => &[("LD_FLOWS", Size::Other), ("LD_STATS", Size::Other), ("LD_EVENTS", Size::Ring)],
            Self::Timewindow => &[("TW_COUNTS", Size::Other)],
            Self::Window => &[("WIN", Size::Other), ("WINDOWS", Size::Ring)],
            Self::Flowend => &[("FLOWS", Size::Other), ("FL_ENDED", Size::Ring), ("SCRATCH", Size::Other), ("LOST", Size::Other)],
            Self::Connend => &[("CONNS", Size::Other), ("CE_ENDED", Size::Ring), ("STATS", Size::Other), ("BLANK", Size::Other)],
        }
    }
}

macro_rules! definition {
    ($path:literal) => {
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/builtin_features/", $path))
    };
}

impl Output {
    pub const ALL: [Self; 12] = [
        Self::Perpacket,
        Self::Firstn,
        Self::Ladder,
        Self::Timewindow,
        Self::Window,
        Self::WindowPartial,
        Self::FlowendEnded,
        Self::FlowendOpen,
        Self::FlowendLost,
        Self::ConnendEnded,
        Self::ConnendConns,
        Self::ConnendStats,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Perpacket => "perpacket",
            Self::Firstn => "firstn",
            Self::Ladder => "ladder",
            Self::Timewindow => "timewindow",
            Self::Window => "window",
            Self::WindowPartial => "window_partial",
            Self::FlowendEnded => "flowend_ended",
            Self::FlowendOpen => "flowend_open",
            Self::FlowendLost => "flowend_lost",
            Self::ConnendEnded => "connend_ended",
            Self::ConnendConns => "connend_conns",
            Self::ConnendStats => "connend_stats",
        }
    }

    pub fn feature(self) -> Feature {
        match self {
            Self::Perpacket => Feature::Perpacket,
            Self::Firstn => Feature::Firstn,
            Self::Ladder => Feature::Ladder,
            Self::Timewindow => Feature::Timewindow,
            Self::Window | Self::WindowPartial => Feature::Window,
            Self::FlowendEnded | Self::FlowendOpen | Self::FlowendLost => Feature::Flowend,
            Self::ConnendEnded | Self::ConnendConns | Self::ConnendStats => Feature::Connend,
        }
    }

    /// The map it reads (the definition's "map").
    pub fn map(self) -> &'static str {
        match self {
            Self::Perpacket => "PP_EVENTS",
            Self::Firstn => "FN_EVENTS",
            Self::Ladder => "LD_EVENTS",
            Self::Timewindow => "TW_COUNTS",
            Self::Window => "WINDOWS",
            Self::WindowPartial => "WIN",
            Self::FlowendEnded => "FL_ENDED",
            Self::FlowendOpen => "FLOWS",
            Self::FlowendLost => "LOST",
            Self::ConnendEnded => "CE_ENDED",
            Self::ConnendConns => "CONNS",
            Self::ConnendStats => "STATS",
        }
    }

    /// The definition (the same format as a [[features]] definition file) of the map it reads.
    pub fn definition(self) -> &'static str {
        match self {
            Self::Perpacket => definition!("perpacket/perpacket.json"),
            Self::Firstn => definition!("firstn/firstn.json"),
            Self::Ladder => definition!("ladder/ladder.json"),
            Self::Timewindow => definition!("timewindow/timewindow.json"),
            Self::Window => definition!("window/windows.json"),
            Self::WindowPartial => definition!("window/partial.json"),
            Self::FlowendEnded => definition!("flowend/ended.json"),
            Self::FlowendOpen => definition!("flowend/open.json"),
            Self::FlowendLost => definition!("flowend/lost.json"),
            Self::ConnendEnded => definition!("connend/ended.json"),
            Self::ConnendConns => definition!("connend/conns.json"),
            Self::ConnendStats => definition!("connend/stats.json"),
        }
    }

    /// How often a hash or array map is read (ring buffers are read as records arrive).
    pub fn interval(self) -> Duration {
        match self {
            Self::Timewindow | Self::FlowendLost | Self::ConnendStats => Duration::from_secs(10),
            _ => Duration::from_secs(1),
        }
    }
}

/// The globals and map sizes to load the core with for these outputs: their features switched
/// on, and every map no switched-on feature uses given the smallest size.
pub fn object_options(outputs: &[Output]) -> (BTreeMap<String, u32>, BTreeMap<String, u32>) {
    let on = |f: Feature| outputs.iter().any(|o| o.feature() == f);
    let mut globals = BTreeMap::new();
    let mut max_entries = BTreeMap::new();
    for feature in Feature::ALL {
        if on(feature) {
            globals.insert(feature.switch().to_string(), 1);
            continue;
        }
        for (map, size) in feature.maps() {
            let smallest = match size {
                Size::Ring => SMALLEST_RING,
                Size::Other => 1,
            };
            max_entries.insert(map.to_string(), smallest);
        }
    }
    if !on(Feature::Perpacket) && !on(Feature::Timewindow) {
        max_entries.insert(LAST.to_string(), 1);
    }
    if !on(Feature::Firstn) || on(Feature::Ladder) {
        max_entries.insert(FN_COUNT.to_string(), 1);
    }
    (globals, max_entries)
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown built-in feature {0:?} (known: {known})", known = Output::ALL.map(Output::name).join(", "))]
pub struct UnknownOutput(String);

impl FromStr for Output {
    type Err = UnknownOutput;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL.into_iter().find(|o| o.name() == s).ok_or_else(|| UnknownOutput(s.to_string()))
    }
}

impl fmt::Display for Output {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl<'de> Deserialize<'de> for Output {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests;
