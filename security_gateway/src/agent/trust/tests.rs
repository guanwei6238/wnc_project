use std::net::SocketAddr;

use crate::kernel::conntrack::Counters;
use super::*;

mod alerts;
mod closed;
mod machine;
mod nat;
mod observe;
mod privd;

const POLICY: TrustPolicy = TrustPolicy {
    min_packets: 10,
    min_age: Duration::from_secs(5),
    ttl: Duration::from_secs(60),
};

fn tuple(protocol: Protocol, src: &str, dst: &str) -> FiveTuple {
    FiveTuple::new(protocol, src.parse::<SocketAddr>().unwrap(), dst.parse::<SocketAddr>().unwrap()).unwrap()
}

fn tcp() -> FiveTuple {
    tuple(Protocol::Tcp, "10.0.1.2:40000", "10.0.2.2:5001")
}

fn conn(id: u32, original: FiveTuple, packets: (u64, u64), mark: u32) -> Connection {
    let reply = FiveTuple::new(original.protocol(), original.dst(), original.src()).unwrap();
    Connection {
        id,
        original,
        reply,
        tcp_state: (original.protocol() == Protocol::Tcp).then_some(TcpState::Established),
        timeout_s: Some(300),
        mark,
        original_counters: Some(Counters { packets: packets.0, bytes: packets.0 * 100 }),
        reply_counters: Some(Counters { packets: packets.1, bytes: packets.1 * 100 }),
    }
}

fn alert_on(t: &FiveTuple, sid: u64) -> Alert {
    Alert {
        flow_id: Some(42),
        protocol: "TCP".into(),
        src: Some(t.src().ip()),
        src_port: Some(t.src().port()),
        dst: Some(t.dst().ip()),
        dst_port: Some(t.dst().port()),
        signature_id: sid,
        signature: "test".into(),
        action: "allowed".into(),
    }
}

fn agent() -> TrustAgent {
    let mut agent = TrustAgent::new(POLICY);
    agent.set_inspecting(true);
    agent
}

fn after(start: Instant, secs: u64) -> Instant {
    start + Duration::from_secs(secs)
}
