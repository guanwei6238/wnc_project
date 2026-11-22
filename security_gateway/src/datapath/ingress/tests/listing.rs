use super::*;

#[test]
fn both_directions_are_listed_as_one_connection() {
    let t = tuple(Protocol::Udp, "10.0.1.2:5000", "10.0.2.2:6000");
    let key = key_of(&t).unwrap();
    let stats = |packets, direction| FlowStats {
        packets,
        direction,
        ..FlowStats::default()
    };
    let other = key_of(&tuple(Protocol::Tcp, "10.0.1.3:1", "10.0.2.2:2")).unwrap();
    let flows = pair_flows(vec![
        (key, stats(7, DIRECTION_ORIGINAL)),
        (other, stats(1, DIRECTION_ORIGINAL)),
        (key.reverse(), stats(3, DIRECTION_REPLY)),
    ]);
    assert_eq!(flows.len(), 2);
    let udp = flows.iter().find(|f| f.tuple.protocol() == Protocol::Udp).unwrap();
    assert_eq!((udp.tuple, udp.original.packets, udp.reply.packets), (t, 7, 3), "shown in the trusted direction");
}
