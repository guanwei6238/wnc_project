use super::*;

fn dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("wnc-gw-sink-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn appends_lines_to_a_file_only_its_group_can_read() {
    let dir = dir("lines");
    let mut sink = Sink::open(&dir, "flows").unwrap();
    sink.write(b"{\"a\":1}\n").unwrap();
    sink.write(b"").unwrap();
    sink.write(b"{\"a\":2}\n").unwrap();
    assert_eq!(fs::read_to_string(dir.join("flows.jsonl")).unwrap(), "{\"a\":1}\n{\"a\":2}\n");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(fs::metadata(dir.join("flows.jsonl")).unwrap().permissions().mode() & 0o777, 0o640);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn rotates_at_the_size_limit_and_keeps_one_old_file() {
    let dir = dir("rotate");
    let mut sink = Sink::open_with(&dir, "f", 100).unwrap();
    for _ in 0..12 {
        sink.write(b"{\"ts_ms\":1,\"feature\":\"f\",\"a\":1}\n").unwrap();
    }
    let old = fs::metadata(dir.join("f.jsonl.1")).unwrap().len();
    let new = fs::metadata(dir.join("f.jsonl")).unwrap().len();
    assert!(old >= 100, "{old}");
    assert!(new < 100, "{new}");
    fs::remove_dir_all(&dir).unwrap();
}

const LINE: &[u8] = b"{\"ts_ms\":1,\"feature\":\"f\",\"a\":1}\n";
const CHILD: &str = "WNC_GW_SINK_LIMIT_DIR";

#[test]
fn a_failed_write_leaves_only_whole_lines() {
    let dir = dir("partial");
    fs::create_dir_all(&dir).unwrap();
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(r#"trap '' XFSZ; exec prlimit --fsize=4100 "$0" --exact features::runtime::tests::write_past_a_file_size_limit --ignored --quiet"#)
        .arg(std::env::current_exe().unwrap())
        .env(CHILD, &dir)
        .stdout(std::process::Stdio::null())
        .status()
        .expect("this test needs sh and prlimit");
    assert!(status.success(), "the write under a file size limit did not fail as it should");
    let text = fs::read_to_string(dir.join("f.jsonl")).unwrap();
    fs::remove_dir_all(&dir).unwrap();
    let broken: Vec<&str> = text.split_inclusive('\n').filter(|l| serde_json::from_str::<serde_json::Value>(l).is_err()).collect();
    assert!(
        broken.is_empty(),
        "REVIEW B9: a write that failed part way (here a file size limit, like a full disk) left {} bytes of a line: {:?}",
        broken.iter().map(|l| l.len()).sum::<usize>(),
        broken
    );
}

#[test]
#[ignore = "run by a_failed_write_leaves_only_whole_lines under a file size limit"]
fn write_past_a_file_size_limit() {
    let Some(dir) = std::env::var_os(CHILD) else { return };
    let mut sink = Sink::open(Path::new(&dir), "f").unwrap();
    sink.write(&LINE.repeat(10)).unwrap();
    assert!(sink.write(&LINE.repeat(300)).is_err());
}

fn share<'a>(bytes: &'a [u8], entry: &'a str, hook: Hook, map: &'a str) -> Share<'a> {
    Share { bytes, entry, hook, map }
}

#[test]
fn features_on_the_same_program_share_one_load() {
    let flowend: &[u8] = b"flowend.o";
    let groups = shared(&[
        share(flowend, "flowend_tc", Hook::TcEgress, "ENDED"),
        share(flowend, "flowend_tc", Hook::TcEgress, "FLOWS"),
        share(flowend, "flowend_tc", Hook::TcEgress, "LOST"),
    ]);
    assert_eq!(groups, [vec![0, 1, 2]]);
}

#[test]
fn a_different_program_entry_or_hook_is_loaded_on_its_own() {
    let (a, b): (&[u8], &[u8]) = (b"a.o", b"b.o");
    let groups = shared(&[
        share(a, "tc", Hook::TcEgress, "M"),
        share(b, "tc", Hook::TcEgress, "N"),
        share(a, "other", Hook::TcEgress, "N"),
        share(a, "tc", Hook::TcIngress, "N"),
        share(a, "tc", Hook::TcEgress, "N"),
    ]);
    assert_eq!(groups, [vec![0, 4], vec![1], vec![2], vec![3]]);
}

#[test]
fn a_map_read_twice_gets_its_own_copy_of_the_program() {
    let a: &[u8] = b"a.o";
    let groups = shared(&[
        share(a, "tc", Hook::TcEgress, "M"),
        share(a, "tc", Hook::TcEgress, "M"),
        share(a, "tc", Hook::TcEgress, "N"),
    ]);
    assert_eq!(groups, [vec![0, 2], vec![1]]);
}
