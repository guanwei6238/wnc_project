"""Reads a classic pcap and parses packets the way shared_prog/src/main.rs does."""
import struct


def frames(path):
    """Yields (ts_ns, frame bytes) for each packet of a classic pcap (µs or ns, either byte order)."""
    with open(path, 'rb') as f:
        head = f.read(24)
        magic = head[:4]
        order = {b'\xd4\xc3\xb2\xa1': '<', b'\x4d\x3c\xb2\xa1': '<', b'\xa1\xb2\xc3\xd4': '>', b'\xa1\xb2\x3c\x4d': '>'}[magic]
        nano = magic in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d')
        rec = struct.Struct(order + 'IIII')
        while True:
            r = f.read(16)
            if len(r) < 16:
                return
            sec, frac, incl, _ = rec.unpack(r)
            yield sec * 1_000_000_000 + (frac if nano else frac * 1000), f.read(incl)


def parse(b):
    """The fields of an Ethernet + IPv4 frame, or None (same rules as the eBPF parse())."""
    if len(b) < 34 or b[12:14] != b'\x08\x00' or b[14] >> 4 != 4:
        return None
    ihl = b[14] & 0x0f
    if ihl < 5:
        return None
    ip_len = ihl * 4
    p = {
        'saddr': b[26:30], 'daddr': b[30:34], 'sport': 0, 'dport': 0, 'proto': b[23], 'tcp_flags': 0,
        'ip_len': ip_len, 'total_len': struct.unpack('!H', b[16:18])[0], 'has_l4': False,
    }
    frag_off = struct.unpack('!H', b[20:22])[0] & 0x1fff
    l4 = 14 + ip_len
    if frag_off == 0 and p['proto'] in (6, 17) and len(b) >= l4 + 4:
        p['sport'], p['dport'] = struct.unpack('!HH', b[l4:l4 + 4])
        p['has_l4'] = True
        if p['proto'] == 6 and len(b) >= l4 + 14:
            p['tcp_flags'] = b[l4 + 13]
    return p


def ip(a):
    return '.'.join(str(x) for x in a)


def flow_key(p):
    """Both directions share a key: the smaller (address, port) first."""
    s, d = (p['saddr'], p['sport']), (p['daddr'], p['dport'])
    a, b = (s, d) if s <= d else (d, s)
    return (ip(a[0]), ip(b[0]), a[1], b[1], p['proto'])
