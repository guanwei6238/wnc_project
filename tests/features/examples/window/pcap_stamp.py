"""Prepare pcaps for `wnc-gw features test` (classic pcap, Ethernet).

  stamp IN OUT
      BPF_PROG_TEST_RUN does not carry the pcap timestamp, so write it into the frame: bytes 0-7 (dst MAC and the
      first two bytes of the src MAC) become the capture time in ns (u64 little endian). The *_pcapts entries read
      it instead of bpf_ktime_get_ns(). Frame lengths do not change. Frames shorter than 14 bytes are dropped.
  split IN PREFIX [--mb 10]
      Same cut as `tcpdump -r IN -w PREFIX -C 10` (pcap2csv's first step): a new file starts before a packet is
      written when the current file is already larger than MB * 1,000,000 bytes. Files: PREFIX, PREFIX1, PREFIX2, ...
      Like libpcap, records longer than the file's snaplen are cut to snaplen (tcpdump -r does this, so pcap2csv
      saw the cut frames). A cut-off last record (e.g. from `head -c`) is ignored.
"""
import struct
import sys


def read(path):
    f = open(path, 'rb')
    head = f.read(24)
    magic = head[:4]
    if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1'):
        e = '<'
    elif magic in (b'\xa1\xb2\xc3\xd4', b'\xa1\xb2\x3c\x4d'):
        e = '>'
    else:
        sys.exit('error: not a classic pcap file: ' + path)
    nano = magic in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d')
    link = struct.unpack(e + 'I', head[20:24])[0]
    if link != 1:
        sys.exit('error: link type %d, only Ethernet (1) is supported' % link)
    def records():
        while True:
            rec = f.read(16)
            if len(rec) < 16:
                return
            sec, frac, incl, orig = struct.unpack(e + 'IIII', rec)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield sec, frac, orig, data
    return head, e, nano, records()


def stamp(src, dst):
    head, e, nano, records = read(src)
    out = open(dst, 'wb')
    out.write(head)
    n = dropped = 0
    for sec, frac, orig, data in records:
        if len(data) < 14:
            dropped += 1
            continue
        ts = sec * 1_000_000_000 + (frac if nano else frac * 1000)
        frame = bytearray(data)
        frame[0:8] = struct.pack('<Q', ts)
        out.write(struct.pack(e + 'IIII', sec, frac, len(frame), orig) + frame)
        n += 1
    print('stamped %d packets into %s (%d shorter than 14 bytes dropped)' % (n, dst, dropped))


def split(src, prefix, mb):
    head, e, _, records = read(src)
    snaplen = struct.unpack(e + 'I', head[16:20])[0]
    limit = mb * 1_000_000
    index, out, size, counts = 0, None, 0, []
    for sec, frac, orig, data in records:
        if out is None or size > limit:
            if out is not None:
                out.close()
                index += 1
            out = open(prefix + (str(index) if index else ''), 'wb')
            out.write(head)
            size = len(head)
            counts.append(0)
        data = data[:snaplen]
        out.write(struct.pack(e + 'IIII', sec, frac, len(data), orig) + data)
        size += 16 + len(data)
        counts[-1] += 1
    if out is not None:
        out.close()
    print('split into %d files: %s' % (len(counts), counts))


def main(argv):
    opts = {a.split('=')[0]: a.split('=')[1] for a in argv if a.startswith('--')}
    args = [a for a in argv if not a.startswith('--')]
    if len(args) == 3 and args[0] == 'stamp':
        stamp(args[1], args[2])
    elif len(args) == 3 and args[0] == 'split':
        split(args[1], args[2], int(opts.get('--mb', 10)))
    else:
        sys.exit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:])
