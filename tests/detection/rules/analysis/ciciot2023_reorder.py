# CICIoT2023 的 TCP 封包順序是亂的（analysis/ciciot2023.md「封包順序」）。用法：ciciot2023_reorder.py <in.pcap> <out.pcap>
# 依因果關係重排：封包 ack 到對方還沒出現的資料時先扣住，等對方封包出現（最多 2 秒）
import struct,sys
from collections import defaultdict
def run(p,out):
    f=open(p,'rb');g=open(out,'wb');g.write(f.read(24));hi={};held=defaultdict(list);n=k=0;emitT=0
    def w(b,T):
        g.write(struct.pack('<IIII',int(T),int((T%1)*1e6),len(b),len(b))+b)
    def info(b):
        if b[12:14]!=b'\x08\0' or b[23]!=6:return None
        ih=(b[14]&15)*4;o=14+ih;fl=b[o+13];sq,ak=struct.unpack_from('>II',b,o+4);ln=(b[16]<<8|b[17])-ih-(b[o+12]>>4)*4+(fl&1)+(fl>>1&1)
        me=b[26:30]+b[o:o+2]+b[30:34]+b[o+2:o+4];ot=b[30:34]+b[o+2:o+4]+b[26:30]+b[o:o+2]
        return me,ot,fl,sq+ln&0xffffffff,ak
    def ok(i):
        me,ot,fl,e,ak=i
        if not fl&16 or fl&4:return True
        if ot in hi:return (ak-hi[ot]&0xffffffff)==0 or (ak-hi[ot]&0xffffffff)>1<<31
        return me not in hi      # 沒看過對方：只有自己先送過 SYN 時才扣住
    def emit(b,i,T):
        if i:
            me,e=i[0],i[3]
            if i[2]&2 or me not in hi or (e-hi[me]&0xffffffff)<1<<31: hi[me]=e
        w(b,T)
    while 1:
        h=f.read(16)
        if len(h)<16:break
        s,u,cl,l=struct.unpack('<IIII',h);b=f.read(cl);T=s+u/1e6;n+=1;i=info(b)
        if i and i[2]&0x17==2: hi.pop(i[1],None)
        for q in [q for q,v in held.items() if v and T-v[0][2]>2]:
            for bb,ii,_ in held.pop(q): emit(bb,ii,T)
        if i and (held.get(i[0]) or not ok(i)): held[i[0]].append((b,i,T));k+=1;continue
        emit(b,i,T)
        if i:
            work=[i[1],i[0]];
            while work:
                q=work.pop()
                while held.get(q) and ok(held[q][0][1]):
                    bb,ii,_=held[q].pop(0);emit(bb,ii,T);work.append(ii[1])
    for v in held.values():
        for bb,ii,_ in v: emit(bb,ii,T)
    print(p,n,'held',k)
run(sys.argv[1], sys.argv[2])
