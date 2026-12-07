import sys, itertools, math, collections
from Crypto.Cipher import AES
keys=[bytes.fromhex(l.strip()) for l in open(sys.argv[1]) if l.strip()]
def ent(x):
    c=collections.Counter(x); return -sum(v/len(x)*math.log2(v/len(x)) for v in c.values())
for f in sys.argv[2:]:
    b=open(f,'rb').read(); b=b[:len(b)//16*16][:65536]
    best=[]
    for k in keys:
        for iv in keys+[bytes(16)]:
            x=AES.new(k,AES.MODE_CBC,iv).decrypt(b)
            best.append((ent(x),k.hex()[:8],iv.hex()[:8]))
        x=AES.new(k,AES.MODE_ECB).decrypt(b); best.append((ent(x),k.hex()[:8],'ECB'))
    best.sort(); print(f.split('/')[-1], [ (round(e,3),k,i) for e,k,i in best[:3]])
