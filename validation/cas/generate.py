"""Frozen offline integer sequence generator. No access to historical or network data."""
from pathlib import Path
import numpy as np
import gzip

ROOT=Path(__file__).resolve().parent
DESIGNS=('uniform','grid','thinned','stratified','pages','hot','snapshot','two_ranges',
         'gamma1','gamma2','gamma4')


def generate(r,D,n,k):
    if k==0:
        return r.choice(D,size=n,replace=False)
    if k==1:
        x=np.arange(n)*(D//n)
    elif k==2:
        while True:
            x=np.r_[0,np.cumsum(r.geometric(.6,n-1))]*(D//(4*n))
            if x[-1]<D:
                break
    elif k==3:
        bins=np.arange(n+1)*D//n
        return r.permutation(r.integers(bins[:-1],bins[1:]))
    elif k==4:
        start=r.choice(D//10,size=n//10,replace=False)*10
        return (start[:,None]+np.arange(10)).ravel()
    elif k==5:
        return r.choice(r.choice(D,size=n//2,replace=False),size=n,replace=True)
    elif k==6:
        keys=r.choice(D,size=n//2,replace=False)
        return np.r_[keys,keys[::-1]]
    elif k==7:
        center=r.choice(D,size=2,replace=False)
        return (r.choice(center,size=n)+r.integers(0,D//50,size=n))%D
    else:
        z=np.r_[0.,np.cumsum(r.gamma((1,2,4)[k-8],1,n-1))]
        x=np.rint(z/z[-1]*(4*D//5)).astype(int)
    return r.permutation(x+r.integers(D-int(x[-1])))


def produce():
    with gzip.GzipFile(str(ROOT/'sequences.tsv.gz'),'wb',mtime=0,compresslevel=5) as f:
        for D in (50000,100003):
            for n in (10,100,1000):
                for k,design in enumerate(DESIGNS):
                    for i in range(400):
                        r=np.random.Generator(np.random.PCG64(np.random.SeedSequence([39271703,D,n,k,i])))
                        values=generate(r,D,n,k)
                        assert len(values)==n and min(values)>=0 and max(values)<D
                        uid=f'{D}_{n}_{design}_{i}'
                        row=uid+'\t'+' '.join(map(str,values.tolist()))+'\n'
                        f.write(row.encode('ascii'))


if __name__=='__main__':
    produce()
