"""Measure the frozen test, using only local files."""
from collections import defaultdict
from pathlib import Path
from statistics import NormalDist
from math import sqrt,comb
import csv
import gzip
import json
from spacing import scores

ROOT=Path(__file__).resolve().parent
CFG=json.loads((ROOT/'settings.json').read_text())


def wilson(k,n):
    z=NormalDist().inv_cdf(.975)
    p=k/n
    a=p+z*z/(2*n)
    b=z*sqrt(p*(1-p)/n+z*z/(4*n*n))
    return [(a+i*b)/(1+z*z/n) for i in (-1,1)]


def upper(k,n):
    if k==n:
        return 1.
    lo,hi=0.,1.
    for _ in range(60):
        p=(lo+hi)/2
        if sum(comb(n,j)*p**j*(1-p)**(n-j) for j in range(k+1))>.05:
            lo=p
        else:
            hi=p
    return hi


def evaluate():
    groups=defaultdict(list)
    seen=set()
    with gzip.open(ROOT/'sequences.tsv.gz','rt') as f, (ROOT/'prefixes.tsv').open('w') as fp, (ROOT/'trials.csv').open('w',newline='') as ft:
        fp.write('id\tlook\tdistinct\tplain\tcas\n')
        w=csv.writer(ft,lineterminator='\n')
        w.writerow(['id','any','early','last','plain_any','first_alarm'])
        for line in f:
            uid,seq=line.strip().split('\t')
            D,n,tail=uid.split('_',2)
            design,rep=tail.rsplit('_',1)
            D,n=int(D),int(n)
            keys=list(map(int,seq.split()))
            if uid in seen or len(keys)!=n or min(keys)<0 or max(keys)>=D or not 0<=int(rep)<400:
                raise ValueError(uid)
            seen.add(uid)
            looks=[v for v in CFG['looks'] if v<n]+[n]
            alarms=[]
            plain=False
            for look in looks:
                x=set(keys[:look])
                raw,cas=scores(x)
                fp.write(f'{uid}\t{look}\t{len(x)}\t{raw}\t{cas}\n')
                if cas>CFG['adjusted']:
                    alarms.append(look)
                plain |= raw>CFG['plain']
            row=[int(bool(alarms)),int(any(v<n for v in alarms)),int(n in alarms),int(plain)]
            w.writerow([uid,*row,alarms[0] if alarms else 0])
            groups[design,D,n].append(row)
    if len(seen)!=26400 or len(groups)!=66:
        raise ValueError('Unexpected trial grid')
    with (ROOT/'cells.csv').open('w',newline='') as f:
        w=csv.writer(f,lineterminator='\n')
        w.writerow(['design','domain','length','trials','any','early','last','plain_any',
                    'fraction','wilson_low','wilson_high','upper95','criterion'])
        for (design,D,n),rows in sorted(groups.items()):
            N=len(rows)
            if N!=400:
                raise ValueError('Cell size')
            k,early,last,plain=map(sum,zip(*rows))
            bound=upper(k,N)
            status='control' if design.startswith('gamma') else ('pass' if bound<=.01 else 'fail')
            w.writerow([design,D,n,N,k,early,last,plain,*[f'{p:.9f}' for p in (k/N,*wilson(k,N),bound)],status])


if __name__=='__main__':
    evaluate()
