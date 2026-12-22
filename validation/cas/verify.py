"""Integrity checks and a compact human-readable summary."""
from pathlib import Path
import hashlib, gzip, csv, sys, platform
import numpy as np

def digest(f):
    with (gzip.open(f,'rb') if str(f).endswith('.gz') else open(f,'rb')) as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()


def verify(folder, manifest):
    for line in Path(manifest).read_text().splitlines():
        checksum,name=line.split()
        if digest(folder/name)!=checksum:
            raise ValueError(f'Checksum failed for {name}')
    print(f'{manifest} verified')


def report(folder):
    with (folder/'cells.csv').open() as f:
        cells=list(csv.DictReader(f))
    benign=[c for c in cells if c['criterion']!='control']
    fail=[c for c in benign if c['criterion']=='fail']
    out=['# CAS validation • Study D','', '**Reproduction checks passed.**',
         '',f"**Scientific criterion {'failed' if fail else 'passed'}.** "
         f"{len(benign)-len(fail)} of {len(benign)} benign conditions met the 1% upper-bound criterion.",
         '', 'The control sequences measure sensitivity to dispersion. They have no attack labels.',
         '', '| Workload | 50,000 keys • 10 / 100 / 1,000 observations | 100,003 keys • 10 / 100 / 1,000 |',
         '|---|---:|---:|']
    for name in sorted(set(c['design'] for c in cells)):
        vals=[c['any'] for c in cells if c['design']==name]
        out.append(f"| {name} | {' / '.join(vals[:3])} | {' / '.join(vals[3:])} |")
    out+=['','Each count is out of 400 trials. See cells.csv for exact bounds and intervals.',
          '', 'A successful workflow certifies reproduction of these measurements. The original HTTP experiments and external peer review are outside this run.',
          '',(folder/'crosscheck.txt').read_text().strip(),'',
          f'Python {platform.python_version()}, NumPy {np.__version__}, {platform.system()} {platform.machine()}']
    result='\n'.join(out)+'\n'
    print(result)
    (folder/'summary.md').write_text(result)


if __name__=='__main__':
    here=Path(__file__).resolve().parent
    verify(here,here/'FROZEN.sha256')
    if len(sys.argv)>1:
        dest=Path(sys.argv[1])
        verify(dest,here/'EXPECTED.sha256')
        report(dest)
