#!/usr/bin/env bash
# Prints the top page-in sources of the stages whose names contain the arguments.
cd "$(dirname "$0")/.."
slots=${SLOTS:-99}
pow2=1
while [ "$pow2" -lt "$slots" ]; do pow2=$((pow2 * 2)); done
clang -O2 -g -w -I rt -I host -I build/fixed -I build -I "$(brew --prefix wabt)/include" \
    -DPG_COUNT -DPG_PROFILE -DPG_BITS="${BITS:-8}" -DPG_SLOTS="$slots" -DPG_SLOTS_POW2="$pow2" \
    -DPG_COUNTER_SLOTS="${CTR:-10}" -DPG_TLB=32 \
    build/fixed/prover_paged.c rt/pg_cache.c rt/gf.c host/weights.c sim/main.c -o build/fixed/sim-prof
build/fixed/sim-prof data > build/fixed/profile-data.txt 2>&1
for st in "$@"; do awk -v s="$st" 'index($0,s)&&/ in /{f=1;n=0} f{n++; if(n==1||n>=3) print; if(n>=14){exit}}' build/fixed/profile-data.txt | python3 -c "
import sys,subprocess,re
for line in sys.stdin:
    line=line.rstrip()
    m=re.match(r'^\s+(\d+)\s+(F?_?R\S+)$',line)
    if m:
        name=m.group(2); name=name[1:] if name.startswith('F') else name
        name=re.sub(r'0x([0-9A-F]{2})',lambda k:chr(int(k.group(1),16)),name)
        if not name.startswith('_'): name='_'+name
        d=subprocess.run(['rustfilt'],input=name,capture_output=True,text=True).stdout.strip()
        d=d.replace('halo2_proofs::plonk::hinoki::','')
        print(f'{m.group(1):>10}  {d[:150]}')
    else: print(line[:150])
"; done
