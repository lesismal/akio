import re,sys,statistics as st,collections
cur=None; d=collections.defaultdict(lambda: collections.defaultdict(list))
for l in open(sys.argv[1]):
    m=re.match(r'== round \d+ (\w+) (\w+)',l)
    if m: cur=m.group(1); continue
    m=re.match(r'(.+?)\s+akio\s+([\d.]+) ns\s+regex\s+([\d.]+) ns',l)
    if m and cur:
        d[m.group(1).strip()][cur].append(float(m.group(2))); d[m.group(1).strip()]['regex'].append(float(m.group(3)))
for k,v in d.items():
    b,n,r=st.median(v['base']),st.median(v['new']),st.median(v['regex'])
    print(f"{k[:52]:52} base {b:9.1f} new {n:9.1f} new/base {n/b:5.3f} regex {r:9.1f} new/regex {n/r:5.2f}  base {min(v['base']):.1f}-{max(v['base']):.1f} new {min(v['new']):.1f}-{max(v['new']):.1f}")
