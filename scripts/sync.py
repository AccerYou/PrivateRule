#!/usr/bin/env python3
"""Strict, domain-only supplementary rules. No scripts, MITM, or credentials."""
import argparse, hashlib, json, re, sys, urllib.request
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
MAX_BYTES=4*1024*1024
TYPES={'DOMAIN','DOMAIN-SUFFIX','DOMAIN-KEYWORD'}
VALID_DOMAIN=re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$',re.I)

def fetch(url):
    if not url.startswith('https://'):raise ValueError('HTTPS required')
    req=urllib.request.Request(url,headers={'User-Agent':'Loon-Rules-V2/1.0'})
    with urllib.request.urlopen(req,timeout=35) as r:
        if not r.url.startswith('https://'):raise ValueError('insecure redirect')
        b=r.read(MAX_BYTES+1)
    if len(b)>MAX_BYTES:raise ValueError('file too large')
    s=b.decode('utf-8-sig')
    if '<html' in s[:1000].lower() or '<!doctype' in s[:1000].lower():raise ValueError('HTML instead of rules')
    return s

def normalize(text,exclude=(),strict=False):
    out=[];seen=set(); skipped=0
    for line in text.splitlines():
        line=line.strip()
        if not line or line.startswith(('#',';','//')):continue
        parts=[p.strip() for p in line.split(',')]; t=parts[0].upper()
        if t not in TYPES or len(parts)!=2:
            if strict:raise ValueError(f'Unsupported custom rule: {line}')
            skipped+=1;continue
        d=parts[1].lower().rstrip('.')
        valid=bool(re.fullmatch(r'[a-z0-9_.-]{1,100}',d)) if t=='DOMAIN-KEYWORD' else bool(VALID_DOMAIN.fullmatch(d))
        if not valid:
            if strict:raise ValueError(f'Invalid custom domain: {d}')
            skipped+=1;continue
        if d.endswith('.skk.moe') or any(d==e or d.endswith('.'+e) or (t=='DOMAIN-SUFFIX' and e.endswith('.'+d)) for e in exclude):
            skipped+=1;continue
        row=f'{t},{d}'
        if row not in seen:seen.add(row);out.append(row)
    return out,skipped

def keys(text):
    return set(normalize(text)[0])

def validate_change(old,new,minimum,maximum,allow_large=False):
    if not minimum<=len(new)<=maximum:raise ValueError(f'count {len(new)} outside [{minimum},{maximum}]')
    if old and not allow_large:
        removed=len(old-set(new)); added=len(set(new)-old)
        if removed>max(3,len(old)*.35) or added>max(10,len(old)*.75):raise ValueError(f'large change +{added}/-{removed}; manual review required')

def baseline_index(manifest):
    out={}
    for b in manifest['baseline']:
        p=ROOT/b['file']
        if p.exists():
            for k in keys(p.read_text(encoding='utf-8')):out.setdefault(k,[]).append(b['policy'])
    return out

def overlap(rule,index):
    t,d=rule.split(',',1); result=set(index.get(rule,[]))
    if t in ('DOMAIN','DOMAIN-SUFFIX'):
        labels=d.split('.')
        for i in range(len(labels)-1):result.update(index.get('DOMAIN-SUFFIX,'+'.'.join(labels[i:]),[]))
    return result

def sync(allow_large=False):
    manifest=json.loads((ROOT/'sources.json').read_text()); index=baseline_index(manifest)
    license_text=fetch(manifest['license_url'])
    if 'GNU AFFERO GENERAL PUBLIC LICENSE' not in license_text or len(license_text)<20000:raise ValueError('AGPL license verification failed')
    pending={ROOT/'Sources/Sukka/LICENSE':license_text}; report=[]
    # Stage every result before writing: one source failure aborts the entire mirror update.
    for m in manifest['mirrors']:
        raw=fetch(m['url'])
        if not re.search(r'License:\s*AGPL\s*3\.0',raw,re.I):raise ValueError(f"{m['id']}: license header changed")
        fresh,skipped=normalize(raw,m['exclude']); out=ROOT/m['output']; old=keys(out.read_text()) if out.exists() else set()
        # Keep a stable source snapshot separately to compare source counts, not filtered/custom counts.
        snapshot=ROOT/'Sources/Sukka'/m['path']; old_up=set(normalize(snapshot.read_text(),m['exclude'])[0]) if snapshot.exists() else set()
        validate_change(old_up,fresh,m['min'],m['max'],allow_large)
        custom,_=normalize((ROOT/'Custom'/f"{m['id']}.list").read_text(),strict=True)
        # Skip same-policy matches already present in the earlier baseline. Keep all different-policy overlaps for review;
        # existing specialized lists retain priority according to the configuration template.
        merged=[]; overlaps={}; duplicates=0
        for r in dict.fromkeys(custom+fresh):
            policies=overlap(r,index)
            if r not in custom and policies=={m['policy']} and r in index:
                duplicates+=1;continue
            if policies-{m['policy']}:overlaps[r]=sorted(policies-{m['policy']})
            merged.append(r)
        if not merged:
            # Standalone list must remain usable even if every rule already exists in a later baseline list.
            merged=list(dict.fromkeys(custom+fresh)); duplicates=0
        if not merged:raise ValueError(f"{m['id']}: empty output")
        head=f"# Derived from SukkaW/Surge (AGPL-3.0). Source: {m['url']}\n# Source code: https://github.com/SukkaW/Surge\n# Modified: domain-only, excluded shared domains, deduplicated, local additions. See Sources/Sukka/LICENSE.\n"
        pending[out]=head+'\n'.join(merged)+'\n';pending[snapshot]=raw
        report.append({'id':m['id'],'source_rules':len(fresh),'output_rules':len(merged),'skipped':skipped,'exact_duplicates_removed':duplicates,'added':len(set(merged)-old),'removed':len(old-set(merged)),'possible_baseline_conflicts':overlaps,'source_sha256':hashlib.sha256(raw.encode()).hexdigest()})
    # Direct-reference audit is read-only; no mirroring of unreviewed sources. Failure is a warning.
    for r in manifest['references']:
        try:
            body=fetch(r['url']); lines=[l for l in body.splitlines() if l.strip() and not l.strip().startswith(('#',';','//'))]
            if not lines or not any(re.match(r'\s*(DOMAIN|IP-CIDR|GEOIP|IP-ASN|USER-AGENT)',l,re.I) for l in lines):raise ValueError('no recognized rules')
            domain_rules,_=normalize(body)
            report.append({'id':r['id'],'mode':'direct-reference','status':'ok','lines':len(lines),'possible_baseline_conflicts':{k:sorted(overlap(k,index)-{r['policy']}) for k in domain_rules if overlap(k,index)-{r['policy']}}})
        except Exception as e:
            print(f"::warning::{r['id']}: {e}"); report.append({'id':r['id'],'mode':'direct-reference','status':'unavailable'})
    # Last-good data remains if a mirrored source failed validation. Git commit is performed by CI after success.
    for p,s in pending.items():p.parent.mkdir(parents=True,exist_ok=True);p.write_text(s,encoding='utf-8')
    # Avoid report-only churn caused by added/removed counters resetting on next run.
    for r in report:
        print(r['id'],r.get('output_rules',r.get('status')), 'added',r.pop('added',None),'removed',r.pop('removed',None))
    (ROOT/'Reports/status.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')

def main():
    p=argparse.ArgumentParser();p.add_argument('--allow-large-change',action='store_true');a=p.parse_args()
    try:sync(a.allow_large_change)
    except Exception as e:print(f'Update aborted; previous published rules retained: {e}',file=sys.stderr);return 1
    return 0
if __name__=='__main__':raise SystemExit(main())
