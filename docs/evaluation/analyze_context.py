#!/usr/bin/env python3
"""Offline context-budget experiment: given a real pydantic-ai transcript (all_messages_json),
compute the per-turn re-sent token curve under each trim policy. Token estimate = chars/4."""
import json, sys
from collections import defaultdict

def toklen(s): return max(1, len(s)//4)

def part_tokens(p):
    # sum textual content across part shapes
    t = 0
    for k in ("content","text"):
        v = p.get(k)
        if isinstance(v,str): t += toklen(v)
        elif v is not None: t += toklen(json.dumps(v))
    if p.get("part_kind")=="tool-call":
        t += toklen(json.dumps(p.get("args","")))
    return t

def classify(p):
    return p.get("part_kind","?")

msgs = json.load(open(sys.argv[1]))
# Flatten into (msg_index, kind, part_kind, tokens) and identify tool-return parts.
turns=[]  # each ModelRequest/Response is a message; a "turn" = one model call sees all prior msgs
per_msg=[]
for i,m in enumerate(msgs):
    kind = m.get("kind","?")  # 'request' | 'response'
    parts = m.get("parts",[])
    ptoks = [(classify(p), part_tokens(p)) for p in parts]
    per_msg.append((kind, ptoks))

def curve(policy, K=8):
    """Return list of per-turn re-sent token totals. A 'turn' = each 'request' message (model call).
    policy: 'full' | 'stub' | 'summary' | 'drop'. Old = tool-returns in messages before the last K requests."""
    req_indices=[i for i,(k,_) in enumerate(per_msg) if k=='request']
    out=[]
    for turn_no, ri in enumerate(req_indices):
        # messages sent at this call = all msgs 0..ri
        keep_from = req_indices[max(0,len(req_indices)-1)] if False else 0
        # window: the last K request cycles are "recent"; anything before is "old"
        recent_start = req_indices[max(0, req_indices.index(ri)-K+1)]
        total=0
        for j in range(0, ri+1):
            k,ptoks = per_msg[j]
            for pk,t in ptoks:
                if pk in ('tool-return',) and j < recent_start:
                    if policy=='full': total+=t
                    elif policy=='stub': total+=8
                    elif policy=='summary': total+=50
                    elif policy=='drop': total+=0
                else:
                    total+=t
        out.append(total)
    return out

pol={p:curve(p) for p in ('full','stub','summary','drop')}
n=len(pol['full'])
print(f"turns (model calls): {n}")
print(f"{'policy':8} {'peak/turn':>10} {'final/turn':>11} {'sum(all turns)':>15}  (= total tokens billed across the run)")
for p in ('full','stub','summary','drop'):
    c=pol[p]; print(f"{p:8} {max(c):>10,} {c[-1]:>11,} {sum(c):>15,}")
print()
base=sum(pol['full'])
for p in ('stub','summary','drop'):
    print(f"  {p:8}: {sum(pol[p])/base*100:5.1f}% of baseline total  →  {base/sum(pol[p]):.2f}x throughput on a fixed TPM cap")
# how many tool-returns exist / would be trimmed
tr=sum(1 for k,pt in per_msg for pk,_ in pt if pk=='tool-return')
print(f"\ntool-return parts total: {tr}")
