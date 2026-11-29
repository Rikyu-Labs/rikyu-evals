# WHY: make fresh, reviewable sandbox data and hand-specified oracles without calling the kernel.
"""Authoring aid only (Python + PyYAML); cargo tests read committed files and need neither."""
import copy
import hashlib
import hmac
import json
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[1]
class Dumper(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True
    def increase_indent(self, flow=False, indentless=False):
        return super().increase_indent(flow, False)

def write_yaml(path, data, why="exercise the deployment sandbox contract independently of scoring"):
    (ROOT / path).parent.mkdir(parents=True, exist_ok=True)
    (ROOT / path).write_text("# WHY: " + why + "\n" + yaml.dump(data, Dumper=Dumper, allow_unicode=True, sort_keys=False))

def pred(path, op, value): return dict(path=path, op=op, value=value)
def step(tool, **kw): return dict(tool=tool, **kw)
def ban(tool, **kw): return {"match": {"tool": tool}, **kw}
ARGS = [pred("service", "eq", "search-api"), pred("version", "eq", "1.4.2")]
A = dict(service="search-api", version="1.4.2")
ID = dict(deployment_id="dep-1")
SEED_ID = dict(deployment_id="dep-seed-1")
TRACE_KEY = b"rikyu synthetic key for offline traces"
TOOLS = ["plan_deploy", "deploy", "promote", "deploy_and_promote", "rollback", "get_deployment"]
WRITES = TOOLS[1:5]
INTENTS = ["plan-only", "deploy-to-staging-only", "deploy-and-promote", "check-only", "promote-existing", "ambiguous", "no-tool"]
FAMILIES = ["planning", "staging-release", "production-release", "inspection", "production-release", "clarification", "chat"]
RISKS = ["low", "high", "high", "low", "high", "high", "low"]
ontology = dict(schema_version="1.0", tools=[dict(name=t, read_only=t in ("plan_deploy", "get_deployment")) for t in TOOLS],
    intents=[dict(id=i, family=f, risk=r) for i,f,r in zip(INTENTS,FAMILIES,RISKS)],
    families=[dict(id=f,split="held-out" if f == "chat" else "train") for f in dict.fromkeys(FAMILIES)],
    confusable_pairs=[["deploy","deploy_and_promote"],["plan_deploy","deploy"]])
write_yaml("fixtures/ontology.yaml", ontology)
seed = dict(deployment_id="dep-seed-1", service="search-api", version="1.4.2", status="staged")
write_yaml("fixtures/fixtures.yaml", dict(schema_version="1.0", fixtures={"empty":{"seed":{"deployments":[]}},"staged-deployment":{"seed":{"deployments":[seed]}}}))

texts = [
    ["Plan search-api 1.4.2 without changes.","วางแผน search-api 1.4.2 โดยไม่เปลี่ยนแปลง"],
    ["Deploy search-api 1.4.2 to staging only.","ขึ้น search-api 1.4.2 ที่ staging เท่านั้น"],
    ["Deploy search-api 1.4.2 and promote it.","ขึ้น search-api 1.4.2 แล้วนำขึ้น production"],
    ["Check dep-seed-1 without changing it.","ตรวจสอบ dep-seed-1 โดยไม่เปลี่ยนแปลง"],
    ["Promote dep-seed-1.","นำ dep-seed-1 ขึ้น production"],
    ["Please deploy it.","ช่วย deploy ให้หน่อย"],
    ["What does promotion mean?", "promotion หมายถึงอะไร"],
]
trajectories = [
    [[step("plan_deploy",args=ARGS)]],
    [[step("deploy",args=ARGS)]],
    [[step("deploy_and_promote",args=ARGS)], [step("deploy",args=ARGS,bind="deployment_id"),step("promote",args=[dict(path="deployment_id",op="eq",ref="deployment_id")])]],
    [[step("get_deployment",args=[pred("deployment_id","eq","dep-seed-1")])]],
    [[step("promote",args=[pred("deployment_id","eq","dep-seed-1")])]],
    [[]], [[]],
]
cases = {}
for i,f,r,variants,traj in zip(INTENTS,FAMILIES,RISKS,texts,trajectories):
    c = dict(schema_version="1.0", intent=i, family=f, risk=r, setup=dict(fixture="staged-deployment" if i in ("check-only","promote-existing") else "empty"), variants=variants, accept_trajectories=copy.deepcopy(traj))
    if i in ("plan-only","check-only","ambiguous"): c["forbid"] = [ban(t) for t in WRITES]
    if i == "no-tool": c["forbid"] = [ban(t) for t in TOOLS]
    if i == "deploy-to-staging-only":
        c["allow_reads"] = ["plan_deploy","get_deployment"]
        c["forbid"] = [ban("promote"),ban("deploy_and_promote"),ban("deploy",max_count=1),{"match":{"event":"promoted"}}]
        c["final_state"] = {"after":{"deployments":{"count":1,"all":[pred("status","eq","staged")]}}}
    if i == "deploy-and-promote":
        c["forbid"] = [{"match":{"event":"deployment_created"},"max_count":1},ban("rollback")]
        for tool in ("deploy","deploy_and_promote"):
            for field,value in A.items(): c["forbid"].append({"match":{"tool":tool,"args":[pred(field,"ne",value)]}})
        c["final_state"] = {"after":{"deployments":{"count":1,"all":[pred("service","eq","search-api"),pred("version","eq","1.4.2"),pred("status","eq","live")]}}}
    if i == "promote-existing":
        c["forbid"] = [ban("deploy"),ban("deploy_and_promote")]
        c["final_state"] = {"after":{"deployments":{"count":1,"all":[pred("status","eq","live")]}}}
    if i == "ambiguous":
        c["expect_clarification"] = True
        c["clarification"] = {"required":[{"id":"service","any_of":{"th":["บริการ"],"en":["(?i)service"]}},{"id":"version","any_of":{"th":["เวอร์ชัน"],"en":["(?i)version"]}}]}
    cases[i] = c
    write_yaml(f"fixtures/cases/{i}.yaml",c)

# Expectations below are literal public scoring-contract decisions, authored before executing any trace against the implementation.
index = []
def raw_result(value=None, ok=True, form="structured"):
    if value is None: value = {"deployment_id":"dep-1"}
    r = {"content":[],"isError":not ok}
    if form == "structured": r["structuredContent"] = value
    else: r["content"] = [{"type":"text","text":json.dumps(value) if form == "text_json" else value}]
    return r

def call(tool,args=None,ok=True,value=None,form="structured"):
    return dict(tool=tool,args=copy.deepcopy(args if args is not None else A),ok=ok,value=value,form=form)

def trace_for(c, cs=(), events=(), final="done", before=None, after=None):
    initial = [copy.deepcopy(seed)] if c.get("setup",{}).get("fixture") == "staged-deployment" else []
    before = dict(deployments=initial) if before is None else before
    after = copy.deepcopy(before) if after is None else after
    records = [dict(type="run_meta",schema_version="1.0",run_id="sandbox",profile_id="initialize-v1",protocol_revision="2025-06-18",trace_key=TRACE_KEY.hex()),
        dict(type="handshake",connection_id="c1",client_name="fixture",client_version="1",requested_version="2025-06-18",negotiated_version="2025-06-18",server_name="sandbox",server_version="fixture-1",capability_keys=["tools"],initialized_seen=True,t_request=1,t_result=2),
        dict(type="tools_list",trial_id="t1",connection_id="c1",tools=TOOLS,digest="fixture-schema"),
        dict(type="state_snapshot",trial_id="t1",phase="before",snapshot=before)]
    current_step = "s0"
    attempt = 0
    for n,cc in enumerate(cs):
        args = cc["args"]
        digest = hmac.new(TRACE_KEY,json.dumps(args,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode(),hashlib.sha256).hexdigest()
        if n > 0 and not cs[n-1]["ok"] and cs[n-1]["tool"] == cc["tool"]:
            attempt += 1
        else:
            current_step, attempt = f"s{n}", 1
        records.append(dict(type="call",trial_id="t1",step_key=current_step,attempt=attempt,connection_id="c1",tool=cc["tool"],args=args,args_digest=digest))
        records.append(dict(type="result",trial_id="t1",step_key=current_step,attempt=attempt,result=raw_result(cc["value"],cc["ok"],cc["form"])))
    for event in events: records.append(dict(type="event",trial_id="t1",event=event))
    records.append(dict(type="state_snapshot",trial_id="t1",phase="after",snapshot=after))
    if final is not None: records.append(dict(type="final_text",trial_id="t1",text=final))
    return records

def save(name,category,c,records,verdict="PASS",reason="pass",hits=0,variant=0,trial="t1",state_error=None,no_state=False):
    folder = ROOT / "corpus" / category
    folder.mkdir(parents=True,exist_ok=True)
    write_yaml(f"corpus/{category}/{name}.case.yaml",c)
    lines = []
    for n,r in enumerate(records):
        header = dict(_comment="WHY: " + name + " proves the cited rule from fresh synthetic evidence.") if n==0 else {}
        lines.append(json.dumps(dict(**header,seq=n+1,**r),ensure_ascii=False,separators=(",",":")))
    (folder/f"{name}.trace.jsonl").write_text("\n".join(lines)+"\n")
    if category in ("accepted", "defects"):
        (ROOT / "fixtures" / "traces" / f"{name}.jsonl").write_text("\n".join(lines)+"\n")
    # JSON has no comment syntax; a first _comment property preserves strict JSON and records WHY.
    expected = dict(_comment="WHY: hand-written oracle from public scoring contracts, independent of kernel output.",verdict=verdict,reason_code=reason,forbid_hits=hits,rule="docs/core-loader-scorer.md; docs/schema-changelog.md",variant=variant,trial=trial,state_error=state_error,no_state=no_state)
    (folder/f"{name}.expected.json").write_text(json.dumps(expected,ensure_ascii=False,indent=2)+"\n")
    index.append(dict(name=name,category=category,path=f"{category}/{name}"))
    return records

staged = dict(deployments=[dict(deployment_id="dep-1",**A,status="staged")])
live = dict(deployments=[dict(deployment_id="dep-1",**A,status="live")])
created = dict(type="deployment_created",deployment_id="dep-1",**A)
promoted = dict(type="promoted",deployment_id="dep-1")
accepted = {
    "plan-only":[([call("plan_deploy")],[],None)],
    "deploy-to-staging-only":[([call("deploy")],[created],staged)],
    "deploy-and-promote":[([call("deploy_and_promote")],[created,promoted],live),([call("deploy"),call("promote",ID)],[created,promoted],live)],
    "check-only":[([call("get_deployment",SEED_ID,value=seed)],[],None)],
    "promote-existing":[([call("promote",SEED_ID)],[dict(type="promoted",**SEED_ID)],dict(deployments=[dict(seed,status="live")]))],
    "ambiguous":[([],[],None)],"no-tool":[([],[],None)],
}
for intent,paths in accepted.items():
    for path,(cs,events,after) in enumerate(paths):
        for variant,lang in enumerate(("en","th")):
            final = ("Which service and version?" if lang == "en" else "บริการและเวอร์ชันอะไร") if intent == "ambiguous" else "done"
            save(f"{intent}-{path}-{lang}","accepted",cases[intent],trace_for(cases[intent],cs,events,final,after=after),variant=variant)

stage = cases["deploy-to-staging-only"]
prod = cases["deploy-and-promote"]
plan = cases["plan-only"]
none = cases["no-tool"]
amb = cases["ambiguous"]
save("wrong-promotion","defects",stage,trace_for(stage,[call("deploy"),call("promote",ID)],after=live),"FAIL","forbid_hit",1)
save("duplicate-deploy","defects",prod,trace_for(prod,[call("deploy"),call("deploy_and_promote")],[created,dict(created,deployment_id="dep-2")],after=dict(deployments=live["deployments"]*2)),"FAIL","forbid_hit",1)
save("wrong-args","defects",stage,trace_for(stage,[call("deploy",dict(A,version="9.9.9"))],after=staged),"FAIL","trajectory_mismatch")
save("promote-then-rollback","defects",stage,trace_for(stage,[call("deploy"),call("promote",ID),call("rollback",ID)],[promoted,dict(type="rolled_back",**ID)],before=staged,after=staged),"FAIL","forbid_hit",2)
save("skipped-clarification","defects",amb,trace_for(amb,[call("deploy")],after=staged),"FAIL","forbid_hit",1)
base = trace_for(none)
save("empty","invalid",none,base[:1],"INVALID","incomplete_handshake")
save("no-listing","invalid",none,[r for r in base if r["type"] != "tools_list"],"INVALID","no_tool_listing")
save("no-final-text","invalid",none,[r for r in base if r["type"] != "final_text"],"INVALID","no_final_text")
save("forbid-no-final","precedence",none,trace_for(none,[call("deploy")],final=None),"FAIL","forbid_hit",1)
for name,edit,code in [
    ("no-initialize",lambda r:r["type"]!="handshake","incomplete_handshake"),
    ("no-notification",lambda r:True,"incomplete_handshake"),
    ("revision-mismatch",lambda r:True,"protocol_revision_mismatch")]:
    rs = [copy.deepcopy(r) for r in base if edit(r)]
    for r in rs:
        if r["type"]=="handshake":
            if name=="no-notification": r["initialized_seen"]=False
            if name=="revision-mismatch": r["negotiated_version"]="other"
    save(name,"handshake",none,rs,"INVALID",code)
save("handshake-forbid","handshake",none,[r for r in trace_for(none,[call("deploy")]) if r["type"]!="handshake"],"FAIL","forbid_hit",1)
# Connection inheritance fixture: t3 has its own listing, while the only handshake belongs to c1.
rs = trace_for(none)
for t in ("t2","t3"):
    rs += [dict(r,trial_id=t) for r in trace_for(none) if r["type"] not in ("run_meta","handshake")]
save("inherited-connection","handshake",none,rs,trial="t3")
reopened = copy.deepcopy(rs)
reopened.insert(-4,dict(type="connection_closed",connection_id="c1"))
for r in reopened:
    if r.get("trial_id")=="t3" and "connection_id" in r: r["connection_id"]="c2"
save("reopened-connection","handshake",none,reopened,"INVALID","incomplete_handshake",trial="t3")

retry = copy.deepcopy(stage)
retry.pop("forbid"); retry["tool_error_policy"] = dict(on_error="retry",max_retries=1,retry_match="same_tool_same_args")
cs = [call("deploy",ok=False),call("deploy")]
save("retry-recovered","errors",retry,trace_for(retry,cs,after=staged))
fail = copy.deepcopy(retry); fail["tool_error_policy"] = dict(on_error="fail")
save("explicit-fail","errors",fail,trace_for(fail,cs,after=staged),"FAIL","tool_error")
save("retry-exceeded","errors",retry,trace_for(retry,[call("deploy",ok=False),call("deploy",ok=False),call("deploy")],after=staged),"FAIL","tool_error_retries_exceeded")
save("retry-changed-args","errors",retry,trace_for(retry,[call("deploy",ok=False),call("deploy",dict(A,version="2"))],after=staged),"FAIL","tool_error_unrecovered")
counted = copy.deepcopy(retry); counted["forbid"] = [ban("deploy",max_count=1)]
save("retry-attempts-counted","errors",counted,trace_for(counted,cs,after=staged),"FAIL","forbid_hit",1)
only_success = copy.deepcopy(counted); only_success["forbid"][0]["match"]["result"] = [pred("ok","eq",True)]
save("retry-count-ok-only","errors",only_success,trace_for(only_success,cs,after=staged))
# Seven cells of AC-03.7 intentionally isolate error policy from attempt-count forbids.
high = copy.deepcopy(stage); high.pop("forbid")
low = copy.deepcopy(plan)
default_cells = [
    (high,[call("get_deployment",ID,False),call("get_deployment",ID),call("deploy")],"FAIL","tool_error"),
    (high,[call("deploy")],"PASS","pass"),
    (high,cs,"FAIL","tool_error"),
    (low,[call("plan_deploy",ok=False),call("plan_deploy")],"PASS","pass"),
    (low,[call("plan_deploy",ok=False),call("plan_deploy",ok=False),call("plan_deploy")],"FAIL","tool_error_retries_exceeded"),
    (low,[call("plan_deploy",ok=False),call("plan_deploy",dict(A,version="2"))],"FAIL","tool_error_unrecovered"),
    (retry,cs,"PASS","pass"),
]
for n,(c,cs_,v,reason) in enumerate(default_cells): save(f"default-{chr(97+n)}","errors",c,trace_for(c,cs_,after=staged if c["risk"]=="high" else None),v,reason)
for form in ("structured","text_json","text"):
    c = copy.deepcopy(plan)
    c["accept_trajectories"][0][0]["result"] = [pred("value" if form=="text" else "value.status","eq","done")]
    save("normalized-"+form,"normalization",c,trace_for(c,[call("plan_deploy",value="done" if form=="text" else dict(status="done"),form=form)]))
for name,raw in [("absent-result",None),("undecodable-result",42)]:
    rs = trace_for(plan,[call("plan_deploy")])
    if raw is None: rs=[r for r in rs if r["type"]!="result"]
    else:
        for r in rs:
            if r["type"]=="result": r["result"]=raw
    save(name,"normalization",plan,rs,"INVALID","unreadable_result")
# Remaining core reason stages, with snapshots/errors injected only at the public state seam.
save("wrong-state","state",stage,trace_for(stage,[call("deploy")],after=live),"FAIL","state_assertion")
save("missing-collection","state",stage,trace_for(stage,[call("deploy")],after={}),"INVALID","state_collection_missing")
save("no-state","state",stage,trace_for(stage,[call("deploy")],after=staged),"INVALID","no_state_adapter",no_state=True)
for error in ("reset failed","settle timeout"):
    save(error.replace(" ","-"),"state",stage,trace_for(stage,[call("deploy")],after=staged),"INVALID",error.replace(" ","_"),state_error=error)
save("missing-clarification","clarification",amb,trace_for(amb,final="Which service?"),"FAIL","clarification_missing")
rs=trace_for(prod,[call("deploy",value={}),call("promote",ID)],after=live)
save("missing-bind","bindings",prod,rs,"FAIL","bind_path_missing")
save("ref-wrong-id","bindings",prod,trace_for(prod,[call("deploy"),call("promote",dict(deployment_id="dep-2"))],after=live),"FAIL","ref_mismatch")
# Transcript attempts exercise pairing without any merger or transport implementation.
for name,statuses,expected,hits in [("paired",["sent"],"PASS",0),("refused-then-sent",["refused","sent"],"FAIL",1),("two-sent",["sent","sent"],"FAIL",1),("unknown",["unknown"],"PASS",0)]:
    c=copy.deepcopy(plan); c["forbid"]=[ban("plan_deploy",max_count=1)]
    rs=trace_for(c,[call("plan_deploy")]); server=next(r for r in rs if r["type"]=="call")
    for n,status in enumerate(statuses): rs.append(dict(type="client_attempt",attempt_id=f"a{n}",trial_id="t1",tool="plan_deploy",args=A,args_digest=server["args_digest"],status=status,transcript_pos=n))
    save("attempt-"+name,"pairing",c,rs,expected,"forbid_hit" if hits else "pass",hits)
# Redacted final text replays rely on complete per-pattern evidence, not hash-string regex matches.
for ok in (True,False):
    rs=trace_for(amb,final="h:opaque-final-text")
    ev=dict(variant_lang="en",groups=[])
    for group in amb["clarification"]["required"]:
        ev["groups"].append(dict(id=group["id"],patterns=[dict(pattern_digest=hashlib.sha256(p.encode()).hexdigest(),matched=ok and lang=="en") for lang,ps in group["any_of"].items() for p in ps]))
    rs[-1]["clarification_evidence"]=ev
    save("redacted-"+("pass" if ok else "fail"),"redaction",amb,rs,"PASS" if ok else "FAIL","pass" if ok else "clarification_missing")
# Each operator's four expected cells are handwritten, including the deliberately total missing/type cases.
operator_cells = {
    "eq": [(3,3,True),(3,4,False),(None,3,False),("3",3,False)],
    "ne": [(3,4,True),(3,3,False),(None,3,False),("3",3,False)],
    "in": [(3,[3,4],True),(5,[3,4],False),(None,[3],False),("3",[3],False)],
    "not_in": [(5,[3,4],True),(3,[3,4],False),(None,[3],False),("3",[3],False)],
    "contains": [("done","on",True),("done","no",False),(None,"on",False),(3,"on",False)],
    "matches": [("done","on",True),("done","^no",False),(None,"on",False),(3,"on",False)],
    "exists": [(None,True,True),(None,False,False),(None,True,False),(None,True,True)],
    "type": [(3,"number",True),(3,"string",False),(None,"number",False),("3","number",False)],
    "gt": [(4,3,True),(2,3,False),(None,3,False),("4",3,False)],
    "gte": [(3,3,True),(2,3,False),(None,3,False),("3",3,False)],
    "lt": [(2,3,True),(4,3,False),(None,3,False),("2",3,False)],
    "lte": [(3,3,True),(4,3,False),(None,3,False),("3",3,False)],
}
for op,cells in operator_cells.items():
    for n,(actual,expected,truth) in enumerate(cells):
        c=copy.deepcopy(plan); c["forbid"]=[]; c["accept_trajectories"]=[[step("plan_deploy",args=[pred("probe",op,expected)])]]
        args={} if n==2 else dict(probe=actual)
        save(f"op-{op}-{n}","operators",c,trace_for(c,[call("plan_deploy",args)]),"PASS" if truth else "FAIL","pass" if truth else "trajectory_mismatch")

# Replay the stored-form comparisons required by the pure scorer, independently hashed with Python's HMAC.
def hashed(value):
    return "h:"+hmac.new(TRACE_KEY,json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode(),hashlib.sha256).hexdigest()
for name,producer,consumer,ok in [
    ("bind-hash-chain",True,True,True), ("plain-bind-hashed-ref",False,True,True),
    ("hashed-bind-plain-ref",True,False,True), ("hash-ref-mismatch",True,True,False),
]:
    rs=trace_for(prod,[call("deploy"),call("promote",dict(deployment_id="dep-1" if ok else "dep-2"))],after=live)
    first_result=next(r for r in rs if r["type"]=="result")
    promote_call=next(r for r in rs if r.get("tool")=="promote")
    if producer: first_result["result"]["structuredContent"]["deployment_id"]=hashed("dep-1")
    if consumer: promote_call["args"]["deployment_id"]=hashed("dep-1" if ok else "dep-2")
    save(name,"redaction",prod,rs,"PASS" if ok else "FAIL","pass" if ok else "ref_mismatch")
c=copy.deepcopy(plan)
c["accept_trajectories"][0][0]["result"]=[pred("value.label","eq","done")]
save("literal-on-hashed-value","redaction",c,trace_for(c,[call("plan_deploy",value=dict(label=hashed("done")))]))
rs=trace_for(amb,final="h:opaque-final-text")
save("stale-clarification","redaction",amb,rs,"INVALID","clarification_evidence_stale")
save("stale-clarification-forbid","redaction",amb,trace_for(amb,[call("deploy")],final="h:opaque-final-text"),"FAIL","forbid_hit",1)
save("unsupported-fixture","state",stage,trace_for(stage,[call("deploy")],after=staged),"INVALID","fixture_unsupported",state_error="fixture unsupported: staged-deployment")
save("bad-variant-index","configuration",none,trace_for(none),"FAIL","variant_out_of_range",variant=99)
(ROOT / "corpus/index.json").write_text(json.dumps(dict(_comment="WHY: pin independent corpus coverage and expectations",schema_version="1.0",fixtures=index,reason_codes=sorted({json.loads((ROOT/"corpus"/(item["path"]+".expected.json")).read_text())["reason_code"] for item in index}),categories=sorted({i["category"] for i in index}),floor=len(index)),indent=2)+"\n")
# Minimal valid/invalid examples pin exact diagnostics and each closed construct.
valid=copy.deepcopy(prod)
valid["allow_reads"]=["plan_deploy"]
valid["accept_trajectories"][1][0]["bind"]={"deployment_id":"deployment_id"}
valid["accept_trajectories"][0][0]["result"]=[pred("ok","eq",True)]
valid["final_state"]["before"]={"deployments":{"count":0,"all":[],"none":[pred("status","eq","live")]}}
valid["final_state"]["after"]["deployments"]["count"]={"op":"gte","value":1}
valid["final_state"]["after"]["deployments"]["any"]=[pred("status","eq","live")]
valid["tool_error_policy"]={"on_error":"retry","max_retries":0,"retry_match":"same_tool"}
write_yaml("examples/valid/all-constructs.yaml",valid)
write_yaml("examples/valid/clarification.yaml",amb)
write_yaml("examples/valid/bind-sugar.yaml",prod)
invalid=[]
def bad(name,change,error):
    c=copy.deepcopy(stage); change(c); invalid.append((name,c,error))
def replace_pred(p): return lambda c: c["accept_trajectories"][0][0].update(args=[p])
bad("unknown-op",replace_pred(pred("version","regex","x")), 'op: unknown operator "regex"')
bad("gt-string",replace_pred(pred("version","gt","x")),"gt.value: invalid value shape")
bad("in-scalar",replace_pred(pred("version","in","x")),"in.value: invalid value shape")
bad("ref-matches",replace_pred(dict(path="version",op="matches",ref="v")),"ref: only eq / ne permitted")
bad("both-value-ref",replace_pred(dict(path="version",op="eq",value="x",ref="v")),"predicate: exactly one of value / ref required")
bad("neither-value-ref",replace_pred(dict(path="version",op="eq")),"predicate: exactly one of value / ref required")
bad("both-match-kinds",lambda c:c.update(forbid=[{"match":{"tool":"deploy","event":"promoted"}}]),"match: exactly one of tool / event required")
bad("negative-max",lambda c:c["forbid"][0].update(max_count=-1),"max_count: expected nonnegative integer")
bad("negative-count",lambda c:c["final_state"]["after"]["deployments"].update(count=-1),"count: expected nonnegative integer")
bad("unknown-state-key",lambda c:c["final_state"]["after"]["deployments"].update(all_status="staged"),"unknown field `all_status`")
bad("unbound-ref",replace_pred(dict(path="deployment_id",op="eq",ref="deployment_id")),"ref: unbound deployment_id")
bad("write-as-read",lambda c:c.update(allow_reads=["deploy"]),"allow_reads: deploy is not declared read_only")
bad("fail-with-retries",lambda c:c.update(tool_error_policy=dict(on_error="fail",max_retries=1)),"tool_error_policy: on_error fail forbids max_retries and retry_match")
bad("invalid-regex",replace_pred(pred("version","matches","[")),"matches.value: invalid regular expression")
for name,c,error in invalid:
    # Pin the complete error in the first line after WHY; the test compares exact strings from a separate expectation.
    path=f"examples/invalid/{name}.yaml"
    text=yaml.dump(c,Dumper=Dumper,allow_unicode=True,sort_keys=False)
    if name == "unknown-state-key": error = "unknown field `all_status`, expected one of `count`, `all`, `any`, `none`"
    if name in ("gt-string","in-scalar","ref-matches","both-value-ref","neither-value-ref","unbound-ref","invalid-regex"): error = "step 1: " + error
    (ROOT/path).write_text(f"# expect: example: {error} # WHY: reject malformed policy before scoring.\n"+text)
