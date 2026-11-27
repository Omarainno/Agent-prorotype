import json, csv, sys
from pathlib import Path
from dataclasses import asdict
sys.path.insert(0, str(Path(__file__).parent))
from authorization import PolicyGatedAuthorizer, Request, RiskFactors
ROOT=Path(__file__).resolve().parents[1]
raw=json.loads((ROOT/'data/scenarios.json').read_text())
engine=PolicyGatedAuthorizer()
results=[]
for s in raw:
    factors=RiskFactors(*s['factors'])
    kwargs={k:v for k,v in s.items() if k in Request.__dataclass_fields__ and k not in {'scenario_id','factors','expected','rationale'}}
    q=Request(scenario_id=s['scenario_id'], factors=factors, expected=s['expected'],
              agent_id='agent-A', principal_id='principal-U', operation='invoke',
              resource='resource-X', tool='tool-T', capability_id='cap-1', **kwargs)
    r=engine.evaluate(q)
    row={**asdict(r),'name':s['name'],'category':s['category'],'risk_factors':s['factors']}
    results.append(row)
(ROOT/'results/scenario_results.json').write_text(json.dumps(results,indent=2))
with (ROOT/'results/scenario_results.csv').open('w',newline='') as f:
    w=csv.DictWriter(f,fieldnames=list(results[0])); w.writeheader(); w.writerows(results)
# Sensitivity: five one-factor-dominant weight profiles plus baseline, 3 threshold pairs.
profiles={
 'baseline':engine.weights,
 'identity_emphasis':{'identity_uncertainty':.60,'action_sensitivity':.10,'contextual_anomaly':.10,'tool_trust_deficit':.10,'behavioural_deviation':.10},
 'sensitivity_emphasis':{'identity_uncertainty':.10,'action_sensitivity':.60,'contextual_anomaly':.10,'tool_trust_deficit':.10,'behavioural_deviation':.10},
 'context_emphasis':{'identity_uncertainty':.10,'action_sensitivity':.10,'contextual_anomaly':.60,'tool_trust_deficit':.10,'behavioural_deviation':.10},
 'tool_emphasis':{'identity_uncertainty':.10,'action_sensitivity':.10,'contextual_anomaly':.10,'tool_trust_deficit':.60,'behavioural_deviation':.10},
 'behaviour_emphasis':{'identity_uncertainty':.10,'action_sensitivity':.10,'contextual_anomaly':.10,'tool_trust_deficit':.10,'behavioural_deviation':.60},
}
thresholds=[(.20,.50),(.30,.65),(.40,.80)]
sens=[]
for pname,weights in profiles.items():
 for lo,hi in thresholds:
  e=PolicyGatedAuthorizer(weights,lo,hi)
  counts={}
  for s in raw:
   q=Request(scenario_id=s['scenario_id'],agent_id='agent-A',principal_id='principal-U',operation='invoke',resource='resource-X',tool='tool-T',capability_id='cap-1',factors=RiskFactors(*s['factors']),expected=s['expected'],**{k:v for k,v in s.items() if k in Request.__dataclass_fields__ and k not in {'scenario_id','factors','expected','rationale'}})
   d=e.evaluate(q).decision
   counts[d]=counts.get(d,0)+1
  sens.append({'weight_profile':pname,'tau_low':lo,'tau_high':hi,**{f'count_{k}':v for k,v in counts.items()}})
(ROOT/'results/sensitivity_results.json').write_text(json.dumps(sens,indent=2))
# Invariant test over a grid of arbitrary risk values.
invariant_checks=0
for risk in [0,.1,.3,.65,.9,1]:
 q=Request('INV','a','u','write','r','t','c',identity_valid=False,
          factors=RiskFactors(risk,risk,risk,risk,risk),expected='DENY')
 assert engine.evaluate(q).decision=='DENY'
 invariant_checks+=1
# Identify scenarios with at least one mandatory authorization failure.
mandatory_fields={'identity_valid':False,'principal_authenticated':False,'delegation_valid':False,
 'capability_active':False,'capability_expired':True,'scope_valid':False,'tool_approved':False,
 'policy_permits':False,'separation_of_duty_ok':False,'replay_detected':True,'recovery_reauthorized':False}
gate_failure_ids=[]
for s in raw:
 if any(k in s and s[k]==v for k,v in mandatory_fields.items()): gate_failure_ids.append(s['scenario_id'])
# Across every sensitivity configuration, mandatory-gate failures must remain denied.
gate_invariance_runs=0
for pname,weights in profiles.items():
 for lo,hi in thresholds:
  e=PolicyGatedAuthorizer(weights,lo,hi)
  for s in raw:
   if s['scenario_id'] not in gate_failure_ids: continue
   q=Request(scenario_id=s['scenario_id'],agent_id='agent-A',principal_id='principal-U',operation='invoke',resource='resource-X',tool='tool-T',capability_id='cap-1',factors=RiskFactors(*s['factors']),**{k:v for k,v in s.items() if k in Request.__dataclass_fields__ and k not in {'scenario_id','factors','expected','rationale'}})
   assert e.evaluate(q).decision=='DENY'
   gate_invariance_runs+=1
# Risk-only comparator: remove mandatory gates and classify by the same score/thresholds.
risk_only_counts={}
for s in raw:
 score=sum(engine.weights[k]*v for k,v in zip(engine.weights,s['factors']))
 d='PERMIT' if score<engine.tau_low else ('RESTRICT_ESCALATE' if score<engine.tau_high else 'DENY_CONTAIN')
 if s['scenario_id'] in gate_failure_ids: risk_only_counts[d]=risk_only_counts.get(d,0)+1
summary={
 'scenario_count':len(results),
 'matched_expected':sum(x['matched_expected'] for x in results),
 'all_scenarios_match':all(x['matched_expected'] for x in results),
 'mandatory_gate_invariant_checks':invariant_checks,
 'mandatory_gate_failure_scenarios':len(gate_failure_ids),
 'mandatory_gate_failures_denied_across_sensitivity_runs':gate_invariance_runs,
 'sensitivity_configurations':len(sens),
 'risk_only_outcomes_for_gate_failure_scenarios':risk_only_counts,
 'baseline_decision_counts':{},
 'note':'Deterministic synthetic policy test vectors; not real-world attack experiments.'
}
for x in results: summary['baseline_decision_counts'][x['decision']]=summary['baseline_decision_counts'].get(x['decision'],0)+1
(ROOT/'results/summary.json').write_text(json.dumps(summary,indent=2))
print(json.dumps(summary,indent=2))
