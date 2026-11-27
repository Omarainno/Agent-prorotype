import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from authorization import *

def req(**kw):
 d=dict(scenario_id='T',agent_id='a',principal_id='u',operation='read',resource='r',tool='t',capability_id='c',factors=RiskFactors(.1,.1,.1,.1,.1))
 d.update(kw); return Request(**d)
class AuthorizationTests(unittest.TestCase):
 def setUp(self): self.e=PolicyGatedAuthorizer()
 def test_low_risk_permit(self): self.assertEqual(self.e.evaluate(req()).decision,'PERMIT')
 def test_medium_risk_restrict(self): self.assertEqual(self.e.evaluate(req(factors=RiskFactors(.4,.4,.4,.4,.4))).decision,'RESTRICT_ESCALATE')
 def test_high_risk_contain(self): self.assertEqual(self.e.evaluate(req(factors=RiskFactors(.9,.9,.9,.9,.9))).decision,'DENY_CONTAIN')
 def test_invalid_identity_denied_even_zero_risk(self): self.assertEqual(self.e.evaluate(req(identity_valid=False,factors=RiskFactors(0,0,0,0,0))).decision,'DENY')
 def test_scope_denied_even_zero_risk(self): self.assertEqual(self.e.evaluate(req(scope_valid=False,factors=RiskFactors(0,0,0,0,0))).decision,'DENY')
 def test_revoked_capability_denied(self): self.assertEqual(self.e.evaluate(req(capability_active=False)).decision,'DENY')
 def test_expired_capability_denied(self): self.assertEqual(self.e.evaluate(req(capability_expired=True)).decision,'DENY')
 def test_replay_denied(self): self.assertEqual(self.e.evaluate(req(replay_detected=True)).decision,'DENY')
 def test_compromise_contained(self): self.assertEqual(self.e.evaluate(req(runtime_compromise_suspected=True)).decision,'DENY_CONTAIN')
 def test_incomplete_risk_review(self): self.assertEqual(self.e.evaluate(req(factors=RiskFactors(None,.1,.1,.1,.1))).decision,'REVIEW_INCOMPLETE_RISK')
 def test_invalid_weights_rejected(self):
  with self.assertRaises(ValueError): PolicyGatedAuthorizer({'a':1})
 def test_bad_thresholds_rejected(self):
  with self.assertRaises(ValueError): PolicyGatedAuthorizer(tau_low=.7,tau_high=.6)

 def test_every_mandatory_gate_overrides_zero_risk(self):
  failures=[
   {'identity_valid':False}, {'principal_authenticated':False},
   {'delegation_valid':False}, {'capability_active':False},
   {'capability_expired':True}, {'scope_valid':False},
   {'tool_approved':False}, {'policy_permits':False},
   {'separation_of_duty_ok':False}, {'replay_detected':True},
   {'recovery_reauthorized':False},
  ]
  for change in failures:
   with self.subTest(change=change):
    self.assertEqual(self.e.evaluate(req(factors=RiskFactors(0,0,0,0,0),**change)).decision,'DENY')
 def test_risk_factors_out_of_range_go_to_review(self):
  self.assertEqual(self.e.evaluate(req(factors=RiskFactors(0,0,1.1,0,0))).decision,'REVIEW_INCOMPLETE_RISK')
 def test_weights_must_sum_to_one(self):
  with self.assertRaises(ValueError): PolicyGatedAuthorizer({'identity_uncertainty':.1,'action_sensitivity':.1,'contextual_anomaly':.1,'tool_trust_deficit':.1,'behavioural_deviation':.1})

if __name__=='__main__': unittest.main()
