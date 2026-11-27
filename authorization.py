"""Policy-gated, risk-adaptive authorization prototype.

This is a deterministic research prototype. It evaluates structured requests;
 it does not inspect or execute real AI-agent tool calls.
"""
from dataclasses import dataclass, asdict
from enum import Enum
from typing import Dict, List, Optional, Set

class Decision(str, Enum):
    DENY = "DENY"
    PERMIT = "PERMIT"
    RESTRICT = "RESTRICT_ESCALATE"
    CONTAIN = "DENY_CONTAIN"
    REVIEW = "REVIEW_INCOMPLETE_RISK"

@dataclass
class RiskFactors:
    identity_uncertainty: Optional[float]
    action_sensitivity: Optional[float]
    contextual_anomaly: Optional[float]
    tool_trust_deficit: Optional[float]
    behavioural_deviation: Optional[float]

    def values(self):
        return [self.identity_uncertainty, self.action_sensitivity,
                self.contextual_anomaly, self.tool_trust_deficit,
                self.behavioural_deviation]

@dataclass
class Request:
    scenario_id: str
    agent_id: str
    principal_id: str
    operation: str
    resource: str
    tool: str
    capability_id: str
    identity_valid: bool = True
    principal_authenticated: bool = True
    delegation_valid: bool = True
    capability_active: bool = True
    capability_expired: bool = False
    scope_valid: bool = True
    tool_approved: bool = True
    policy_permits: bool = True
    separation_of_duty_ok: bool = True
    replay_detected: bool = False
    runtime_compromise_suspected: bool = False
    repeated_denials: bool = False
    recovery_reauthorized: bool = True
    factors: RiskFactors = None
    expected: str = ""
    rationale: str = ""

@dataclass
class Result:
    scenario_id: str
    decision: str
    risk_score: Optional[float]
    gate_passed: bool
    failed_gates: List[str]
    reason: str
    expected: str
    matched_expected: bool

class PolicyGatedAuthorizer:
    def __init__(self, weights=None, tau_low=0.30, tau_high=0.65):
        self.weights = weights or {
            "identity_uncertainty": 0.20,
            "action_sensitivity": 0.25,
            "contextual_anomaly": 0.20,
            "tool_trust_deficit": 0.15,
            "behavioural_deviation": 0.20,
        }
        self.tau_low = float(tau_low)
        self.tau_high = float(tau_high)
        self._validate_parameters()

    def _validate_parameters(self):
        if set(self.weights) != {"identity_uncertainty", "action_sensitivity", "contextual_anomaly", "tool_trust_deficit", "behavioural_deviation"}:
            raise ValueError("Exactly five named risk weights are required")
        if any((not isinstance(v, (int, float))) or v < 0 or v > 1 for v in self.weights.values()):
            raise ValueError("Weights must be numeric and in [0,1]")
        if abs(sum(self.weights.values()) - 1.0) > 1e-9:
            raise ValueError("Risk weights must sum to 1")
        if not (0 <= self.tau_low < self.tau_high <= 1):
            raise ValueError("Require 0 <= tau_low < tau_high <= 1")

    def evaluate(self, q: Request) -> Result:
        # Mandatory conditions are evaluated before contextual risk.
        checks = {
            "invalid_agent_identity": q.identity_valid,
            "unauthenticated_principal": q.principal_authenticated,
            "invalid_delegation": q.delegation_valid,
            "inactive_or_revoked_capability": q.capability_active,
            "expired_capability": not q.capability_expired,
            "scope_violation": q.scope_valid,
            "unapproved_tool": q.tool_approved,
            "policy_prohibition": q.policy_permits,
            "separation_of_duty_violation": q.separation_of_duty_ok,
            "replay_detected": not q.replay_detected,
            "recovery_not_reauthorized": q.recovery_reauthorized,
        }
        failed = [name for name, passed in checks.items() if not passed]
        if q.runtime_compromise_suspected:
            failed.append("runtime_compromise_suspected")
        if q.repeated_denials:
            failed.append("repeated_denials_trigger_escalation")
        if failed:
            decision = Decision.CONTAIN if (q.runtime_compromise_suspected or q.repeated_denials) else Decision.DENY
            return self._result(q, decision, None, False, failed,
                                "Mandatory gate failed; risk score was not used.")

        if q.factors is None or any(v is None for v in q.factors.values()):
            return self._result(q, Decision.REVIEW, None, True, [],
                                "Risk evidence incomplete; fail to review rather than infer low risk.")
        vals = q.factors.values()
        if any(not isinstance(v, (int, float)) or v < 0 or v > 1 for v in vals):
            return self._result(q, Decision.REVIEW, None, True, ["invalid_risk_factor"],
                                "Risk factors must be numeric and within [0,1].")
        risk = sum(self.weights[k] * getattr(q.factors, k) for k in self.weights)
        if risk < self.tau_low:
            decision = Decision.PERMIT
        elif risk < self.tau_high:
            decision = Decision.RESTRICT
        else:
            decision = Decision.CONTAIN
        return self._result(q, decision, risk, True, [],
                            f"Risk score {risk:.4f} evaluated against thresholds {self.tau_low:.2f}/{self.tau_high:.2f}.")

    @staticmethod
    def _result(q, decision, risk, gate, failed, reason):
        expected = q.expected
        return Result(q.scenario_id, decision.value, risk, gate, failed, reason,
                      expected, (not expected or decision.value == expected))
