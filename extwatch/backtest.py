"""Back-test harness for extension risk detection rules.

Runs a suite of SYNTHETIC, HARMLESS test case pairs (old version vs new version)
with expected outcomes (alert or no alert).

Computes:
- Detection Rate (True Positive Rate)
- False Positive Rate
- Rule firing breakdown per test case

IMPORTANT SAFETY NOTICE:
Synthetic cases prove the detection logic and rule engine, not real-world
malware detection statistics. Real incident samples must only be analyzed
inside an isolated, non-production machine.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

from .diff import diff_files()
from .risk import RiskDictionary
from .scoring import RiskScore, calculate_risk_score
from .static_analysis import diff_code_analysis
from .unpack import unpack


@dataclass(frozen=True)
class TestCase:
    """A paired test case for the back-test harness."""

    case_id: str
    name: str
    description: str
    v1_path: Path
    v2_path: Path
    expected_alert: bool
    expected_rules: list[str] = field(default_factory=list)


@dataclass
class TestCaseResult:
    """Outcome of running one back-test case."""

    case_id: str
    name: str
    expected_alert: bool
    actual_alert: bool
    score: int
    risk_level: str
    rules_fired: list[str]
    passed: bool
    summary: str


@dataclass
class BacktestReport:
    """Aggregate report from a back-test run."""

    total_cases: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    detection_rate: float
    false_positive_rate: float
    case_results: list[TestCaseResult] = field(default_factory=list)

    def print_summary(self) -> None:
        print("\n" + "=" * 70)
        print("EXTWATCH BACK-TEST HARNESS REPORT (SYNTHETIC BENCHMARK)")
        print("=" * 70)
        print(f"Total Test Cases:       {self.total_cases}")
        print(f"True Positives (TP):    {self.true_positives}")
        print(f"False Positives (FP):   {self.false_positives}")
        print(f"True Negatives (TN):    {self.true_negatives}")
        print(f"False Negatives (FN):   {self.false_negatives}")
        print(f"Detection Rate (TPR):   {self.detection_rate:.1f}%")
        print(f"False Positive Rate:    {self.false_positive_rate:.1f}%")
        print("-" * 70)
        print("CASE BREAKDOWN:")
        for r in self.case_results:
            status = "PASS" if r.passed else "FAIL"
            outcome = "ALERT" if r.actual_alert else "NO_ALERT"
            exp = "ALERT" if r.expected_alert else "NO_ALERT"
            print(f"  [{status}] {r.case_id}: {r.name}")
            print(f"         Expected: {exp} | Actual: {outcome} (Score: {r.score}/100, {r.risk_level})")
            if r.rules_fired:
                print(f"         Rules Fired: {', '.join(r.rules_fired)}")
        print("=" * 70 + "\n")

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_cases": self.total_cases,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "true_negatives": self.true_negatives,
            "false_negatives": self.false_negatives,
            "detection_rate": self.detection_rate,
            "false_positive_rate": self.false_positive_rate,
            "case_results": [asdict(r) for r in self.case_results],
        }


def run_test_case(
    case: TestCase,
    risk_dictionary: Optional[RiskDictionary] = None,
    alert_threshold: int = 55,
) -> TestCaseResult:
    """Execute a single test case pair and check against expectation."""
    rd = risk_dictionary or RiskDictionary.load()

    # Unpack both packages and diff them
    pdiff = diff_files(case.v1_path, case.v2_path, dictionary=rd)

    # Run static code diff
    with unpack(case.v1_path) as p1, unpack(case.v2_path) as p2:
        from .static_analysis import analyze_package
        code1 = analyze_package(p1)
        code2 = analyze_package(p2)
        code_diff = diff_code_analysis(code1, code2)

    # Score
    risk_score = calculate_risk_score(
        package_diff=pdiff,
        code_diff=code_diff,
        current_code_analysis=code2,
    )

    actual_alert = risk_score.score >= alert_threshold or risk_score.is_alert
    passed = actual_alert == case.expected_alert

    rules_fired = [c.rule_name for c in risk_score.breakdown]

    return TestCaseResult(
        case_id=case.case_id,
        name=case.name,
        expected_alert=case.expected_alert,
        actual_alert=actual_alert,
        score=risk_score.score,
        risk_level=risk_score.risk_level,
        rules_fired=rules_fired,
        passed=passed,
        summary=risk_score.summary,
    )


def run_backtest_suite(
    cases: list[TestCase],
    risk_dictionary: Optional[RiskDictionary] = None,
    alert_threshold: int = 55,
) -> BacktestReport:
    """Run all test cases and compile aggregate detection metrics."""
    results: list[TestCaseResult] = []
    tp = fp = tn = fn = 0

    for case in cases:
        res = run_test_case(case, risk_dictionary=risk_dictionary, alert_threshold=alert_threshold)
        results.append(res)
        if case.expected_alert:
            if res.actual_alert:
                tp += 1
            else:
                fn += 1
        else:
            if res.actual_alert:
                fp += 1
            else:
                tn += 1

    total = len(cases)
    det_rate = (tp / (tp + fn) * 100.0) if (tp + fn) > 0 else 0.0
    fp_rate = (fp / (fp + tn) * 100.0) if (fp + tn) > 0 else 0.0

    return BacktestReport(
        total_cases=total,
        true_positives=tp,
        false_positives=fp,
        true_negatives=tn,
        false_negatives=fn,
        detection_rate=det_rate,
        false_positive_rate=fp_rate,
        case_results=results,
    )
