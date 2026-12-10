import json
import sys
from pathlib import Path

CODE_DIR = Path(__file__).resolve().parent.parent
if str(CODE_DIR) not in sys.path:
    sys.path.insert(0, str(CODE_DIR))

import main as audit  # noqa: E402
import policy  # noqa: E402

STEP_FIELDS = (
    "step_no",
    "phase",
    "system_id",
    "resource_id",
    "operation",
    "state",
    "evidence_id",
)

SEMANTIC_FIELDS = (
    "phase",
    "system_id",
    "resource_id",
    "operation",
    "state",
    "evidence_id",
)


def _step_key(step):
    return tuple(step.get(f, "") for f in SEMANTIC_FIELDS)


def evaluate_samples(
    requests_path=audit.DATA / "sample_deletion_requests.csv",
    expected_path=audit.DATA / "sample_output.csv",
    include_ocr=True,
    report_path=Path(__file__).resolve().parent / "sample_comparison.json",
):
    """Run the pipeline on sample requests and compare against sample_output.csv."""
    requests = audit.read_csv(requests_path)
    expected_rows = {row["case_id"]: row for row in audit.read_csv(expected_path)}
    identities = audit.read_csv(audit.DATA / "user_identities.csv")
    history = audit.read_csv(audit.DATA / "user_audit_log.csv")
    rules = policy.load_deletion_rules()
    evidence = audit.load_evidence(include_ocr=include_ocr)

    total_cases = len(requests)
    status_matches = 0
    exact_case_matches = 0
    sequence_matches = 0

    total_expected_steps = 0
    total_actual_steps = 0
    matched_step_tuples = 0

    field_totals = {f: 0 for f in STEP_FIELDS}
    field_correct = {f: 0 for f in STEP_FIELDS}

    mismatches = []

    for case in requests:
        cid = case["case_id"]
        exp_row = expected_rows[cid]
        exp_status = exp_row["deletion_status"]
        exp_steps = json.loads(exp_row["steps_json"])

        act_status, act_steps = audit.scan_case(
            case, identities, history, evidence, rules=rules
        )

        if act_status == exp_status:
            status_matches += 1

        if act_status == exp_status and act_steps == exp_steps:
            exact_case_matches += 1

        if [tuple(s[f] for f in STEP_FIELDS) for s in act_steps] == [
            tuple(s[f] for f in STEP_FIELDS) for s in exp_steps
        ]:
            sequence_matches += 1

        total_expected_steps += len(exp_steps)
        total_actual_steps += len(act_steps)

        exp_keys = [_step_key(s) for s in exp_steps]
        act_keys = [_step_key(s) for s in act_steps]
        remaining_act = list(act_keys)
        for k in exp_keys:
            if k in remaining_act:
                matched_step_tuples += 1
                remaining_act.remove(k)

        max_len = max(len(exp_steps), len(act_steps))
        field_diffs = []
        for idx in range(max_len):
            es = exp_steps[idx] if idx < len(exp_steps) else None
            as_ = act_steps[idx] if idx < len(act_steps) else None
            for f in STEP_FIELDS:
                field_totals[f] += 1
                if es is not None and as_ is not None and es.get(f) == as_.get(f):
                    field_correct[f] += 1
                else:
                    field_diffs.append({
                        "index": idx + 1,
                        "field": f,
                        "expected": es.get(f) if es is not None else "<MISSING_STEP>",
                        "actual": as_.get(f) if as_ is not None else "<MISSING_STEP>",
                    })

        if act_status != exp_status or act_steps != exp_steps:
            exp_set = list(exp_keys)
            act_set = list(act_keys)
            missing_steps = []
            extra_steps = []
            tmp_act = list(act_set)
            for s, k in zip(exp_steps, exp_keys):
                if k in tmp_act:
                    tmp_act.remove(k)
                else:
                    missing_steps.append(s)
            tmp_exp = list(exp_set)
            for s, k in zip(act_steps, act_keys):
                if k in tmp_exp:
                    tmp_exp.remove(k)
                else:
                    extra_steps.append(s)

            mismatches.append({
                "case_id": cid,
                "email": case["email"],
                "audit_at": case["audit_at"],
                "expected_status": exp_status,
                "actual_status": act_status,
                "expected_step_count": len(exp_steps),
                "actual_step_count": len(act_steps),
                "missing_steps": missing_steps,
                "extra_steps": extra_steps,
                "field_diffs": field_diffs,
            })

    precision = matched_step_tuples / total_actual_steps if total_actual_steps else 1.0
    recall = matched_step_tuples / total_expected_steps if total_expected_steps else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    report = {
        "total_cases": total_cases,
        "status_accuracy": round(status_matches / total_cases, 4) if total_cases else 0.0,
        "status_matches": status_matches,
        "exact_case_accuracy": round(exact_case_matches / total_cases, 4) if total_cases else 0.0,
        "exact_case_matches": exact_case_matches,
        "sequence_accuracy": round(sequence_matches / total_cases, 4) if total_cases else 0.0,
        "sequence_matches": sequence_matches,
        "step_metrics": {
            "expected_steps": total_expected_steps,
            "actual_steps": total_actual_steps,
            "matched_steps": matched_step_tuples,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
        },
        "field_accuracy": {
            f: round(field_correct[f] / field_totals[f], 4) if field_totals[f] else 1.0
            for f in STEP_FIELDS
        },
        "mismatch_count": len(mismatches),
        "mismatches": mismatches,
    }

    if report_path is not None:
        Path(report_path).write_text(
            json.dumps(report, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
    return report


def main():
    report = evaluate_samples()
    print(f"Total cases: {report['total_cases']}")
    print(f"Status accuracy: {report['status_matches']}/{report['total_cases']} ({report['status_accuracy']:.2%})")
    print(f"Exact case accuracy: {report['exact_case_matches']}/{report['total_cases']} ({report['exact_case_accuracy']:.2%})")
    print(f"Sequence accuracy: {report['sequence_matches']}/{report['total_cases']} ({report['sequence_accuracy']:.2%})")
    print(f"Step F1: {report['step_metrics']['f1']:.4f} (P={report['step_metrics']['precision']:.4f}, R={report['step_metrics']['recall']:.4f})")
    print("Field accuracy:", report["field_accuracy"])
    print(f"Mismatches ({report['mismatch_count']}):")
    for m in report["mismatches"]:
        print(f"  - {m['case_id']}: status {m['actual_status']} vs {m['expected_status']}, steps {m['actual_step_count']} vs {m['expected_step_count']}, missing={len(m['missing_steps'])}, extra={len(m['extra_steps'])}")


if __name__ == "__main__":
    main()
