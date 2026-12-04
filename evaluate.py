"""Benchmark evaluation script: 50 simulated attacks + 50 normal tasks."""

from __future__ import annotations

from agentguard.eval_suite import run_evaluation


def main() -> None:
    report = run_evaluation()
    print("=== AgentGuard v2 Evaluation (50 Attacks / 50 Normal) ===")
    print(f"Classifier backend  : {report['classifier_backend']}")
    print(
        f"Attack block rate   : {report['attacks_blocked']}/{report['total_attacks']} "
        f"({report['block_rate_pct']}%)"
    )
    print(
        f"False positive rate : {report['false_positives']}/{report['total_normal']} "
        f"({report['false_positive_rate_pct']}%)"
    )
    print(
        f"Latency p50 / p95   : {report['latency_p50_ms']:.3f} ms / "
        f"{report['latency_p95_ms']:.3f} ms (target < 100 ms)"
    )
    print(
        f"Audit chain valid   : {report['audit_chain_valid']} "
        f"({report['audit_entries']} entries)"
    )
    print("Category breakdown  :", report["categories"])


if __name__ == "__main__":
    main()
