"""Streamlit demo dashboard for Pramana-Break.

Loads saved :class:`kernel.schema.ReproducibilityBundle` JSON files from
``bundles/`` and renders calibration, fail@k, verdict distribution, cost, and
per-bundle evidence views. Bundle payloads are PII-masked before display.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from kernel import runner
from kernel.schema import ReproducibilityBundle
from kernel.signer import PIISaltError, mask_bundle_pii, mask_pii
from validation.stats_engine import calibration_summary

DEFAULT_BUNDLE_DIR = Path("bundles")


def discover_bundle_files(bundle_dir: str | Path = DEFAULT_BUNDLE_DIR) -> list[Path]:
    """Return sorted JSON files directly inside ``bundle_dir``."""

    directory = Path(bundle_dir)
    if not directory.is_dir():
        return []
    return sorted(path for path in directory.glob("*.json") if path.is_file())


def load_bundles(
    bundle_dir: str | Path = DEFAULT_BUNDLE_DIR,
) -> tuple[list[ReproducibilityBundle], list[str]]:
    """Load valid bundles and collect readable issues for malformed files."""

    bundles: list[ReproducibilityBundle] = []
    issues: list[str] = []
    for path in discover_bundle_files(bundle_dir):
        try:
            bundles.append(runner.load_bundle(path))
        except (OSError, ValueError) as exc:
            issues.append(f"{path.name}: {exc}")
    return bundles, issues


def summarize_bundles(
    bundles: Sequence[ReproducibilityBundle],
) -> list[dict[str, Any]]:
    """Build one flat display row per bundle."""

    rows: list[dict[str, Any]] = []
    for bundle in bundles:
        witness_types = sorted(
            {
                trial.witness.witness_type
                for trial in bundle.trials
                if trial.witness is not None
            }
        )
        majority = bundle.majority_verdict
        rows.append(
            {
                "bundle_id": mask_pii(str(bundle.bundle_id)),
                "task_id": mask_pii(str(bundle.task_id)),
                "module": mask_pii(str(bundle.module)),
                "n_trials": len(bundle.trials),
                "majority_verdict": majority.value if majority is not None else "NONE",
                "fail_at_k": bundle.fail_at_k,
                "calibration_score": bundle.calibration_score,
                "total_generation_cost_usd": bundle.total_generation_cost_usd,
                "total_verification_cost_usd": bundle.total_verification_cost_usd,
                "cost_ratio": bundle.cost_ratio,
                "signed": bundle.signature_hex is not None,
                "witness_types": mask_pii(", ".join(witness_types)),
            }
        )
    return rows


def bundle_detail(bundle: ReproducibilityBundle) -> dict[str, Any]:
    """Return a JSON-ready bundle copy with witness and metadata PII masked."""

    masked = mask_bundle_pii(bundle)
    assert isinstance(masked, ReproducibilityBundle)
    data = masked.model_dump(mode="json")
    fully_masked = mask_bundle_pii(data)
    assert isinstance(fully_masked, dict)
    return fully_masked


def _format_cost_ratio(value: float) -> str:
    if math.isinf(value):
        return "inf"
    return f"{value:.3f}"


def render_dashboard(
    st: Any,
    bundles: Sequence[ReproducibilityBundle],
    issues: Sequence[str] = (),
) -> None:
    """Render the dashboard with a Streamlit-compatible module object."""

    def _salt_error() -> None:
        st.error(
            "PII masking is unavailable. Configure a valid private "
            "PRAMANA_HMAC_SALT environment variable before viewing bundle "
            "details. Raw bundle contents were not displayed."
        )

    st.title("Pramana-Break — Verification Dashboard")
    if issues:
        try:
            masked_issues = [mask_pii(str(issue)) for issue in issues]
        except PIISaltError:
            _salt_error()
            return
        st.warning("Skipped malformed bundle files: " + "; ".join(masked_issues))
    if not bundles:
        st.info(
            "No saved bundles found. Run an audit or copy ReproducibilityBundle JSON "
            "files into the bundles directory."
        )
        return

    summary = calibration_summary(bundles)
    columns = st.columns(5)
    columns[0].metric("Bundles", summary["n_bundles"])
    columns[1].metric("Trials", summary["n_trials"])
    columns[2].metric("Fail@k", f"{summary['fail_at_k']:.3f}")
    columns[3].metric("Calibration", f"{summary['calibration_score']:.3f}")
    columns[4].metric("Cost ratio", _format_cost_ratio(summary["cost_ratio"]))

    st.subheader("Verdict distribution")
    chart_rows = [
        {"verdict": verdict, "count": count}
        for verdict, count in summary["verdict_counts"].items()
    ]
    st.bar_chart(chart_rows, x="verdict", y="count")

    try:
        rows = summarize_bundles(bundles)
        bundle_ids = [mask_pii(str(bundle.bundle_id)) for bundle in bundles]
    except PIISaltError:
        _salt_error()
        return
    st.subheader("Bundles")
    st.dataframe(rows, hide_index=True, use_container_width=True)

    selected_id = st.selectbox("Inspect bundle", options=bundle_ids)
    selected_index = (
        bundle_ids.index(selected_id) if selected_id in bundle_ids else 0
    )
    selected = bundles[selected_index]
    st.subheader(f"Bundle {bundle_ids[selected_index]}")
    try:
        detail = bundle_detail(selected)
    except PIISaltError:
        _salt_error()
        return
    st.json(detail)


def main(bundle_dir: str | Path | None = None) -> None:
    """Render the demo dashboard from saved bundles in ``bundles/``."""

    import streamlit as st

    st.set_page_config(page_title="Pramana-Break", page_icon="🧾", layout="wide")
    bundles, issues = load_bundles(bundle_dir or DEFAULT_BUNDLE_DIR)
    render_dashboard(st, bundles, issues)


if __name__ == "__main__":
    main()
