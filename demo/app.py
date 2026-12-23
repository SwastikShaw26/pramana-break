"""Streamlit demo dashboard for Pramana-Break (owner: ``part3-agent-stats``) — stub."""

from __future__ import annotations


def main() -> None:
    """Render the demo dashboard from saved bundles in ``bundles/``."""
    import streamlit as st

    st.set_page_config(page_title="Pramana-Break", page_icon="🧾", layout="wide")
    st.title("Pramana-Break")
    st.info(
        "Demo dashboard stub. Implement bundle loading, fail@k, calibration, and cost "
        "views in part3-agent-stats."
    )


if __name__ == "__main__":
    main()
