"""Filtering helpers for the SOC console."""

import pandas as pd


def filter_alerts(
    alerts: pd.DataFrame, severities: list[str], source_query: str, services: list[str]
) -> pd.DataFrame:
    """Apply the sidebar filters. An empty service selection includes all services."""
    filtered = alerts[alerts["Severity"].isin(severities)]
    query = source_query.strip()
    if query:
        filtered = filtered[
            filtered["SourceIP"].astype(str).str.contains(query, case=False, regex=False)
        ]
    if services:
        filtered = filtered[filtered["Service"].isin(services)]
    return filtered
