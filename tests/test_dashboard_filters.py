import pandas as pd

from detection_engine.alert_filters import filter_alerts


def test_filters_combine_and_ip_search_is_literal():
    alerts = pd.DataFrame(
        {
            "Severity": ["High", "High", "Low"],
            "SourceIP": ["203.0.113.1", "203x0x113x2", "203.0.113.3"],
            "Service": ["SMB", "SMB", "FTP"],
        }
    )
    result = filter_alerts(alerts, ["High"], " 203.0.113 ", ["SMB"])
    assert result["SourceIP"].tolist() == ["203.0.113.1"]


def test_empty_service_selection_includes_all_services():
    alerts = pd.DataFrame({"Severity": ["High"], "SourceIP": ["192.0.2.1"], "Service": ["SMB"]})
    assert len(filter_alerts(alerts, ["High"], "", [])) == 1
