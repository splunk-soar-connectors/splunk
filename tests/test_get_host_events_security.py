# Copyright (c) 2026 Splunk Inc.

from unittest.mock import Mock

from src.actions.get_host_events import GetHostEventsParams, get_host_events
from src.app import Asset, SplunkHelper


def test_get_host_events_escapes_host_in_spl_literal(monkeypatch):
    run_query = Mock(return_value=("search-id", []))
    monkeypatch.setattr(SplunkHelper, "validate_asset", Mock())
    monkeypatch.setattr(SplunkHelper, "connect", Mock())
    monkeypatch.setattr(SplunkHelper, "run_query", run_query)
    params = GetHostEventsParams(
        ip_hostname='host" OR index=* OR host="safe\\host', last_n_days="2"
    )

    get_host_events(params, soar=Mock(), asset=Asset(device="splunk.example.com"))

    run_query.assert_called_once_with(
        'search host="host\\" OR index=* OR host=\\"safe\\\\host" earliest=-2d'
    )
