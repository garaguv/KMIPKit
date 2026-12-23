"""Metrics and spans of every call through OpenTelemetry: calls per
operation, how long they take, why they fail, and the connections of a pool.
It needs `kmipkit[otel]` and, for this example, `opentelemetry-sdk`.

A program installs the SDK with the exporter of its backend (OTLP,
Prometheus); this one keeps the metrics in memory and prints them.

    python telemetry.py
"""

from __future__ import annotations

import sys

from _common import create_aes_key, options, report, retire, unique_name
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import InMemoryMetricReader

from kmipkit import KmipError, Pool
from kmipkit.constants import CryptographicUsageMask
from kmipkit.telemetry import Telemetry


def main() -> int:
    reader = InMemoryMetricReader()
    # One Telemetry for the program: the trace of every client of the pool,
    # and the gauges of its connections.
    telemetry = Telemetry(MeterProvider(metric_readers=[reader]))
    settings = options()
    settings.trace = telemetry
    try:
        with Pool(settings, 2) as pool:
            telemetry.observe_pool("kms", pool)
            with pool.get() as client:
                key = create_aes_key(
                    client, unique_name("telemetry"), CryptographicUsageMask.ENCRYPT
                )
                # A failure is measured too, with its kind and the server's reason.
                try:
                    client.get(unique_identifier="no such object")
                except KmipError as expected:
                    print(f"failed as expected: {expected.kind.name}")
                retire(client, key)
            # With the pool open: a closed one has no connections to report.
            data = reader.get_metrics_data()
    except KmipError as error:
        return report(error)
    for resource in data.resource_metrics if data is not None else []:
        for scope in resource.scope_metrics:
            for metric in scope.metrics:
                print(f"metric {metric.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
