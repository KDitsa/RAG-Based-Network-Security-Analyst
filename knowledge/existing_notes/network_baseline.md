# Network monitoring baseline guidance
source: Sentinel starter knowledge pack
version: 1.0
reviewed: 2026-01-01

Large byte transfers, many outbound connections and numerous destination ports can be benign for backup systems, proxies, scanners and software distribution services. Establish baselines by host role, user, time of day and destination. Investigate deviations using packet/flow metadata and endpoint process context. Avoid hard thresholds as universal indicators.
