# =====================================
# ThreatShark Feature Extractor
# =====================================

import pandas as pd

# =====================================
# MODEL FEATURE ORDER
# =====================================

FEATURE_COLUMNS = [
    "destination_port",
    "duration",
    "total_fwd_packets",
    "total_backward_packets",
    "total_length_of_fwd_packets",
    "total_length_of_bwd_packets",
    "fwd_packet_length_max",
    "fwd_packet_length_min",
    "fwd_packet_length_mean",
    "fwd_packet_length_std",
    "bwd_packet_length_max",
    "bwd_packet_length_min",
    "bwd_packet_length_mean",
    "bwd_packet_length_std",
    "flow_bytes_per_second",
    "flow_packets_per_second",
    "min_packet_length",
    "max_packet_length",
    "packet_length_mean",
    "packet_length_std",
    "packet_length_variance",
    "fin_flag_count",
    "syn_flag_count",
    "rst_flag_count",
    "psh_flag_count",
    "ack_flag_count",
    "urg_flag_count",
    "down_up_ratio",
    "average_packet_size",
]

# =====================================
# HELPERS
# =====================================

def _mean(values):

    if not values:
        return 0.0

    return sum(values) / len(values)


def _variance(values):

    if len(values) <= 1:
        return 0.0

    avg = _mean(values)

    return sum(
        (value - avg) ** 2
        for value in values
    ) / len(values)


def _std(values):

    return _variance(values) ** 0.5


def _safe_rate(value, duration):

    return value / max(duration, 0.000001)

# =====================================
# FEATURE EXTRACTION
# =====================================

def extract_features(flow):

    duration = float(
        flow.get(
            "duration",
            0.0
        )
    )

    if duration <= 0:
        duration = 0.000001

    packet_lengths = list(
        flow.get(
            "packet_lengths",
            []
        )
    )

    fwd_lengths = list(
        flow.get(
            "fwd_packet_lengths",
            []
        )
    )

    bwd_lengths = list(
        flow.get(
            "bwd_packet_lengths",
            []
        )
    )

    packet_count = int(
        flow.get(
            "packet_count",
            len(packet_lengths)
        )
    )

    byte_count = int(
        flow.get(
            "byte_count",
            sum(packet_lengths)
        )
    )

    fwd_packet_count = int(
        flow.get(
            "fwd_packet_count",
            len(fwd_lengths)
        )
    )

    bwd_packet_count = int(
        flow.get(
            "bwd_packet_count",
            len(bwd_lengths)
        )
    )

    fwd_byte_count = int(
        flow.get(
            "fwd_byte_count",
            sum(fwd_lengths)
        )
    )

    bwd_byte_count = int(
        flow.get(
            "bwd_byte_count",
            sum(bwd_lengths)
        )
    )

    if not packet_lengths:
        packet_lengths = [byte_count] if packet_count <= 1 else []

    features = {

        "destination_port":
            int(flow.get("dst_port", 0) or 0),

        "duration":
            round(duration, 6),

        "total_fwd_packets":
            fwd_packet_count,

        "total_backward_packets":
            bwd_packet_count,

        "total_length_of_fwd_packets":
            fwd_byte_count,

        "total_length_of_bwd_packets":
            bwd_byte_count,

        "fwd_packet_length_max":
            max(fwd_lengths) if fwd_lengths else 0,

        "fwd_packet_length_min":
            min(fwd_lengths) if fwd_lengths else 0,

        "fwd_packet_length_mean":
            round(_mean(fwd_lengths), 4),

        "fwd_packet_length_std":
            round(_std(fwd_lengths), 4),

        "bwd_packet_length_max":
            max(bwd_lengths) if bwd_lengths else 0,

        "bwd_packet_length_min":
            min(bwd_lengths) if bwd_lengths else 0,

        "bwd_packet_length_mean":
            round(_mean(bwd_lengths), 4),

        "bwd_packet_length_std":
            round(_std(bwd_lengths), 4),

        "flow_bytes_per_second":
            round(_safe_rate(byte_count, duration), 4),

        "flow_packets_per_second":
            round(_safe_rate(packet_count, duration), 4),

        "min_packet_length":
            min(packet_lengths) if packet_lengths else 0,

        "max_packet_length":
            max(packet_lengths) if packet_lengths else 0,

        "packet_length_mean":
            round(_mean(packet_lengths), 4),

        "packet_length_std":
            round(_std(packet_lengths), 4),

        "packet_length_variance":
            round(_variance(packet_lengths), 4),

        "fin_flag_count":
            int(flow.get("fin_flag_count", 0)),

        "syn_flag_count":
            int(flow.get("syn_flag_count", 0)),

        "rst_flag_count":
            int(flow.get("rst_flag_count", 0)),

        "psh_flag_count":
            int(flow.get("psh_flag_count", 0)),

        "ack_flag_count":
            int(flow.get("ack_flag_count", 0)),

        "urg_flag_count":
            int(flow.get("urg_flag_count", 0)),

        "down_up_ratio":
            round(bwd_packet_count / max(fwd_packet_count, 1), 4),

        "average_packet_size":
            round(byte_count / max(packet_count, 1), 4),

    }

    return features

# =====================================
# DATAFRAME CONVERSION
# =====================================

def features_to_dataframe(features):

    return pd.DataFrame(
        [features],
        columns=FEATURE_COLUMNS
    )

# =====================================
# EXTRACT MULTIPLE FLOWS
# =====================================

def extract_multiple(flows):

    rows = []

    for flow in flows:

        rows.append(
            extract_features(flow)
        )

    return pd.DataFrame(
        rows,
        columns=FEATURE_COLUMNS
    )

# =====================================
# DEBUG TEST
# =====================================

if __name__ == "__main__":

    sample_flow = {

        "src_ip":
            "192.168.1.10",

        "dst_ip":
            "8.8.8.8",

        "src_port":
            50000,

        "dst_port":
            443,

        "protocol":
            "TCP",

        "packet_count":
            4,

        "byte_count":
            4200,

        "fwd_packet_count":
            2,

        "bwd_packet_count":
            2,

        "fwd_byte_count":
            1800,

        "bwd_byte_count":
            2400,

        "packet_lengths":
            [600, 1200, 900, 1500],

        "fwd_packet_lengths":
            [600, 1200],

        "bwd_packet_lengths":
            [900, 1500],

        "syn_flag_count":
            1,

        "ack_flag_count":
            3,

        "duration":
            2.5

    }

    features = extract_features(
        sample_flow
    )

    print("\n=== Extracted Features ===\n")

    for key, value in features.items():

        print(
            f"{key}: {value}"
        )

    print("\n=== DataFrame ===\n")

    print(
        features_to_dataframe(
            features
        )
    )
