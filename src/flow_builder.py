# =====================================
# ThreatShark Flow Builder
# =====================================

import time
from collections import defaultdict
from config import FLOW_TIMEOUT

# =====================================
# FLOW STORAGE
# =====================================

flows = defaultdict(dict)

# =====================================
# CREATE FLOW KEY
# =====================================

def get_flow_key(
    src_ip,
    dst_ip,
    src_port,
    dst_port,
    protocol
):

    src_endpoint = (
        src_ip,
        int(src_port or 0)
    )

    dst_endpoint = (
        dst_ip,
        int(dst_port or 0)
    )

    endpoints = tuple(
        sorted(
            [
                src_endpoint,
                dst_endpoint
            ]
        )
    )

    return (
        endpoints[0],
        endpoints[1],
        protocol
    )

# =====================================
# UPDATE FLOW
# =====================================

def update_flow(
    src_ip,
    dst_ip,
    src_port,
    dst_port,
    protocol,
    packet_size,
    tcp_flags=None
):

    current_time = time.time()

    flow_key = get_flow_key(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol
    )

    if flow_key not in flows:

        flows[flow_key] = {

            "src_ip": src_ip,
            "dst_ip": dst_ip,

            "src_port": int(src_port or 0),
            "dst_port": int(dst_port or 0),

            "protocol": protocol,

            "packet_count": 0,
            "byte_count": 0,

            "fwd_packet_count": 0,
            "bwd_packet_count": 0,
            "fwd_byte_count": 0,
            "bwd_byte_count": 0,

            "packet_lengths": [],
            "fwd_packet_lengths": [],
            "bwd_packet_lengths": [],

            "fin_flag_count": 0,
            "syn_flag_count": 0,
            "rst_flag_count": 0,
            "psh_flag_count": 0,
            "ack_flag_count": 0,
            "urg_flag_count": 0,

            "start_time": current_time,
            "last_seen": current_time

        }

    flow = flows[flow_key]

    packet_size = int(packet_size or 0)

    is_forward = (
        src_ip == flow["src_ip"]
        and dst_ip == flow["dst_ip"]
        and int(src_port or 0) == flow["src_port"]
        and int(dst_port or 0) == flow["dst_port"]
    )

    flow["packet_count"] += 1
    flow["byte_count"] += packet_size
    flow["packet_lengths"].append(packet_size)

    if is_forward:

        flow["fwd_packet_count"] += 1
        flow["fwd_byte_count"] += packet_size
        flow["fwd_packet_lengths"].append(packet_size)

    else:

        flow["bwd_packet_count"] += 1
        flow["bwd_byte_count"] += packet_size
        flow["bwd_packet_lengths"].append(packet_size)

    if tcp_flags:

        flags = str(tcp_flags)

        flow["fin_flag_count"] += int("F" in flags)
        flow["syn_flag_count"] += int("S" in flags)
        flow["rst_flag_count"] += int("R" in flags)
        flow["psh_flag_count"] += int("P" in flags)
        flow["ack_flag_count"] += int("A" in flags)
        flow["urg_flag_count"] += int("U" in flags)

    flow["last_seen"] = current_time

# =====================================
# FINALIZE FLOW
# =====================================

def finalize_flow(flow, current_time=None):

    end_time = flow.get(
        "last_seen",
        current_time or time.time()
    )

    duration = (
        end_time
        -
        flow.get(
            "start_time",
            end_time
        )
    )

    flow["duration"] = round(
        max(duration, 0.000001),
        6
    )

    return flow

# =====================================
# GET EXPIRED FLOWS
# =====================================

def get_completed_flows():

    completed = []

    current_time = time.time()

    expired_keys = []

    for key, flow in list(flows.items()):

        if (

            current_time
            -
            flow["last_seen"]

            > FLOW_TIMEOUT

        ):

            completed.append(
                finalize_flow(flow, current_time)
            )

            expired_keys.append(key)

    for key in expired_keys:

        del flows[key]

    return completed

# =====================================
# GET ACTIVE FLOWS
# =====================================

def get_active_flows():

    current_time = time.time()

    return [
        finalize_flow(flow.copy(), current_time)
        for flow in flows.values()
    ]

# =====================================
# FLOW COUNT
# =====================================

def get_flow_count():

    return len(flows)

# =====================================
# DEBUG
# =====================================

if __name__ == "__main__":

    update_flow(
        "192.168.1.10",
        "8.8.8.8",
        50000,
        443,
        "TCP",
        1500,
        "S"
    )

    update_flow(
        "8.8.8.8",
        "192.168.1.10",
        443,
        50000,
        "TCP",
        1200,
        "SA"
    )

    print(get_active_flows())
