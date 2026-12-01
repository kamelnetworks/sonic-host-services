"""
caclmgrd BGP peer-group/range and management-exclusion test vectors
(kamelnetworks/sonic-buildimage#30).

Each vector is a CONFIG_DB snapshot describing the automatic TCP/179 permits
and explicit BGP CTRLPLANE ACL rules caclmgrd must produce.
"""

_SKELETON = {
    "ACL_RULE": {},
    "ACL_TABLE": {},
    "DEVICE_METADATA": {
        "localhost": {
            "type": "ToRRouter",
        }
    },
    "FEATURE": {},
    "LOOPBACK_INTERFACE": {},
    "INTERFACE": {},
    "VLAN_INTERFACE": {},
    "PORTCHANNEL_INTERFACE": {},
}


def _config(**tables):
    cfg = dict(_SKELETON)
    cfg.update(tables)
    return cfg


CACLMGRD_BGP_FALLBACK_TEST_VECTOR = [
    [
        "BGP_PEER_RANGE only (dynamic/passive IPv4 listen range)",
        {
            "config_db": _config(
                BGP_PEER_RANGE={
                    "BGPSLBPassive": {
                        "name": "BGPSLBPassive",
                        "ip_range": ["10.255.0.0/25"],
                        "src_address": "10.1.0.32",
                    },
                },
            ),
            "expected_permits": [
                ("iptables", ["-s", "10.255.0.0/25"]),
            ],
        },
    ],
    [
        "BGP_PEER_RANGE only (IPv6 listen range)",
        {
            "config_db": _config(
                BGP_PEER_RANGE={
                    "BGPV6Passive": {
                        "name": "BGPV6Passive",
                        "ip_range": ["fc00:255::/64"],
                        "src_address": "fc00:1::32",
                    },
                },
            ),
            "expected_permits": [
                ("ip6tables", ["-s", "fc00:255::/64"]),
            ],
        },
    ],
    [
        "BGP_PEER_RANGE with multiple prefixes emits one permit per prefix",
        {
            "config_db": _config(
                BGP_PEER_RANGE={
                    "BGPSLBPassive": {
                        "name": "BGPSLBPassive",
                        "ip_range": ["10.255.0.0/25", "10.255.1.0/25"],
                    },
                },
            ),
            "expected_permits": [
                ("iptables", ["-s", "10.255.0.0/25"]),
                ("iptables", ["-s", "10.255.1.0/25"]),
            ],
        },
    ],
    [
        "BGP_PEER_GROUP only defines no sources",
        {
            "config_db": _config(
                BGP_PEER_GROUP={
                    "PEER_V4": {
                        "name": "PEER_V4",
                        "asn": "65100",
                    },
                },
            ),
            "expected_permits": [],
        },
    ],
    [
        "BGP_PEER_GROUP plus one explicit IPv4 neighbor",
        {
            "config_db": _config(
                BGP_PEER_GROUP={
                    "PEER_V4": {
                        "name": "PEER_V4",
                        "asn": "65100",
                    },
                },
                BGP_NEIGHBOR={
                    "10.200.0.0": {
                        "name": "eos1",
                        "asn": "64001",
                        "local_addr": "10.200.0.1",
                    },
                },
            ),
            "expected_permits": [
                ("iptables", ["-s", "10.200.0.0"]),
            ],
        },
    ],
    [
        "Neighbor permit plus BGP ACL DROP for the same source: DROP wins",
        {
            "config_db": _config(
                BGP_NEIGHBOR={
                    "10.255.0.77": {
                        "name": "quarantined",
                        "asn": "65100",
                        "local_addr": "10.255.0.1",
                    },
                },
                ACL_TABLE={
                    "BGP_ACL": {
                        "stage": "INGRESS",
                        "type": "CTRLPLANE",
                        "services": ["BGP"],
                    },
                },
                ACL_RULE={
                    "BGP_ACL|DROP_PEER": {
                        "PACKET_ACTION": "DROP",
                        "PRIORITY": "10",
                        "SRC_IP": "10.255.0.77/32",
                    },
                },
            ),
            "expected_permits": [
                ("iptables", ["-s", "10.255.0.77"]),
            ],
            "acl_drop": ("iptables", "10.255.0.77/32"),
        },
    ],
    [
        "BGP ACL ACCEPT cannot open the management port",
        {
            "config_db": _config(
                ACL_TABLE={
                    "BGP_ACL": {
                        "stage": "INGRESS",
                        "type": "CTRLPLANE",
                        "services": ["BGP"],
                    },
                },
                ACL_RULE={
                    "BGP_ACL|ALLOW_MGMT": {
                        "PACKET_ACTION": "ACCEPT",
                        "PRIORITY": "9998",
                        "SRC_IP": "203.0.113.0/24",
                    },
                },
            ),
            "expected_permits": [],
            "acl_accept": ("iptables", "203.0.113.0/24"),
        },
    ],
]
