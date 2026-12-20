"""
Generated-ruleset tests for Decision #38 BGP default deny.

These tests walk the generated INPUT chain with synthetic packets. They cover
the no-explicit-ACL case for IPv4 and IPv6 and assert the observable final
disposition, including that the management deny and the terminal TCP/179 DROP
come after the automatic permits (kamelnetworks/sonic-buildimage#38).
"""
import ipaddress
import os
import sys

from swsscommon import swsscommon
from parameterized import parameterized
from sonic_py_common.general import load_module_from_source
from unittest import TestCase, mock
from pyfakefs.fake_filesystem_unittest import patchfs

from tests.common.mock_configdb import MockConfigDb

DBCONFIG_PATH = '/var/run/redis/sonic-db/database_config.json'
NS_PREFIX = ['ip', 'netns', 'exec']


class Packet(object):
    """A synthetic inbound packet, as iptables' INPUT chain would see it."""
    def __init__(self, src, dst, iif, proto='tcp', dport=179, ctstate='NEW', sport=None):
        self.src = ipaddress.ip_address(src)
        self.dst = ipaddress.ip_address(dst)
        self.iif = iif
        self.proto = proto
        self.dport = dport
        self.sport = sport
        self.ctstate = ctstate

    @property
    def tool(self):
        return 'iptables' if self.src.version == 4 else 'ip6tables'


def _rule_matches(rule, packet):
    """Evaluate one INPUT rule against the packet, returning (match, target)."""
    tokens = list(rule)
    target = None
    matches = True
    negate = False
    i = 0
    while i < len(tokens):
        tok = tokens[i]

        def arg():
            return tokens[i + 1]

        if tok == '!':
            negate = True
            i += 1
            continue
        if tok in ('-s', '-d'):
            net = ipaddress.ip_network(arg(), strict=False)
            addr = packet.src if tok == '-s' else packet.dst
            hit = addr.version == net.version and addr in net
            consumed = 2
        elif tok == '-i':
            hit = packet.iif == arg()
            consumed = 2
        elif tok == '-p':
            proto = arg()
            hit = packet.proto == proto
            consumed = 2
        elif tok == '--dport':
            lo, _, hi = arg().partition(':')
            hi = hi or lo
            hit = packet.dport is not None and int(lo) <= packet.dport <= int(hi)
            consumed = 2
        elif tok == '--sport':
            lo, _, hi = arg().partition(':')
            hi = hi or lo
            hit = packet.sport is not None and int(lo) <= packet.sport <= int(hi)
            consumed = 2
        elif tok == '--dports':
            hit = packet.dport is not None and any(
                int(p.partition(':')[0]) <= packet.dport <= int((p.partition(':')[2] or p.partition(':')[0]))
                for p in arg().split(','))
            consumed = 2
        elif tok == '--sports':
            hit = packet.sport is not None and any(
                int(p.partition(':')[0]) <= packet.sport <= int((p.partition(':')[2] or p.partition(':')[0]))
                for p in arg().split(','))
            consumed = 2
        elif tok == '--ctstate':
            hit = packet.ctstate in arg().split(',')
            consumed = 2
        elif tok in ('--icmp-type', '--icmpv6-type'):
            # None of the disposition tests below send ICMP.
            hit = False
            consumed = 2
        elif tok in ('-m', '--comment'):
            hit = True
            consumed = 2
        elif tok == '-j':
            target = arg()
            hit = True
            consumed = 2
        elif tok == '--reject-with':
            hit = True
            consumed = 2
        else:
            raise AssertionError("evaluator does not understand option {!r} in rule {!r}".format(tok, rule))

        if negate:
            hit = not hit
            negate = False
        matches = matches and hit
        i += consumed

    if target is None:
        raise AssertionError("rule without target: {!r}".format(rule))
    return matches, target


def input_chain_verdict(cmds, packet):
    """Return the first terminal INPUT verdict for the packet, or the policy."""
    policy = None
    chains = {}
    for cmd in cmds:
        cmd = list(cmd)
        if cmd[:3] == NS_PREFIX or not cmd or cmd[0] != packet.tool:
            continue
        if cmd[1:3] == ['-P', 'INPUT']:
            policy = cmd[3]
            continue
        if cmd[1] == '-A':
            chains.setdefault(cmd[2], []).append(cmd[3:])

    def verdict(chain):
        for rule in chains.get(chain, []):
            matches, target = _rule_matches(rule, packet)
            if not matches:
                continue
            if target == 'RETURN':
                return None
            if target in ('ACCEPT', 'DROP', 'REJECT'):
                return target
            decision = verdict(target)
            if decision:
                return decision
        return None

    return verdict('INPUT') or policy


def _bgp_input_rule_indexes(rules, binary, target, source=None, ingress=None):
    indexes = []
    for i, rule in enumerate(rules):
        if rule[0] != binary or rule[1:3] != ['-A', 'INPUT']:
            continue
        if '-p' not in rule or rule[rule.index('-p') + 1] != 'tcp':
            continue
        if '--dport' not in rule or rule[rule.index('--dport') + 1] != '179':
            continue
        if '-j' not in rule or rule[rule.index('-j') + 1] != target:
            continue
        if source is not None and not any(
                rule[j] == '-s' and rule[j + 1] == source for j in range(len(rule) - 1)):
            continue
        if ingress is not None and not any(
                rule[j] == '-i' and rule[j + 1] == ingress for j in range(len(rule) - 1)):
            continue
        indexes.append(i)
    return indexes


_CONFIG_COMMON = {
    "ACL_RULE": {},
    "ACL_TABLE": {},
    "DEVICE_METADATA": {"localhost": {"type": "LeafRouter"}},
    "FEATURE": {},
    "LOOPBACK_INTERFACE": {},
    "INTERFACE": {},
    "VLAN_INTERFACE": {},
    "PORTCHANNEL_INTERFACE": {},
}

_V4_CONFIG = dict(_CONFIG_COMMON)
_V4_CONFIG.update({
    "BGP_NEIGHBOR": {
        "10.0.0.2": {"name": "peer4", "asn": "65001", "local_addr": "10.0.0.1"},
    },
    "MGMT_INTERFACE": {
        "eth0|172.18.0.100/24": {"gwaddr": "172.18.0.1"},
    },
})

_V6_CONFIG = dict(_CONFIG_COMMON)
_V6_CONFIG.update({
    "BGP_NEIGHBOR": {
        "fc00::2": {"name": "peer6", "asn": "65001", "local_addr": "fc00::1"},
    },
    "MGMT_INTERFACE": {
        "eth0|2001:db8:200::200/64": {"gwaddr": "2001:db8:200::1"},
    },
})

NO_EXPLICIT_ACL_VECTORS = [
    ["IPv4 no explicit ACL", _V4_CONFIG],
    ["IPv6 no explicit ACL", _V6_CONFIG],
]


class TestCaclmgrdBgpDefaultDeny(TestCase):
    def setUp(self):
        swsscommon.ConfigDBConnector = MockConfigDb
        test_path = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        modules_path = os.path.dirname(test_path)
        scripts_path = os.path.join(modules_path, "scripts")
        sys.path.insert(0, modules_path)
        caclmgrd_path = os.path.join(scripts_path, 'caclmgrd')
        self.caclmgrd = load_module_from_source('caclmgrd', caclmgrd_path)
        self.maxDiff = None

    def _generate(self, config_db, fs):
        if not os.path.exists(DBCONFIG_PATH):
            fs.create_file(DBCONFIG_PATH)
        MockConfigDb.set_config_db(config_db)
        manager = self.caclmgrd.ControlPlaneAclManager
        manager.get_namespace_mgmt_ip = mock.MagicMock(return_value='')
        manager.get_namespace_mgmt_ipv6 = mock.MagicMock(return_value='')
        manager.get_chain_list = mock.MagicMock(return_value=["INPUT", "FORWARD", "OUTPUT"])
        manager.get_chassis_midplane_interface_ip = mock.MagicMock(return_value='')
        daemon = manager("caclmgrd")
        rules, _ = daemon.get_acl_rules_and_translate_to_iptables_commands('', MockConfigDb())
        return [list(r) for r in rules]

    @parameterized.expand([
        ('default', {}, ()),
        ('disabled', {'global': {'enabled': 'false'}, 'Vlan3122': {'enabled': 'false'}}, ()),
        ('svi', {'Vlan3122': {'enabled': 'true'}}, ('Vlan3122', 'Vrfsvc')),
        ('global', {'global': {'enabled': 'true'}}, ('Vlan3122', 'Vrfsvc', 'Vrfother', 'Ethernet4')),
        ('management', {'Ethernet0': {'enabled': 'true'}, 'Vlan100': {'enabled': 'true'}}, ()),
    ])
    @patchfs
    def test_split_unified_link_local_allow_without_bgp_neighbors(self, _name, policy, allowed, fs):
        config = dict(_CONFIG_COMMON)
        config.update({
            'DEVICE_METADATA': {'localhost': {'type': 'LeafRouter', 'docker_routing_config_mode': 'split-unified'}},
            'BGP_LINK_LOCAL_ALLOW': policy,
            'VRF': {'Vrfsvc': {}, 'Vrfother': {}},
            'VLAN_INTERFACE': {'Vlan3122': {'vrf_name': 'Vrfsvc'}, 'Vlan3122|fe80::1/64': {},
                               'Vlan100': {'vrf_name': 'mgmt'}},
            'MGMT_INTERFACE': {'Ethernet0|192.0.2.100/24': {}},
            'ACL_TABLE': {'BGP_ACL': {'stage': 'INGRESS', 'type': 'CTRLPLANE', 'services': ['BGP']}},
            'ACL_RULE': {'BGP_ACL|BLOCK': {
                'PACKET_ACTION': 'DROP', 'PRIORITY': '10', 'SRC_IPV6': 'fe80::3/128',
            }},
        })
        rules = self._generate(config, fs)
        for proto, dport in [('tcp', 179), ('udp', 3784), ('udp', 4784)]:
            for ingress in ('Vlan3122', 'Vrfsvc', 'Vrfother', 'Ethernet4', 'eth0', 'mgmt', 'Ethernet0'):
                with self.subTest(proto=proto, dport=dport, ingress=ingress):
                    expected = 'ACCEPT' if ingress in allowed else 'DROP'
                    self.assertEqual(expected, input_chain_verdict(
                        rules, Packet('fe80::2', 'fe80::1', ingress, proto=proto, dport=dport)))
            for src, dst in [('2001:db8::2', 'fe80::1'), ('fe80::2', '2001:db8::1'), ('192.0.2.2', '192.0.2.1')]:
                with self.subTest(proto=proto, dport=dport, src=src, dst=dst):
                    self.assertEqual('DROP', input_chain_verdict(
                        rules, Packet(src, dst, 'Vrfsvc', proto=proto, dport=dport)))
        self.assertEqual('DROP', input_chain_verdict(rules, Packet('fe80::3', 'fe80::1', 'Vrfsvc')))
        self.assertEqual('DROP', input_chain_verdict(
            rules, Packet('fe80::2', 'fe80::1', 'Vrfsvc', proto='udp', dport=3785)))

    @parameterized.expand([
        ("VLAN in a named VRF", "Vrfsvc|Vlan3122", ("Vlan3122", "Vrfsvc")),
        ("VLAN in the default VRF", "default|Vlan3122", ("Vlan3122",)),
        ("bare subinterface", "Eth0.20", ("Eth0.20",)),
        ("numbered peer in a named VRF", "Vrfsvc|2001:db8::2", ()),
        ("management interface", "Vrfsvc|Ethernet0", ()),
        ("invalid interface", "Vrfsvc|Vlan3122+", ()),
    ])
    @patchfs
    def test_unnumbered_bgp_and_bfd_ingress(self, _name, peer_key, permitted_ingress, fs):
        config = dict(_CONFIG_COMMON)
        config.update({
            "BGP_NEIGHBOR": {peer_key: {"asn": "65001"}},
            "VRF": {"Vrfsvc": {}, "Vrfother": {}},
            "VLAN_INTERFACE": {"Vlan3122|fe80::1/64": {}},
            "MGMT_INTERFACE": {"Ethernet0|192.0.2.100/24": {}},
            # A control-plane ACL makes unmatched packets fall through to DROP.
            "ACL_TABLE": {"SSH_ACL": {"stage": "INGRESS", "type": "CTRLPLANE", "services": ["SSH"]}},
            "ACL_RULE": {"SSH_ACL|ALLOW": {
                "PACKET_ACTION": "ACCEPT", "PRIORITY": "10", "SRC_IPV6": "2001:db8:1::/64",
            }},
        })
        rules = self._generate(config, fs)
        for proto, dport in [('tcp', 179), ('udp', 3784), ('udp', 4784)]:
            for ingress in ('Vlan3122', 'Eth0.20', 'Vrfsvc', 'Vrfother', 'mgmt', 'Ethernet0'):
                expected = 'ACCEPT' if ingress in permitted_ingress else 'DROP'
                with self.subTest(proto=proto, dport=dport, ingress=ingress):
                    self.assertEqual(expected, input_chain_verdict(
                        rules, Packet('fe80::2', 'fe80::1', ingress, proto=proto, dport=dport)))
            for source, dest in [('2001:db8::3', 'fe80::1'), ('fe80::2', '2001:db8::1'),
                                 ('192.0.2.2', '192.0.2.1')]:
                with self.subTest(proto=proto, dport=dport, source=source, dest=dest):
                    self.assertEqual('DROP', input_chain_verdict(
                        rules, Packet(source, dest, 'Vrfsvc', proto=proto, dport=dport)))

    @patchfs
    def test_explicit_bgp_accept_on_eth0_is_dropped_at_final_disposition(self, fs):
        """An explicit BGP ACCEPT with IN_PORTS eth0 must not bypass the deny."""
        config = dict(_V4_CONFIG)
        config["ACL_TABLE"] = {
            "BGP_ACL": {"stage": "INGRESS", "type": "CTRLPLANE", "services": ["BGP"]},
        }
        config["ACL_RULE"] = {
            "BGP_ACL|ALLOW_MGMT": {
                "PACKET_ACTION": "ACCEPT",
                "PRIORITY": "9998",
                "SRC_IP": "203.0.113.0/24",
                "IN_PORTS": "eth0",
            },
        }
        rules = self._generate(config, fs)
        self.assertEqual(
            [r for r in rules if _bgp_input_rule_indexes(
                [r], 'iptables', 'ACCEPT', source='203.0.113.0/24', ingress='eth0')],
            [],
            "explicit BGP ACCEPT on eth0 was emitted: {}".format(rules))
        self.assertEqual('DROP', input_chain_verdict(
            rules, Packet('203.0.113.5', '10.0.0.1', 'eth0')))

    @patchfs
    def test_explicit_bgp_drop_with_front_panel_in_ports_still_drops(self, fs):
        """An explicit DROP with IN_PORTS on a front-panel port remains effective."""
        config = dict(_V4_CONFIG)
        config["ACL_TABLE"] = {
            "BGP_ACL": {"stage": "INGRESS", "type": "CTRLPLANE", "services": ["BGP"]},
        }
        config["ACL_RULE"] = {
            "BGP_ACL|DROP_PEER": {
                "PACKET_ACTION": "DROP",
                "PRIORITY": "10",
                "SRC_IP": "10.0.0.2/32",
                "IN_PORTS": "Ethernet0",
            },
        }
        rules = self._generate(config, fs)
        drops = [r for r in rules
                 if _bgp_input_rule_indexes([r], 'iptables', 'DROP', source='10.0.0.2/32',
                                            ingress='Ethernet0')]
        self.assertTrue(drops, "explicit front-panel DROP was not emitted: {}".format(rules))
        self.assertEqual(drops[0].count('-i'), 1,
                         "explicit front-panel DROP has duplicate -i: {}".format(drops[0]))
        self.assertEqual('DROP', input_chain_verdict(
            rules, Packet('10.0.0.2', '10.0.0.1', 'Ethernet0')))

    @parameterized.expand(NO_EXPLICIT_ACL_VECTORS)
    @patchfs
    def test_approved_peer_is_accepted_unconfigured_peer_and_mgmt_are_dropped(self, _name, config_db, fs):
        rules = self._generate(config_db, fs)
        is_v4 = "BGP_NEIGHBOR" in config_db and "10.0.0.2" in config_db["BGP_NEIGHBOR"]
        if is_v4:
            binary, peer, local, mgmt, unapproved = (
                'iptables', '10.0.0.2', '10.0.0.1', '172.18.0.100', '10.99.0.1')
        else:
            binary, peer, local, mgmt, unapproved = (
                'ip6tables', 'fc00::2', 'fc00::1', '2001:db8:200::200', 'fc00:99::1')

        self.assertEqual('ACCEPT', input_chain_verdict(rules, Packet(peer, local, 'Ethernet0')))
        self.assertEqual('DROP', input_chain_verdict(rules, Packet(unapproved, local, 'Ethernet0')),
                         "unconfigured peer must hit the terminal TCP/179 DROP")
        self.assertEqual('DROP', input_chain_verdict(rules, Packet(peer, local, 'eth0')),
                         "an approved peer must not be accepted on eth0")
        self.assertEqual('DROP', input_chain_verdict(rules, Packet(peer, local, 'mgmt')),
                         "an approved peer must not be accepted on the mgmt VRF device")
        self.assertEqual('DROP', input_chain_verdict(rules, Packet(peer, mgmt, 'Ethernet0')),
                         "TCP/179 to a management address must be dropped")

        permit_indexes = _bgp_input_rule_indexes(rules, binary, 'ACCEPT', source=peer)
        mgmt_eth0_deny = _bgp_input_rule_indexes(rules, binary, 'DROP', ingress='eth0')
        mgmt_vrf_deny = _bgp_input_rule_indexes(rules, binary, 'DROP', ingress='mgmt')
        mgmt_addr_deny = _bgp_input_rule_indexes(rules, binary, 'DROP', source=None)
        terminal_drop = [i for i in _bgp_input_rule_indexes(rules, binary, 'DROP')
                         if '-s' not in rules[i] and '-d' not in rules[i] and '-i' not in rules[i]]
        self.assertTrue(permit_indexes, "no automatic TCP/179 permit for {}".format(peer))
        self.assertTrue(mgmt_eth0_deny, "no BGP eth0 management-port deny")
        self.assertTrue(mgmt_vrf_deny, "no BGP mgmt VRF management-port deny")
        self.assertTrue(terminal_drop, "no terminal TCP/179 DROP")
        self.assertLess(max(mgmt_eth0_deny), min(permit_indexes),
                        "eth0 management deny must precede all BGP permits")
        self.assertLess(max(mgmt_vrf_deny), min(permit_indexes),
                        "mgmt VRF deny must precede all BGP permits")
        self.assertLess(max(permit_indexes), min(terminal_drop),
                        "terminal TCP/179 DROP must follow all approved BGP permits")
        self.assertTrue(
            any('-d' in rules[i] and mgmt in rules[i] for i in mgmt_addr_deny),
            "no BGP management-address deny for {} in: {}".format(mgmt, rules))

    @parameterized.expand([
        ["IPv6 mgmt VRF enabled, BGP_PEER_RANGE covers mgmt /64", True, True],
        ["IPv6 mgmt VRF disabled, BGP_PEER_RANGE covers mgmt /64", True, False],
        ["IPv4 mgmt VRF enabled, BGP_PEER_RANGE covers mgmt /24", False, True],
        ["IPv4 mgmt VRF disabled, BGP_PEER_RANGE covers mgmt /24", False, False],
    ])
    @patchfs
    def test_bgp_peer_range_covering_mgmt_subnet_still_drops_eth0_and_mgmt(
            self, _name, is_v6, mgmt_vrf_enabled, fs):
        """A BGP_PEER_RANGE covering the mgmt subnet must never accept on mgmt or eth0."""
        if is_v6:
            peer_range = "2001:db8:200::/64"
            src = "2001:db8:200::44"
            mgmt_dst = "2001:db8:200::200"
            front_dst = "fc00::1"
            config = dict(_V6_CONFIG)
        else:
            peer_range = "172.18.0.0/24"
            src = "172.18.0.44"
            mgmt_dst = "172.18.0.100"
            front_dst = "10.0.0.1"
            config = dict(_V4_CONFIG)

        config["BGP_PEER_RANGE"] = {
            "MGMT_OVERLAP": {"name": "MGMT_OVERLAP", "ip_range": [peer_range]},
        }
        if mgmt_vrf_enabled:
            config["MGMT_VRF_CONFIG"] = {"vrf_global": {"mgmtVrfEnabled": "true"}}
        else:
            config["MGMT_VRF_CONFIG"] = {"vrf_global": {"mgmtVrfEnabled": "false"}}

        rules = self._generate(config, fs)

        # Both mgmt (VRF master seen by INPUT when enslaved) and eth0 must DROP,
        # regardless of whether MGMT_VRF_CONFIG is enabled or disabled.
        self.assertEqual('DROP', input_chain_verdict(rules, Packet(src, mgmt_dst, 'mgmt')))
        self.assertEqual('DROP', input_chain_verdict(rules, Packet(src, front_dst, 'mgmt')))
        self.assertEqual('DROP', input_chain_verdict(rules, Packet(src, mgmt_dst, 'eth0')))
        self.assertEqual('DROP', input_chain_verdict(rules, Packet(src, front_dst, 'eth0')))
        # Even on a front-panel port, TCP/179 destined to a management IP must DROP.
        self.assertEqual('DROP', input_chain_verdict(rules, Packet(src, mgmt_dst, 'Ethernet0')))
        # Legitimate front-panel traffic to a non-management IP in the range still passes.
        self.assertEqual('ACCEPT', input_chain_verdict(rules, Packet(src, front_dst, 'Ethernet0')))

    @parameterized.expand([
        ["IPv4 BGP ACL DROP blocks inbound and switch-initiated outbound sessions", False],
        ["IPv6 BGP ACL DROP blocks inbound and switch-initiated outbound sessions", True],
    ])
    @patchfs
    def test_bgp_acl_drop_blocks_established_and_outbound_sessions_only(self, _name, is_v6, fs):
        """A BGP ACL DROP must beat conntrack ESTABLISHED for both dport 179 and sport 179."""
        if is_v6:
            config = dict(_V6_CONFIG)
            config["BGP_NEIGHBOR"] = {
                "fc00::2": {"name": "culled", "asn": "65001", "local_addr": "fc00::1"},
                "fc00::3": {"name": "healthy", "asn": "65002", "local_addr": "fc00::1"},
            }
            peer, other_peer, local = "fc00::2", "fc00::3", "fc00::1"
            src_key, src_val = "SRC_IPV6", "fc00::2/128"
        else:
            config = dict(_V4_CONFIG)
            config["BGP_NEIGHBOR"] = {
                "10.0.0.2": {"name": "culled", "asn": "65001", "local_addr": "10.0.0.1"},
                "10.0.0.3": {"name": "healthy", "asn": "65002", "local_addr": "10.0.0.1"},
            }
            peer, other_peer, local = "10.0.0.2", "10.0.0.3", "10.0.0.1"
            src_key, src_val = "SRC_IP", "10.0.0.2/32"

        # Without the BGP ACL DROP, switch-initiated outbound BGP replies are accepted.
        rules_no_drop = self._generate(config, fs)
        self.assertEqual('ACCEPT', input_chain_verdict(
            rules_no_drop, Packet(peer, local, 'Ethernet0', sport=179, dport=49152, ctstate='ESTABLISHED')))

        config["ACL_TABLE"] = {
            "BGP_ACL": {"stage": "INGRESS", "type": "CTRLPLANE", "services": ["BGP"]},
        }
        config["ACL_RULE"] = {
            "BGP_ACL|DROP_PEER": {
                "PACKET_ACTION": "DROP",
                "PRIORITY": "10",
                src_key: src_val,
            },
        }
        rules = self._generate(config, fs)

        # Peer-initiated inbound SYN (NEW) and already-established inbound traffic: DROP.
        self.assertEqual('DROP', input_chain_verdict(
            rules, Packet(peer, local, 'Ethernet0', sport=54321, dport=179, ctstate='NEW')))
        self.assertEqual('DROP', input_chain_verdict(
            rules, Packet(peer, local, 'Ethernet0', sport=54321, dport=179, ctstate='ESTABLISHED')))
        # Switch-initiated outbound session reply from peer:179 (ESTABLISHED): DROP.
        self.assertEqual('DROP', input_chain_verdict(
            rules, Packet(peer, local, 'Ethernet0', sport=179, dport=49152, ctstate='ESTABLISHED')))

        # Conntrack ESTABLISHED accept still holds for non-BGP traffic from the same peer.
        self.assertEqual('ACCEPT', input_chain_verdict(
            rules, Packet(peer, local, 'Ethernet0', sport=22, dport=49152, ctstate='ESTABLISHED')))
        # Unculled BGP peers still work in both directions.
        self.assertEqual('ACCEPT', input_chain_verdict(
            rules, Packet(other_peer, local, 'Ethernet0', sport=54321, dport=179, ctstate='NEW')))
        self.assertEqual('ACCEPT', input_chain_verdict(
            rules, Packet(other_peer, local, 'Ethernet0', sport=179, dport=49152, ctstate='ESTABLISHED')))

    @patchfs
    def test_bgp_acl_higher_priority_accept_beats_lower_priority_drop_both_directions(self, fs):
        """Intra-table priority is preserved when ACCEPT precedes DROP in a BGP ACL."""
        config = dict(_V4_CONFIG)
        config["ACL_TABLE"] = {
            "BGP_ACL": {"stage": "INGRESS", "type": "CTRLPLANE", "services": ["BGP"]},
        }
        config["ACL_RULE"] = {
            "BGP_ACL|ALLOW_ONE": {
                "PACKET_ACTION": "ACCEPT",
                "PRIORITY": "9998",
                "SRC_IP": "10.0.0.2/32",
            },
            "BGP_ACL|DROP_SUBNET": {
                "PACKET_ACTION": "DROP",
                "PRIORITY": "9990",
                "SRC_IP": "10.0.0.0/24",
            },
        }
        rules = self._generate(config, fs)

        # Higher-priority ACCEPT peer works in both directions, but unsolicited NEW from sport 179 does not.
        self.assertEqual('ACCEPT', input_chain_verdict(
            rules, Packet('10.0.0.2', '10.0.0.1', 'Ethernet0', sport=54321, dport=179, ctstate='NEW')))
        self.assertEqual('ACCEPT', input_chain_verdict(
            rules, Packet('10.0.0.2', '10.0.0.1', 'Ethernet0', sport=179, dport=49152, ctstate='ESTABLISHED')))
        self.assertEqual('DROP', input_chain_verdict(
            rules, Packet('10.0.0.2', '10.0.0.1', 'Ethernet0', sport=179, dport=49152, ctstate='NEW')))
        # Even the higher-priority ACCEPT must never open eth0 or mgmt.
        self.assertEqual('DROP', input_chain_verdict(
            rules, Packet('10.0.0.2', '10.0.0.1', 'mgmt', sport=54321, dport=179, ctstate='NEW')))
        self.assertEqual('DROP', input_chain_verdict(
            rules, Packet('10.0.0.2', '10.0.0.1', 'eth0', sport=54321, dport=179, ctstate='NEW')))
        # Other peers in the dropped subnet stay down in both directions.
        self.assertEqual('DROP', input_chain_verdict(
            rules, Packet('10.0.0.3', '10.0.0.1', 'Ethernet0', sport=54321, dport=179, ctstate='NEW')))
        self.assertEqual('DROP', input_chain_verdict(
            rules, Packet('10.0.0.3', '10.0.0.1', 'Ethernet0', sport=179, dport=49152, ctstate='ESTABLISHED')))
