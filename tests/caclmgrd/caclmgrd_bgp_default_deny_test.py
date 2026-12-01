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
    def __init__(self, src, dst, iif, proto='tcp', dport=179, ctstate='NEW'):
        self.src = ipaddress.ip_address(src)
        self.dst = ipaddress.ip_address(dst)
        self.iif = iif
        self.proto = proto
        self.dport = dport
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
        elif tok in ('--dports', '--sports'):
            hit = packet.dport is not None and any(
                int(p.partition(':')[0]) <= packet.dport <= int((p.partition(':')[2] or p.partition(':')[0]))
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
    for cmd in cmds:
        cmd = list(cmd)
        if cmd[:3] == NS_PREFIX or not cmd or cmd[0] != packet.tool:
            continue
        if cmd[1:3] == ['-P', 'INPUT']:
            policy = cmd[3]
            continue
        if cmd[1:3] != ['-A', 'INPUT']:
            continue
        matches, target = _rule_matches(cmd[3:], packet)
        if matches and target in ('ACCEPT', 'DROP', 'REJECT'):
            return target
    return policy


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
        manager.generate_block_ip2me_traffic_iptables_commands = mock.MagicMock(return_value=[])
        manager.get_chain_list = mock.MagicMock(return_value=["INPUT", "FORWARD", "OUTPUT"])
        manager.get_chassis_midplane_interface_ip = mock.MagicMock(return_value='')
        daemon = manager("caclmgrd")
        rules, _ = daemon.get_acl_rules_and_translate_to_iptables_commands('', MockConfigDb())
        return [list(r) for r in rules]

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
                         "an approved peer must not be accepted on the management port")
        self.assertEqual('DROP', input_chain_verdict(rules, Packet(peer, mgmt, 'Ethernet0')),
                         "TCP/179 to a management address must be dropped")

        permit_indexes = _bgp_input_rule_indexes(rules, binary, 'ACCEPT', source=peer)
        mgmt_port_deny = _bgp_input_rule_indexes(rules, binary, 'DROP', ingress='eth0')
        mgmt_addr_deny = _bgp_input_rule_indexes(rules, binary, 'DROP', source=None)
        terminal_drop = [i for i in _bgp_input_rule_indexes(rules, binary, 'DROP')
                         if '-s' not in rules[i] and '-d' not in rules[i] and '-i' not in rules[i]]
        self.assertTrue(permit_indexes, "no automatic TCP/179 permit for {}".format(peer))
        self.assertTrue(mgmt_port_deny, "no BGP management-port deny")
        self.assertTrue(terminal_drop, "no terminal TCP/179 DROP")
        self.assertLess(max(permit_indexes), min(mgmt_port_deny),
                        "management-port deny must follow all approved BGP permits")
        self.assertLess(max(permit_indexes), min(terminal_drop),
                        "terminal TCP/179 DROP must follow all approved BGP permits")
        self.assertTrue(
            any('-d' in rules[i] and mgmt in rules[i] for i in mgmt_addr_deny),
            "no BGP management-address deny for {} in: {}".format(mgmt, rules))
