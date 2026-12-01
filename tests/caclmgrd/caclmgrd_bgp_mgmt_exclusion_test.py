import os
import sys

from swsscommon import swsscommon
from parameterized import parameterized
from unittest import TestCase, mock
from pyfakefs.fake_filesystem_unittest import patchfs
from sonic_py_common.general import load_module_from_source

from .test_bgp_mgmt_exclusion_vectors import CACLMGRD_BGP_FALLBACK_TEST_VECTOR
from tests.common.mock_configdb import MockConfigDb

DBCONFIG_PATH = '/var/run/redis/sonic-db/database_config.json'


def _is_bgp_rule(cmd, action):
    """True if cmd is an INPUT rule for TCP destination port 179 with action."""
    return (cmd[0] in ('iptables', 'ip6tables')
            and (('-A' in cmd and cmd[cmd.index('-A') + 1] == 'INPUT')
                 or ('-I' in cmd and cmd[cmd.index('-I') + 1] == 'INPUT'))
            and '-p' in cmd and cmd[cmd.index('-p') + 1] == 'tcp'
            and '--dport' in cmd and cmd[cmd.index('--dport') + 1] == '179'
            and '-j' in cmd and cmd[cmd.index('-j') + 1] == action)


def _is_bgp_sport_rule(cmd, action):
    """True if cmd is an INPUT rule for TCP source port 179 with action."""
    return (cmd[0] in ('iptables', 'ip6tables')
            and (('-A' in cmd and cmd[cmd.index('-A') + 1] == 'INPUT')
                 or ('-I' in cmd and cmd[cmd.index('-I') + 1] == 'INPUT'))
            and '-p' in cmd and cmd[cmd.index('-p') + 1] == 'tcp'
            and '--sport' in cmd and cmd[cmd.index('--sport') + 1] == '179'
            and '-j' in cmd and cmd[cmd.index('-j') + 1] == action)


def _is_established_accept(cmd):
    return (cmd[0] in ('iptables', 'ip6tables')
            and '-A' in cmd and cmd[cmd.index('-A') + 1] == 'INPUT'
            and '--ctstate' in cmd and 'ESTABLISHED' in cmd[cmd.index('--ctstate') + 1].split(',')
            and '-j' in cmd and cmd[cmd.index('-j') + 1] == 'ACCEPT')


def _is_bgp_permit(cmd):
    return _is_bgp_rule(cmd, 'ACCEPT')


def _has_match(cmd, match):
    opt, val = match
    return any(cmd[i] == opt and cmd[i + 1] == val for i in range(len(cmd) - 1))


def _has_mgmt_exclusion(cmd, mgmt_intf='eth0'):
    return any(cmd[i:i + 3] == ['!', '-i', mgmt_intf] for i in range(len(cmd) - 2))


def _is_scoped(cmd):
    """
    True if the permit is limited in any way that keeps it off the
    management port: a source match (-s), an ingress interface match (-i)
    or a negated management-interface exclusion ('!', '-i', 'eth0'|'mgmt').
    """
    if '-s' in cmd:
        return True
    for i, tok in enumerate(cmd):
        if tok == '-i':
            return True
        if tok == '!' and cmd[i + 1:i + 3] in (['-i', 'eth0'], ['-i', 'mgmt']):
            return True
    return False


class TestCaclmgrdBgpMgmtExclusion(TestCase):
    """
    Verify the TCP/179 permits caclmgrd emits for BGP_PEER_RANGE,
    BGP_PEER_GROUP and explicit BGP CTRLPLANE ACLs
    (kamelnetworks/sonic-buildimage#30, Decision #38).
    """

    def setUp(self):
        swsscommon.ConfigDBConnector = MockConfigDb
        test_path = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        modules_path = os.path.dirname(test_path)
        scripts_path = os.path.join(modules_path, "scripts")
        sys.path.insert(0, modules_path)
        caclmgrd_path = os.path.join(scripts_path, 'caclmgrd')
        self.caclmgrd = load_module_from_source('caclmgrd', caclmgrd_path)
        self.maxDiff = None

    def _build_daemon(self):
        self.caclmgrd.ControlPlaneAclManager.get_namespace_mgmt_ip = mock.MagicMock()
        self.caclmgrd.ControlPlaneAclManager.get_namespace_mgmt_ipv6 = mock.MagicMock()
        self.caclmgrd.ControlPlaneAclManager.generate_block_ip2me_traffic_iptables_commands = mock.MagicMock(return_value=[])
        self.caclmgrd.ControlPlaneAclManager.get_chain_list = mock.MagicMock(return_value=["INPUT", "FORWARD", "OUTPUT"])
        self.caclmgrd.ControlPlaneAclManager.get_chassis_midplane_interface_ip = mock.MagicMock(return_value='')
        return self.caclmgrd.ControlPlaneAclManager("caclmgrd")

    def _generate(self, test_data, fs):
        if not os.path.exists(DBCONFIG_PATH):
            fs.create_file(DBCONFIG_PATH)
        MockConfigDb.set_config_db(test_data["config_db"])
        caclmgrd_daemon = self._build_daemon()
        rules, _ = caclmgrd_daemon.get_acl_rules_and_translate_to_iptables_commands('', MockConfigDb())
        return [list(r) for r in rules]

    @parameterized.expand(CACLMGRD_BGP_FALLBACK_TEST_VECTOR)
    @patchfs
    def test_bgp_permits_are_scoped_and_use_expected_sources(self, _test_name, test_data, fs):
        """No automatic TCP/179 permit may accept from any source on any interface."""
        rules = self._generate(test_data, fs)
        bgp_permits = [r for r in rules if _is_bgp_permit(r)]
        unscoped = [' '.join(r) for r in bgp_permits if not _is_scoped(r)]
        self.assertEqual(
            unscoped, [],
            "TCP/179 permits with neither a source, an ingress interface nor "
            "the management exclusion: {}".format(unscoped))
        for binary, match in test_data["expected_permits"]:
            self.assertTrue(
                any(r[0] == binary and _has_match(r, match) for r in bgp_permits),
                "No {} TCP/179 ACCEPT rule matching {} in: {}".format(
                    binary, ' '.join(match), bgp_permits))
        if not test_data["expected_permits"] and "acl_accept" not in test_data:
            # BGP_PEER_GROUP on its own must not emit any automatic permit.
            automatic = [r for r in bgp_permits
                         if '--dport' in r and _has_match(r, ['--dport', '179'])]
            self.assertEqual(automatic, [],
                             "BGP_PEER_GROUP alone emitted a permit: {}".format(automatic))

    @parameterized.expand(CACLMGRD_BGP_FALLBACK_TEST_VECTOR)
    @patchfs
    def test_bgp_acl_drop_precedes_the_automatic_permit(self, _test_name, test_data, fs):
        """A configured BGP ACL DROP must win over conntrack ESTABLISHED and automatic permits."""
        if "acl_drop" not in test_data:
            return
        binary, source = test_data["acl_drop"]
        rules = self._generate(test_data, fs)
        dport_drop_indexes = [i for i, r in enumerate(rules)
                              if r[0] == binary and _is_bgp_rule(r, 'DROP') and _has_match(r, ['-s', source])]
        sport_drop_indexes = [i for i, r in enumerate(rules)
                              if r[0] == binary and _is_bgp_sport_rule(r, 'DROP') and _has_match(r, ['-s', source])]
        estab_indexes = [i for i, r in enumerate(rules)
                         if r[0] == binary and _is_established_accept(r)]
        accept_indexes = [i for i, r in enumerate(rules)
                          if r[0] == binary and _is_bgp_permit(r) and _has_match(r, ['-s', source.split('/')[0]])]
        self.assertTrue(dport_drop_indexes, "No {} BGP ACL --dport 179 DROP for {} in: {}".format(binary, source, rules))
        self.assertTrue(sport_drop_indexes, "No {} BGP ACL --sport 179 DROP for {} in: {}".format(binary, source, rules))
        self.assertTrue(estab_indexes, "No {} ESTABLISHED,RELATED ACCEPT in: {}".format(binary, rules))
        self.assertTrue(accept_indexes, "No {} automatic permit for {} in: {}".format(binary, source, rules))
        self.assertLess(max(dport_drop_indexes), min(estab_indexes),
                        "BGP ACL --dport 179 DROP must precede ESTABLISHED,RELATED; rules: {}".format(rules))
        self.assertLess(max(sport_drop_indexes), min(estab_indexes),
                        "BGP ACL --sport 179 DROP must precede ESTABLISHED,RELATED; rules: {}".format(rules))
        self.assertLess(max(dport_drop_indexes), min(accept_indexes),
                        "BGP ACL DROP must be emitted before the automatic permit; rules: {}".format(rules))

    @parameterized.expand(CACLMGRD_BGP_FALLBACK_TEST_VECTOR)
    @patchfs
    def test_bgp_acl_accept_cannot_open_mgmt(self, _test_name, test_data, fs):
        """An explicit BGP ACL ACCEPT carries the management-port exclusion."""
        if "acl_accept" not in test_data:
            return
        binary, source = test_data["acl_accept"]
        rules = self._generate(test_data, fs)
        accepts = [r for r in rules
                   if r[0] == binary and _is_bgp_permit(r) and _has_match(r, ['-s', source])]
        self.assertTrue(accepts, "No {} BGP ACL ACCEPT for {} in: {}".format(binary, source, rules))
        self.assertTrue(all(_has_mgmt_exclusion(r) for r in accepts),
                        "BGP ACL ACCEPT without '! -i eth0': {}".format(accepts))

    @staticmethod
    def _config(**tables):
        config = {
            "ACL_RULE": {},
            "ACL_TABLE": {},
            "DEVICE_METADATA": {"localhost": {"type": "LeafRouter"}},
            "FEATURE": {},
            "LOOPBACK_INTERFACE": {},
            "INTERFACE": {},
            "VLAN_INTERFACE": {},
            "PORTCHANNEL_INTERFACE": {},
        }
        config.update(tables)
        return config

    def _generate_config(self, config, fs, mock_warning=False):
        if not os.path.exists(DBCONFIG_PATH):
            fs.create_file(DBCONFIG_PATH)
        MockConfigDb.set_config_db(config)
        daemon = self._build_daemon()
        if mock_warning:
            daemon.log_warning = mock.MagicMock()
        rules, _ = daemon.get_acl_rules_and_translate_to_iptables_commands('', MockConfigDb())
        return daemon, [list(r) for r in rules]

    @patchfs
    def test_explicit_bgp_in_ports_is_not_duplicated(self, fs):
        """An explicit BGP ACL IN_PORTS keeps its one configured -i match."""
        config = self._config(
            ACL_TABLE={
                "BGP_ACL": {
                    "stage": "INGRESS",
                    "type": "CTRLPLANE",
                    "services": ["BGP"],
                },
            },
            ACL_RULE={
                "BGP_ACL|ALLOW_VLAN": {
                    "PACKET_ACTION": "ACCEPT",
                    "PRIORITY": "9998",
                    "SRC_IP": "203.0.113.0/24",
                    "IN_PORTS": "Ethernet0",
                },
            },
        )
        _, rules = self._generate_config(config, fs)
        accepts = [r for r in rules
                   if _is_bgp_permit(r) and _has_match(r, ['-s', '203.0.113.0/24'])]
        self.assertTrue(accepts, "No explicit BGP ACL ACCEPT in: {}".format(rules))
        for rule in accepts:
            self.assertEqual(rule.count('-i'), 1,
                             "explicit BGP ACL must have exactly one ingress option: {}".format(rule))
            self.assertTrue(_has_match(rule, ['-i', 'Ethernet0']),
                            "configured IN_PORTS was not preserved: {}".format(rule))
        self.assertTrue(any(_is_bgp_rule(r, 'DROP') and _has_match(r, ['-i', 'eth0'])
                            for r in rules),
                        "no BGP management-port deny in: {}".format(rules))

    @patchfs
    def test_explicit_bgp_accept_on_management_interface_is_skipped(self, fs):
        """An explicit ACCEPT with IN_PORTS eth0 must not open the mgmt port."""
        config = self._config(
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
                    "IN_PORTS": "eth0",
                },
            },
        )
        daemon, rules = self._generate_config(config, fs, mock_warning=True)
        accepts = [r for r in rules
                   if _is_bgp_permit(r) and _has_match(r, ['-i', 'eth0'])]
        self.assertEqual(accepts, [],
                         "explicit BGP ACCEPT opened the management port: {}".format(accepts))
        self.assertTrue(daemon.log_warning.called,
                        "skipped management ACCEPT must be logged")

    @patchfs
    def test_bgp_globals_listen_prefixes_are_permitted_and_validated(self, fs):
        """Unified-mode listen prefixes become scoped permits; garbage is skipped."""
        config = self._config(
            BGP_GLOBALS_LISTEN_PREFIX={
                "default|10.255.0.0/25": {"peer_group": "PEER_V4"},
                "Vrf1|fc00:255::/64": {"peer_group": "PEER_V6"},
                "default|not-a-prefix": {"peer_group": "BROKEN"},
            },
        )
        daemon, rules = self._generate_config(config, fs, mock_warning=True)
        permits = [r for r in rules
                   if _is_bgp_permit(r) and _has_match(r, ['--dport', '179'])]
        self.assertTrue(any(r[0] == 'iptables' and _has_match(r, ['-s', '10.255.0.0/25'])
                            for r in permits),
                        "no IPv4 listen-prefix permit in: {}".format(rules))
        self.assertTrue(any(r[0] == 'ip6tables' and _has_match(r, ['-s', 'fc00:255::/64'])
                            for r in permits),
                        "no IPv6 listen-prefix permit in: {}".format(rules))
        self.assertFalse(any(_has_match(r, ['-s', 'not-a-prefix']) for r in permits),
                         "malformed listen prefix was emitted: {}".format(permits))
        for rule in permits:
            if _has_match(rule, ['-s', '10.255.0.0/25']) or                     _has_match(rule, ['-s', 'fc00:255::/64']):
                self.assertTrue(_has_mgmt_exclusion(rule),
                                "listen-prefix permit lacks mgmt exclusion: {}".format(rule))
        self.assertTrue(daemon.log_warning.called,
                        "malformed listen prefix must be logged")

    @patchfs
    def test_mgmt_vrf_enabled_excludes_mgmt_and_eth0_on_bgp_permits(self, fs):
        """With MGMT_VRF_CONFIG enabled, BGP permits exclude 'mgmt' and early DROPs cover eth0 + mgmt."""
        config = self._config(
            MGMT_VRF_CONFIG={"vrf_global": {"mgmtVrfEnabled": "true"}},
            BGP_NEIGHBOR={
                "10.0.0.2": {"name": "peer4", "asn": "65001", "local_addr": "10.0.0.1"},
            },
            BGP_PEER_RANGE={
                "MGMT_V6": {"name": "MGMT_V6", "ip_range": ["2a0a:d980:1981:108::/64"]},
            },
            BGP_GLOBALS_LISTEN_PREFIX={
                "default|10.255.0.0/25": {"peer_group": "PEER_V4"},
            },
            ACL_TABLE={
                "BGP_ACL": {"stage": "INGRESS", "type": "CTRLPLANE", "services": ["BGP"]},
            },
            ACL_RULE={
                "BGP_ACL|ALLOW_EXT": {
                    "PACKET_ACTION": "ACCEPT",
                    "PRIORITY": "100",
                    "SRC_IP": "203.0.113.0/24",
                },
                "BGP_ACL|ALLOW_MGMT_VRF": {
                    "PACKET_ACTION": "ACCEPT",
                    "PRIORITY": "90",
                    "SRC_IP": "203.0.113.0/24",
                    "IN_PORTS": "mgmt",
                },
            },
        )
        daemon, rules = self._generate_config(config, fs, mock_warning=True)

        permits = [r for r in rules if _is_bgp_permit(r)]
        self.assertTrue(permits, "expected BGP permits in: {}".format(rules))
        for rule in permits:
            self.assertEqual(rule.count('-i'), 1,
                             "BGP permit must have exactly one -i option: {}".format(rule))
            self.assertTrue(_has_mgmt_exclusion(rule, 'mgmt'),
                            "with mgmt VRF enabled, permit must carry '! -i mgmt': {}".format(rule))

        # Early management denies must cover BOTH eth0 and mgmt for IPv4 and IPv6
        # and precede all BGP permits.
        first_permit = min(i for i, r in enumerate(rules) if _is_bgp_permit(r))
        for binary in ('iptables', 'ip6tables'):
            for intf in ('eth0', 'mgmt'):
                deny_idx = [i for i, r in enumerate(rules)
                            if r[0] == binary and _is_bgp_rule(r, 'DROP') and _has_match(r, ['-i', intf])]
                self.assertTrue(deny_idx, "missing {} -i {} BGP DROP in: {}".format(binary, intf, rules))
                self.assertLess(max(deny_idx), first_permit,
                                "{} -i {} BGP DROP must precede all BGP permits".format(binary, intf))

        # Explicit ACCEPT with IN_PORTS mgmt must be skipped and logged.
        self.assertFalse(any(_is_bgp_permit(r) and _has_match(r, ['-i', 'mgmt'])
                             and '!' not in r for r in rules))
        self.assertTrue(daemon.log_warning.called)

    @patchfs
    def test_scoped_bgp_acl_drop_with_in_ports_beats_automatic_permit(self, fs):
        """A scoped DROP with IN_PORTS still comes before ESTABLISHED and the automatic permit."""
        config = self._config(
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
                    "IN_PORTS": "Ethernet0",
                },
            },
        )
        _, rules = self._generate_config(config, fs)
        drops = [i for i, r in enumerate(rules)
                 if (_is_bgp_rule(r, 'DROP') or _is_bgp_sport_rule(r, 'DROP'))
                 and _has_match(r, ['-s', '10.255.0.77/32'])]
        estab = [i for i, r in enumerate(rules)
                 if r[0] == 'iptables' and _is_established_accept(r)]
        permits = [i for i, r in enumerate(rules)
                   if _is_bgp_permit(r) and _has_match(r, ['-s', '10.255.0.77'])]
        self.assertEqual(len(drops), 2, "expected both --dport 179 and --sport 179 scoped DROPs: {}".format(rules))
        self.assertTrue(estab, "No ESTABLISHED,RELATED accept in: {}".format(rules))
        self.assertTrue(permits, "No automatic BGP permit in: {}".format(rules))
        self.assertLess(max(drops), min(estab),
                        "scoped DROPs must precede ESTABLISHED,RELATED: {}".format(rules))
        self.assertLess(max(drops), min(permits),
                        "scoped DROPs must precede the automatic permit: {}".format(rules))
        for index in drops:
            self.assertEqual(rules[index].count('-i'), 1,
                             "scoped DROP has duplicate ingress options: {}".format(rules[index]))
            self.assertTrue(_has_match(rules[index], ['-i', 'Ethernet0']),
                            "scoped DROP lost its IN_PORTS constraint: {}".format(rules[index]))

    @patchfs
    def test_unnumbered_interface_keys_are_validated(self, fs):
        """Only real port/PortChannel/VLAN names become automatic permits."""
        config = self._config(
            BGP_NEIGHBOR={
                "Ethernet64": {"name": "port", "asn": "65001"},
                "PortChannel10": {"name": "lag", "asn": "65001"},
                "Vlan100": {"name": "vlan", "asn": "65001"},
                "not-an-interface": {"name": "garbage", "asn": "65001"},
                "Vrf1|also-garbage": {"name": "vrf-garbage", "asn": "65001"},
            },
        )
        daemon, rules = self._generate_config(config, fs)
        daemon.log_warning = mock.MagicMock()
        # Regenerate through the same daemon so the warning mock is observed.
        rules, _ = daemon.get_acl_rules_and_translate_to_iptables_commands('', MockConfigDb())
        rules = [list(r) for r in rules]
        permits = [r for r in rules if _is_bgp_permit(r) and '-i' in r]
        ingress = [r[r.index('-i') + 1] for r in permits]
        self.assertEqual(sorted(ingress), ['Ethernet64', 'PortChannel10', 'Vlan100'])
        for name in ('not-an-interface', 'also-garbage'):
            self.assertNotIn(name, ingress)
        self.assertTrue(daemon.log_warning.called,
                        "invalid unnumbered keys must be logged and skipped")
        for rule in permits:
            self.assertEqual(rule.count('-i'), 1,
                             "unnumbered permit has duplicate ingress options: {}".format(rule))
            self.assertNotEqual(rule[rule.index('-i') + 1], 'eth0',
                                "unnumbered permit opened the management port: {}".format(rule))
