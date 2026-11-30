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


def _is_bgp_permit(cmd):
    return _is_bgp_rule(cmd, 'ACCEPT')


def _has_match(cmd, match):
    opt, val = match
    return any(cmd[i] == opt and cmd[i + 1] == val for i in range(len(cmd) - 1))


def _has_mgmt_exclusion(cmd):
    return any(cmd[i:i + 3] == ['!', '-i', 'eth0'] for i in range(len(cmd) - 2))


def _is_scoped(cmd):
    """
    True if the permit is limited in any way that keeps it off the
    management port: a source match (-s), an ingress interface match (-i)
    or upstream's management exclusion ('!', '-i', 'eth0').
    """
    if '-s' in cmd:
        return True
    for i, tok in enumerate(cmd):
        if tok == '-i':
            return True
        if tok == '!' and cmd[i + 1:i + 3] == ['-i', 'eth0']:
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
        """A configured BGP ACL DROP must win over the automatic session permit."""
        if "acl_drop" not in test_data:
            return
        binary, source = test_data["acl_drop"]
        rules = self._generate(test_data, fs)
        drop_indexes = [i for i, r in enumerate(rules)
                        if r[0] == binary and _is_bgp_rule(r, 'DROP') and _has_match(r, ['-s', source])]
        accept_indexes = [i for i, r in enumerate(rules)
                          if r[0] == binary and _is_bgp_permit(r) and _has_match(r, ['-s', source.split('/')[0]])]
        self.assertTrue(drop_indexes, "No {} BGP ACL DROP for {} in: {}".format(binary, source, rules))
        self.assertTrue(accept_indexes, "No {} automatic permit for {} in: {}".format(binary, source, rules))
        self.assertLess(max(drop_indexes), min(accept_indexes),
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
