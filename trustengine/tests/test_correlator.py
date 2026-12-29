"""Correlator on hand-written sequences.

In the archived runs every Modbus record belongs to exactly one identity, so
the unknown, ambiguous and offline cases are only covered here.
"""

import unittest

from trustengine.correlator import Correlator

NAMES = {"id-a": "gateway-a", "id-b": "gateway-b", "id-a2": "gateway-a"}
IP_A, IP_B, IP_CLONE = "10.19.1.21", "10.19.1.22", "10.19.1.66"


class CorrelatorTest(unittest.TestCase):
    def setUp(self):
        self.c = Correlator(NAMES)

    def test_ip_without_a_login_is_unknown(self):
        self.assertEqual(self.c.identities(IP_A), [])

    def test_gateway_back_online_without_a_login_keeps_its_ip(self):
        # Seen live: no access to the router, offline, access back, online.
        self.c.login("id-a", IP_A, "login-1")
        self.c.login("id-b", IP_B, "login-2")
        self.assertEqual(self.c.identities(IP_A), ["id-a"])
        self.c.offline("id-a")
        self.assertEqual(self.c.identities(IP_A), ["id-a"])
        self.c.online("id-a")
        self.assertEqual(self.c.identities(IP_A), ["id-a"])
        self.assertEqual(self.c.identities(IP_B), ["id-b"])

    def test_login_takes_the_ip_of_an_offline_identity(self):
        self.c.login("id-a", IP_A, "login-1")
        self.c.offline("id-a")
        self.c.login("id-b", IP_A, "login-2")
        self.assertEqual(self.c.identities(IP_A), ["id-b"])

    def test_login_does_not_take_the_ip_of_an_identity_back_online(self):
        self.c.login("id-a", IP_A, "login-1")
        self.c.offline("id-a")
        self.c.online("id-a")
        self.c.login("id-b", IP_A, "login-2")
        self.assertEqual(self.c.identities(IP_A), ["id-a", "id-b"])

    def test_offline_survives_a_restart(self):
        self.c.login("id-a", IP_A, "login-1")
        self.c.offline("id-a")
        restarted = Correlator(NAMES)
        restarted.from_state(self.c.to_state())
        restarted.login("id-b", IP_A, "login-2")
        self.assertEqual(restarted.identities(IP_A), ["id-b"])

    def test_two_identities_behind_one_ip(self):
        self.c.login("id-a", IP_A, "login-1")
        self.c.login("id-b", IP_A, "login-2")
        self.assertEqual(self.c.identities(IP_A), ["id-a", "id-b"])

    def test_clone_holds_a_second_ip(self):
        self.c.login("id-a", IP_A, "login-1")
        self.c.login("id-a", IP_CLONE, "login-2")
        self.assertEqual(self.c.identities(IP_A), ["id-a"])
        self.assertEqual(self.c.identities(IP_CLONE), ["id-a"])

    def test_same_gateway_under_a_new_id_replaces_the_old_one(self):
        self.c.login("id-a", IP_A, "login-1")
        self.c.login("id-a2", IP_A, "login-2")
        self.assertEqual(self.c.identities(IP_A), ["id-a2"])

    def test_identities_without_a_name_are_not_merged(self):
        self.c.login("id-x", IP_A, "login-1")
        self.c.login("id-y", IP_A, "login-2")
        self.assertEqual(self.c.identities(IP_A), ["id-x", "id-y"])

    def test_session_leads_to_the_ip_of_its_own_login(self):
        self.c.login("id-a", IP_A, "login-1")
        self.c.login("id-a", IP_CLONE, "login-2")
        self.c.service_session("session-1", "login-1")
        self.c.service_session("session-2", "login-2")
        self.assertEqual(self.c.session_ip("session-1"), IP_A)
        self.assertEqual(self.c.session_ip("session-2"), IP_CLONE)
        self.assertIsNone(self.c.session_ip("never-seen"))


if __name__ == "__main__":
    unittest.main()
