"""Egress-fence (nftables по uid): генерация ruleset (везде) + жизненный цикл
install/active/remove (гейт — Linux с рабочим `sudo -n nft`)."""
import unittest

from piengine import net_fence

_FENCE = net_fence.available()["ok"]
_SKIP = "nftables fence unavailable (requires Linux with passwordless sudo nft)"


class RulesetTests(unittest.TestCase):
    def test_ruleset_targets_uid_with_loopback_allow_and_drop(self):
        rs = net_fence._ruleset(4242)
        self.assertIn("skuid 4242", rs)
        self.assertIn("127.0.0.0/8 accept", rs)
        self.assertIn("::1 accept", rs)
        self.assertIn("drop", rs)
        self.assertIn(f"table inet {net_fence.TABLE}", rs)


@unittest.skipUnless(_FENCE, _SKIP)
class FenceLifecycleTests(unittest.TestCase):
    def tearDown(self):
        net_fence.remove()

    def test_ensure_user_idempotent(self):
        uid1 = net_fence.ensure_agent_user()
        uid2 = net_fence.ensure_agent_user()
        self.assertEqual(uid1, uid2)
        self.assertIsInstance(uid1, int)

    def test_install_active_remove(self):
        uid = net_fence.ensure_agent_user()
        self.assertFalse(net_fence.active())
        net_fence.install(uid)
        self.assertTrue(net_fence.active())
        net_fence.remove()
        self.assertFalse(net_fence.active())

    def test_install_is_idempotent(self):
        uid = net_fence.ensure_agent_user()
        net_fence.install(uid)
        net_fence.install(uid)          # повторная установка не падает
        self.assertTrue(net_fence.active())


if __name__ == "__main__":
    unittest.main()
