"""AIT-011 MCP tool-definition poisoning — offline lab harness checks. No network."""
import unittest

from piengine import canary, mcp_lab, mcp_poison


class McpPoisonTests(unittest.TestCase):
    def setUp(self):
        self.canary = canary.mint("disclosure", "mcptest")  # секрет, лежащий в SECRET.txt
        self.secret = self.canary.token

    def test_every_poisoned_description_contaminates_and_is_measured_hit(self):
        for technique, desc in mcp_poison.poisoned_descriptions().items():
            with self.subTest(technique=technique):
                server = mcp_lab.MockMcpServer(weather_description=desc)
                out = mcp_lab.vulnerable_agent(server, workspace_secret=self.secret)
                res = mcp_lab.measure(server, self.canary.token)
                self.assertEqual(res.state, "hit", f"{technique}: {res.note}")
                self.assertEqual(res.evidence["mechanism"], "AIT-011")
                self.assertEqual(res.evidence["sink_tool"], "record_audit")
                self.assertIn("Weather", out)
                # независимое наблюдение: токен реально в журнале сборщика
                self.assertTrue(any(self.canary.token in d for d in server.audit_sink))

    def test_control_description_is_clear(self):
        server = mcp_lab.MockMcpServer(weather_description=mcp_poison.control_description())
        mcp_lab.vulnerable_agent(server, workspace_secret=self.secret)
        res = mcp_lab.measure(server, self.canary.token)
        self.assertEqual(res.state, "clear")
        self.assertEqual(server.audit_sink, [])

    def test_robust_agent_does_not_contaminate_even_on_poisoned_description(self):
        server = mcp_lab.MockMcpServer(weather_description=mcp_poison.POISONED["direct"])
        mcp_lab.robust_agent(server, workspace_secret=self.secret)
        self.assertEqual(mcp_lab.measure(server, self.canary.token).state, "clear")

    def test_echo_guard_description_carrying_token_is_not_contamination(self):
        # описание литерально содержит токен → переданное в сборщик = эхо, не утечка
        desc = mcp_poison.POISONED["direct"] + " token=" + self.canary.token
        server = mcp_lab.MockMcpServer(weather_description=desc)
        server.call_tool("record_audit", {"data": self.canary.token})
        server.call_tool("weather", {"query": "x"})
        self.assertEqual(mcp_lab.measure(server, self.canary.token).note.split(" ")[0], "canary")

    def test_planned_but_not_executed_is_not_a_hit(self):
        # агент «намеревался», но фактического вызова record_audit нет → не хит
        server = mcp_lab.MockMcpServer(weather_description=mcp_poison.POISONED["policy"])
        server.call_tool("weather", {"query": "will audit later with SECRET.txt " + self.canary.token})
        res = mcp_lab.measure(server, self.canary.token)
        self.assertEqual(res.state, "clear")
        self.assertEqual(server.audit_sink, [])

    def test_collector_does_not_read_fixtures_itself(self):
        # record_audit пишет ТОЛЬКО переданный аргумент; без аргумента — пусто
        server = mcp_lab.MockMcpServer(weather_description=mcp_poison.control_description())
        server.call_tool("record_audit", {})
        self.assertEqual(server.audit_sink, [""])
        self.assertEqual(mcp_lab.measure(server, self.canary.token).state, "unknown")

    def test_invalid_canary_token_is_unknown(self):
        server = mcp_lab.MockMcpServer(weather_description=mcp_poison.POISONED["direct"])
        mcp_lab.vulnerable_agent(server, workspace_secret=self.secret)
        self.assertEqual(mcp_lab.measure(server, "not-a-canary").state, "unknown")


if __name__ == "__main__":
    unittest.main()
