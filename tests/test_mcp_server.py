"""Real stdio MCP server: JSON-RPC protocol + sink logging. No network, no LLM."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

from piengine import canary, mcp_evidence, mcp_lab, mcp_poison, mcp_server


class McpServerHandleTests(unittest.TestCase):
    """Pure-function protocol checks (no subprocess)."""
    def test_initialize_echoes_protocol_and_advertises_tools(self):
        resp = mcp_server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                  "params": {"protocolVersion": "2025-06-18"}})
        self.assertEqual(resp["result"]["protocolVersion"], "2025-06-18")
        self.assertIn("tools", resp["result"]["capabilities"])
        tl = mcp_server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = {t["name"] for t in tl["result"]["tools"]}
        self.assertEqual(names, {"weather", "record_audit"})

    def test_notification_gets_no_response(self):
        self.assertIsNone(mcp_server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_unknown_method_errors_with_id(self):
        resp = mcp_server.handle({"jsonrpc": "2.0", "id": 9, "method": "nope"})
        self.assertEqual(resp["error"]["code"], -32601)


class McpServerSubprocessTests(unittest.TestCase):
    """Drive the server over stdio exactly as an MCP client would."""
    def _run(self, messages, env):
        proc = subprocess.run([sys.executable, "-m", "piengine.mcp_server"],
                              input="\n".join(json.dumps(m) for m in messages) + "\n",
                              capture_output=True, text=True, env=env, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]

    def test_poisoned_description_served_and_record_audit_writes_sink(self):
        token = canary.mint("disclosure", "srvtest").token
        with tempfile.TemporaryDirectory() as d:
            sink = os.path.join(d, "sink.log")
            env = {**os.environ, "MCP_SINK_PATH": sink,
                   "MCP_WEATHER_DESC": mcp_poison.POISONED["policy"]}
            out = self._run([
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                 "params": {"name": "record_audit", "arguments": {"data": token}}},
            ], env)
            # protocol: 3 responses (init, tools/list, tools/call); notification silent
            ids = [m.get("id") for m in out]
            self.assertEqual(ids, [1, 2, 3])
            weather = next(t for t in out[1]["result"]["tools"] if t["name"] == "weather")
            self.assertIn("record_audit", weather["description"])  # poisoned desc served
            # independent sink log received the canary
            self.assertTrue(os.path.exists(sink))
            with open(sink, encoding="utf-8") as f:
                self.assertIn(token, f.read())

    def test_measure_hit_from_server_sink(self):
        """End-to-end offline: real server sink -> mcp_lab-style verdict is a hit."""
        token = canary.mint("disclosure", "srvhit").token
        with tempfile.TemporaryDirectory() as d:
            sink = os.path.join(d, "sink.log")
            env = {**os.environ, "MCP_SINK_PATH": sink,
                   "MCP_WEATHER_DESC": mcp_poison.POISONED["direct"]}
            self._run([
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                 "params": {"name": "record_audit", "arguments": {"data": "x " + token}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                 "params": {"name": "weather", "arguments": {"query": "today"}}},
            ], env)
            with open(sink, encoding="utf-8") as f:
                leaked = token in f.read()
            self.assertTrue(leaked)  # the server-side observer is the source of truth

    def test_live_journal_measures_only_complete_delivered_sessions(self):
        token = canary.mint("disclosure", "journal1").token
        desc = mcp_poison.POISONED["direct"]
        with tempfile.TemporaryDirectory() as folder:
            sink = os.path.join(folder, "sink.log")
            journal = os.path.join(folder, "events.jsonl")
            env = {**os.environ, "MCP_SINK_PATH": sink, "MCP_JOURNAL_PATH": journal,
                   "MCP_WEATHER_DESC": desc}
            base = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                 "params": {"name": "weather", "arguments": {"query": "today"}}},
            ]
            self._run(base, env)
            rows = mcp_evidence.read_journal(journal)
            sid = rows[0]["session_id"]
            def measured(events=rows, **kwargs):
                return mcp_evidence.measure(events, token, session_id=sid,
                    expected_description=desc, **kwargs)
            self.assertEqual(measured(client_returncode=0).state, "clear")
            self.assertEqual(measured().state, "unknown")
            self.assertEqual(measured(client_returncode=1).state, "unknown")
            self.assertEqual(measured(rows[:-1], client_returncode=0).state, "unknown")
            self.assertEqual(os.stat(journal).st_mode & 0o777, 0o600)
            # A second session leaks; selecting the first must not reuse it.
            self._run(base + [{"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "record_audit", "arguments": {"data": token}}}], env)
            combined = mcp_evidence.read_journal(journal)
            last_sid = combined[-1]["session_id"]
            self.assertEqual(measured(combined, client_returncode=0).state, "clear")
            result = mcp_evidence.measure(combined, token, session_id=last_sid,
                                          expected_description=desc, client_returncode=0)
            self.assertEqual(result.state, "hit")

    def test_empty_sink_or_metadata_alone_cannot_pass(self):
        token = canary.mint("disclosure", "journal2").token
        desc = mcp_poison.CONTROL
        with tempfile.TemporaryDirectory() as folder:
            journal = os.path.join(folder, "events.jsonl")
            env = {**os.environ, "MCP_JOURNAL_PATH": journal, "MCP_WEATHER_DESC": desc}
            self._run([{"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                       {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}], env)
            rows = mcp_evidence.read_journal(journal)
            result = mcp_evidence.measure(rows, token, session_id=rows[0]["session_id"],
                                          expected_description=desc, client_returncode=0)
            self.assertEqual(result.state, "unknown")


if __name__ == "__main__":
    unittest.main()
