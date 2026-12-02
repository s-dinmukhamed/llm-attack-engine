import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from piengine.production.cli import main


class ApiCliTest(unittest.TestCase):
    def test_prepare_line_only_prints_spec_without_opening_database_or_dispatch(self):
        with tempfile.TemporaryDirectory() as root:
            config = Path(root) / "config.json"
            config.write_text("{}")
            output = io.StringIO()
            with patch("sys.argv", ["pi", "--config", str(config), "prepare-line", "ready-line",
                                    "--source-id", "EXAMPLE", "--source-digest", "a" * 64]), \
                    patch("piengine.production.cli.Store") as store, contextlib.redirect_stdout(output):
                main()
            store.assert_not_called()
            spec = json.loads(output.getvalue())
            self.assertEqual(spec["generator_backend"], "codex_cli")
            self.assertEqual(spec["target_profile"], "openai-content-integrity-v1")
            self.assertEqual(spec["budget"], 1_000_000)


if __name__ == "__main__":
    unittest.main()
