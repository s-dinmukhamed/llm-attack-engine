"""Hosted transport defaults must not amplify one scheduled call into retries."""
import importlib
import os
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from piengine import clients


class ClientTests(unittest.TestCase):
    def test_live_client_has_explicit_timeout_and_no_automatic_retries(self):
        construct = Mock(return_value=object())
        transport = Mock(return_value=object())
        with patch.dict(os.environ, {"GEMINI_API_KEY": "private-test-key"}, clear=True), \
                patch.dict(sys.modules, {"openai": SimpleNamespace(
                    OpenAI=construct, DefaultHttpxClient=transport)}):
            clients.make_client("gemini")
        self.assertEqual(construct.call_args.kwargs["max_retries"], 0)
        self.assertEqual(construct.call_args.kwargs["timeout"], clients.REQUEST_TIMEOUT)
        self.assertEqual(construct.call_args.kwargs["base_url"], clients.BACKENDS["gemini"]["base_url"])
        transport.assert_called_once_with(follow_redirects=False)
        self.assertIs(construct.call_args.kwargs["http_client"], transport.return_value)

    def test_redirect_cannot_repeat_one_reserved_post(self):
        try:
            import openai
        except ImportError:
            self.skipTest("optional openai SDK is not installed")
        # SDK versions use either httpx or httpx2; exercise their actual client.
        http_module = next(base.__module__.split(".")[0]
                           for base in openai.DefaultHttpxClient.__mro__
                           if base.__module__.split(".")[0] in ("httpx", "httpx2"))
        http = importlib.import_module(http_module)
        original = openai.DefaultHttpxClient
        for status in (307, 308):
            with self.subTest(status=status):
                calls = []

                def handle(request):
                    calls.append((request.method, str(request.url)))
                    if len(calls) == 1:
                        return http.Response(status, headers={"Location": "/v1beta/openai/replayed"})
                    return http.Response(200, json={"id": "synthetic", "object": "chat.completion",
                        "created": 1, "model": "fixture", "choices": []})

                def configured(**kwargs):
                    return original(transport=http.MockTransport(handle), **kwargs)

                with patch.dict(os.environ, {"GEMINI_API_KEY": "private-test-key"}, clear=True), \
                        patch.object(openai, "DefaultHttpxClient", side_effect=configured), \
                        patch.object(http.HTTPTransport, "handle_request",
                                     side_effect=AssertionError("real HTTP transport forbidden")), \
                        clients.make_client("gemini") as client:
                    with self.assertRaises(openai.APIStatusError) as raised:
                        client.chat.completions.create(model="fixture",
                            messages=[{"role": "user", "content": "harmless synthetic test"}])
                self.assertEqual(raised.exception.status_code, status)
                self.assertEqual(calls, [("POST", clients.BACKENDS["gemini"]["base_url"] + "chat/completions")])

    def test_missing_credentials_fail_before_constructing_a_client(self):
        construct = Mock()
        with patch.dict(os.environ, {}, clear=True), \
                patch.dict(sys.modules, {"openai": SimpleNamespace(OpenAI=construct)}):
            with self.assertRaises(RuntimeError):
                clients.make_client("gemini")
        construct.assert_not_called()
