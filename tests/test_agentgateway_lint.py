import json
import os
import unittest

from agentgateway_lint import loader, report
from agentgateway_lint.cli import main
from agentgateway_lint.finding import ERROR, WARNING
from agentgateway_lint.rules import lint

SAMPLES = os.path.join(os.path.dirname(__file__), "..", "samples")


def rules_in(result):
    return {f.rule for f in result.findings}


class LoaderTests(unittest.TestCase):
    def test_json_roundtrip(self):
        data = loader.loads('{"binds": [{"port": 3000}]}')
        self.assertEqual(data["binds"][0]["port"], 3000)

    def test_block_yaml_mapping_and_sequence(self):
        text = "\n".join(
            [
                "config:",
                "  logging:",
                "    format: json",
                "binds:",
                "  - port: 3000",
                "    listeners:",
                "      - protocol: HTTP",
            ]
        )
        data = loader.loads(text)
        self.assertEqual(data["config"]["logging"]["format"], "json")
        self.assertEqual(data["binds"][0]["port"], 3000)
        self.assertEqual(data["binds"][0]["listeners"][0]["protocol"], "HTTP")

    def test_comments_and_quotes(self):
        text = 'adminAddr: "0.0.0.0:9901"  # exposed\nname: hi'
        data = loader.loads(text)
        self.assertEqual(data["adminAddr"], "0.0.0.0:9901")
        self.assertEqual(data["name"], "hi")

    def test_scalar_types(self):
        text = "a: 3\nb: 1.5\nc: true\nd: false\ne: null\nf: text"
        data = loader.loads(text)
        self.assertEqual(data["a"], 3)
        self.assertEqual(data["b"], 1.5)
        self.assertIs(data["c"], True)
        self.assertIs(data["d"], False)
        self.assertIsNone(data["e"])
        self.assertEqual(data["f"], "text")

    def test_empty(self):
        self.assertIsNone(loader.loads("\n# just a comment\n"))

    def test_bad_json_raises(self):
        with self.assertRaises(loader.ConfigError):
            loader.loads('{"binds": ')


class StructureRuleTests(unittest.TestCase):
    def test_empty_config_is_error(self):
        result = lint(None)
        self.assertIn("structure/empty", rules_in(result))
        self.assertEqual(result.grade(), "F")

    def test_no_entrypoints(self):
        result = lint({"config": {}})
        self.assertIn("structure/no-entrypoints", rules_in(result))

    def test_invalid_port(self):
        result = lint({"binds": [{"port": 70000, "listeners": [{"routes": []}]}]})
        self.assertIn("structure/bind-port", rules_in(result))

    def test_duplicate_port(self):
        cfg = {
            "binds": [
                {"port": 3000, "listeners": [{"routes": [{"backends": [{"host": "a:1"}]}]}]},
                {"port": 3000, "listeners": [{"routes": [{"backends": [{"host": "b:1"}]}]}]},
            ]
        }
        result = lint(cfg)
        self.assertIn("structure/duplicate-port", rules_in(result))

    def test_route_without_backend(self):
        cfg = {"binds": [{"port": 3000, "listeners": [{"routes": [{"name": "x"}]}]}]}
        result = lint(cfg)
        self.assertIn("structure/route-no-backend", rules_in(result))

    def test_direct_response_route_ok(self):
        cfg = {
            "binds": [
                {
                    "port": 3000,
                    "listeners": [
                        {"routes": [{"name": "h", "policies": {"directResponse": {"status": 200}}}]}
                    ],
                }
            ]
        }
        result = lint(cfg)
        self.assertNotIn("structure/route-no-backend", rules_in(result))

    def test_tcp_uses_tcp_routes(self):
        cfg = {"binds": [{"port": 3000, "listeners": [{"protocol": "TCP", "routes": [{"name": "x", "backends": [{"host": "a:1"}]}]}]}]}
        result = lint(cfg)
        self.assertIn("structure/route-kind", rules_in(result))


class SecurityRuleTests(unittest.TestCase):
    def _ai_route(self, policies=None):
        route = {"name": "chat", "backends": [{"ai": {"groups": []}}]}
        if policies:
            route["policies"] = policies
        return {"binds": [{"port": 3000, "listeners": [{"protocol": "HTTPS", "routes": [route]}]}]}

    def test_unauthenticated_llm(self):
        result = lint(self._ai_route())
        self.assertIn("security/unauthenticated-surface", rules_in(result))

    def test_authenticated_llm_ok(self):
        result = lint(self._ai_route({"jwtAuth": {}, "rateLimit": {}}))
        self.assertNotIn("security/unauthenticated-surface", rules_in(result))

    def test_no_rate_limit_on_llm(self):
        result = lint(self._ai_route({"jwtAuth": {}}))
        self.assertIn("security/no-rate-limit", rules_in(result))

    def test_cors_wildcard_with_credentials_is_error(self):
        result = lint(
            self._ai_route(
                {"jwtAuth": {}, "rateLimit": {}, "cors": {"allowOrigins": ["*"], "allowCredentials": True}}
            )
        )
        self.assertIn("security/cors-wildcard-credentials", rules_in(result))

    def test_cors_wildcard_only_is_warning(self):
        result = lint(self._ai_route({"jwtAuth": {}, "rateLimit": {}, "cors": {"allowOrigins": ["*"]}}))
        self.assertIn("security/cors-wildcard", rules_in(result))

    def test_hardcoded_secret(self):
        result = lint(self._ai_route({"jwtAuth": {}, "rateLimit": {}, "extra": {"backendAuth": {"key": "sk-abc123"}}}))
        self.assertIn("security/hardcoded-secret", rules_in(result))

    def test_env_ref_secret_ok(self):
        result = lint(self._ai_route({"jwtAuth": {}, "rateLimit": {}, "extra": {"backendAuth": {"key": "$OPENAI_API_KEY"}}}))
        self.assertNotIn("security/hardcoded-secret", rules_in(result))

    def test_admin_exposed(self):
        result = lint({"config": {"adminAddr": "0.0.0.0:9901"}, "binds": [{"port": 3000, "listeners": [{"routes": [{"name": "x", "backends": [{"host": "a:1"}]}]}]}]})
        self.assertIn("security/admin-exposed", rules_in(result))


class ReportTests(unittest.TestCase):
    def test_json_shape(self):
        result = lint({"binds": []})
        payload = json.loads(report.as_json(result, "x"))
        self.assertIn("grade", payload)
        self.assertIn("findings", payload)

    def test_badge_color(self):
        result = lint(loader.load(os.path.join(SAMPLES, "clean.yaml")))
        badge = json.loads(report.badge_json(result))
        self.assertEqual(badge["label"], "agentgateway-lint")

    def test_markdown_has_table(self):
        result = lint(loader.load(os.path.join(SAMPLES, "risky.yaml")))
        md = report.markdown(result, "risky")
        self.assertIn("| Severity |", md)


class SampleGradeTests(unittest.TestCase):
    def test_clean_yaml_is_high_grade(self):
        result = lint(loader.load(os.path.join(SAMPLES, "clean.yaml")))
        self.assertIn(result.grade(), {"A", "B"})
        self.assertEqual(result.counts()[ERROR], 0)

    def test_clean_json_is_high_grade(self):
        result = lint(loader.load(os.path.join(SAMPLES, "clean.json")))
        self.assertEqual(result.counts()[ERROR], 0)

    def test_risky_yaml_flags_errors(self):
        result = lint(loader.load(os.path.join(SAMPLES, "risky.yaml")))
        self.assertGreater(result.counts()[ERROR], 0)
        found = rules_in(result)
        self.assertIn("security/cors-wildcard-credentials", found)
        self.assertIn("security/hardcoded-secret", found)
        self.assertIn("structure/duplicate-port", found)


class CliTests(unittest.TestCase):
    def test_clean_exit_zero(self):
        self.assertEqual(main([os.path.join(SAMPLES, "clean.yaml")]), 0)

    def test_risky_exit_nonzero(self):
        self.assertEqual(main([os.path.join(SAMPLES, "risky.yaml")]), 1)

    def test_min_grade_gate(self):
        self.assertEqual(main([os.path.join(SAMPLES, "risky.yaml"), "--min-grade", "A"]), 1)

    def test_missing_file(self):
        self.assertEqual(main([os.path.join(SAMPLES, "nope.yaml")]), 2)

    def test_json_format_runs(self):
        self.assertIn(main([os.path.join(SAMPLES, "clean.json"), "--format", "json"]), (0, 1))


if __name__ == "__main__":
    unittest.main()
