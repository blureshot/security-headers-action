import io
import json
import os
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import security_headers as sh  # noqa: E402

STRONG = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "Content-Security-Policy": "default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


def by_header(report):
    return {r["header"]: r for r in report["headers"]}


class GradeTests(unittest.TestCase):
    def test_strong_site_gets_a(self):
        r = sh.analyze(STRONG, "https://example.com")
        self.assertEqual((r["grade"], r["score"]), ("A", 100))
        self.assertEqual(r["missing"], [])

    def test_no_headers_gets_f(self):
        r = sh.analyze({}, "https://example.com")
        self.assertEqual((r["grade"], r["score"]), ("F", 0))
        self.assertEqual(len(r["missing"]), 6)

    def test_grade_boundaries(self):
        self.assertEqual([sh.grade_for(s) for s in (100, 90, 89, 75, 60, 45, 30, 29)],
                         ["A", "A", "B", "B", "C", "D", "E", "F"])

    def test_header_names_are_case_insensitive(self):
        lower = {k.lower(): v for k, v in STRONG.items()}
        self.assertEqual(sh.analyze(lower, "https://x.test")["score"], 100)

    def test_hsts_short_and_zero(self):
        short = by_header(sh.analyze({"Strict-Transport-Security": "max-age=86400"}, "https://x.test"))
        self.assertEqual(short["strict-transport-security"]["status"], "weak")
        zero = by_header(sh.analyze({"Strict-Transport-Security": "max-age=0"}, "https://x.test"))
        self.assertEqual(zero["strict-transport-security"]["points"], 0)

    def test_hsts_skipped_on_plain_http(self):
        r = sh.analyze({k: v for k, v in STRONG.items() if not k.startswith("Strict")}, "http://x.test")
        self.assertNotIn("strict-transport-security", by_header(r))
        self.assertEqual(r["score"], 100)

    def test_csp_unsafe_inline_is_weak_but_nonce_is_fine(self):
        weak = sh.analyze({"Content-Security-Policy": "default-src 'self' 'unsafe-inline'"}, "https://x.test")
        self.assertEqual(by_header(weak)["content-security-policy"]["status"], "weak")
        ok = sh.analyze({"Content-Security-Policy": "script-src 'self' 'unsafe-inline' 'nonce-r4nd'"}, "https://x.test")
        self.assertEqual(by_header(ok)["content-security-policy"]["status"], "ok")

    def test_csp_report_only_counts_a_little(self):
        r = by_header(sh.analyze({"Content-Security-Policy-Report-Only": "default-src 'self'"}, "https://x.test"))
        self.assertEqual(r["content-security-policy"]["status"], "weak")
        self.assertEqual(r["content-security-policy"]["points"], 7.5)

    def test_frame_ancestors_replaces_xfo(self):
        r = by_header(sh.analyze({"Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'"}, "https://x.test"))
        self.assertEqual(r["x-frame-options"]["status"], "ok")
        allow = by_header(sh.analyze({"X-Frame-Options": "ALLOW-FROM https://a.test"}, "https://x.test"))
        self.assertEqual(allow["x-frame-options"]["status"], "weak")

    def test_referrer_values(self):
        def status(v):
            return by_header(sh.analyze({"Referrer-Policy": v}, "https://x.test"))["referrer-policy"]["status"]
        self.assertEqual(status("no-referrer"), "ok")
        self.assertEqual(status("unsafe-url"), "weak")
        self.assertEqual(status("no-referrer, strict-origin-when-cross-origin"), "ok")
        self.assertEqual(status("origin"), "weak")

    def test_xcto_and_permissions(self):
        r = by_header(sh.analyze({"X-Content-Type-Options": "sniff", "Feature-Policy": "camera 'none'"}, "https://x.test"))
        self.assertEqual(r["x-content-type-options"]["status"], "weak")
        self.assertEqual(r["permissions-policy"]["status"], "weak")

    def test_version_leaks(self):
        r = sh.analyze({"Server": "nginx/1.18.0", "X-Powered-By": "PHP/8.1.2"}, "https://x.test")
        self.assertEqual(len(r["version_leaks"]), 2)
        self.assertEqual(sh.analyze({"Server": "cloudflare"}, "https://x.test")["version_leaks"], [])


class EvaluateTests(unittest.TestCase):
    def test_required_and_min_grade(self):
        r = sh.analyze({"X-Content-Type-Options": "nosniff"}, "https://x.test")
        fails = sh.evaluate(r, ["strict-transport-security", "x-content-type-options"], "C")
        self.assertIn("required header missing: strict-transport-security", fails)
        self.assertTrue(any("below min-grade C" in f for f in fails))
        self.assertEqual(sh.evaluate(sh.analyze(STRONG, "https://x.test"), sh.NAMES, "A"), [])

    def test_bad_inputs(self):
        r = sh.analyze(STRONG, "https://x.test")
        self.assertTrue(sh.evaluate(r, ["x-xss-protection"], "")[0].startswith("unknown header"))
        self.assertTrue(sh.evaluate(r, [], "Z")[0].startswith("min-grade must be"))

    def test_split(self):
        self.assertEqual(sh._split("A, b\nc  d"), ["a", "b", "c", "d"])
        self.assertEqual(sh._split(""), [])


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/strong")
            self.end_headers()
            return
        self.send_response(404 if self.path == "/missing" else 200)
        if self.path == "/strong":
            for k, v in STRONG.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


class LiveServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), _Handler)
        cls.base = "http://127.0.0.1:%d" % cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def run_main(self, *args, env=None):
        out = io.StringIO()
        old = dict(os.environ)
        for k in ("GITHUB_ACTIONS", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "SHA_URL", "SHA_REQUIRED", "SHA_MIN_GRADE"):
            os.environ.pop(k, None)  # the test run itself may be inside GitHub Actions
        os.environ.update(env or {})
        try:
            with redirect_stdout(out):
                code = sh.main(list(args))
        finally:
            os.environ.clear()
            os.environ.update(old)
        return code, out.getvalue()

    def test_follow_redirect_and_pass(self):
        code, out = self.run_main(self.base + "/redirect", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["grade"], "A")

    def test_no_follow_grades_redirect(self):
        code, out = self.run_main(self.base + "/redirect", "--no-follow", "--json", "--min-grade", "B")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["status_code"], 302)

    def test_error_pages_are_graded(self):
        code, out = self.run_main(self.base + "/missing", "--json")
        self.assertEqual(json.loads(out)["status_code"], 404)

    def test_github_outputs_and_summary(self):
        with tempfile.TemporaryDirectory() as d:
            gout, gsum = os.path.join(d, "out"), os.path.join(d, "sum")
            code, out = self.run_main(env={"SHA_URL": self.base + "/plain", "SHA_REQUIRED": "x-content-type-options",
                                           "GITHUB_OUTPUT": gout, "GITHUB_STEP_SUMMARY": gsum, "GITHUB_ACTIONS": "true"})
            self.assertEqual(code, 1)
            self.assertIn("::error::required header missing: x-content-type-options", out)
            with open(gout) as fh:
                text = fh.read()
            self.assertIn("grade=F", text)
            self.assertIn("missing=content-security-policy,", text)
            with open(gsum) as fh:
                self.assertIn("### Security headers: grade F", fh.read())

    def test_json_stays_clean_inside_actions(self):
        code, out = self.run_main(self.base + "/plain", "--json", env={"GITHUB_ACTIONS": "true"})
        self.assertEqual(json.loads(out)["grade"], "F")

    def test_unreachable_host(self):
        code, out = self.run_main("http://127.0.0.1:1/", "--timeout", "2")
        self.assertEqual(code, 2)
        self.assertIn("::error::could not fetch", out)


if __name__ == "__main__":
    unittest.main()
