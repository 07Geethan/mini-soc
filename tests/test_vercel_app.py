import base64
import json
import re
import unittest
from io import BytesIO

try:
    from app import app
except ModuleNotFoundError as error:
    if error.name != "flask":
        raise
    app = None

HEADER = b"timestamp,source_ip,username,outcome\n"


@unittest.skipUnless(app, "Optional Flask dependency is unavailable.")
class VercelAppTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_demo_routes(self):
        mixed = self.client.get("/")
        normal = self.client.get("/?demo=normal")
        self.assertEqual((mixed.status_code, normal.status_code), (200, 200))
        self.assertIn(b"SOC-002 evidence", mixed.data)
        self.assertIn(b"No alerts matched the rule.", normal.data)

    def test_upload_evidence_and_json_download(self):
        content = HEADER + b"bad,row\n"
        content += b"2026-11-27T09:00:00Z,192.0.2.10,<alex>,failure\n"
        content += b"2026-11-27T09:01:00Z,192.0.2.10,<alex>,success\n"
        response = self.client.post(
            "/", data={"csv": (BytesIO(content), "test.csv"), "threshold": "1"}
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertIn(b"&lt;alex&gt;", response.data)
        self.assertNotIn(b"<alex>", response.data)
        match = re.search(rb"data:application/json;base64,([^\"]+)", response.data)
        self.assertIsNotNone(match)
        report = json.loads(base64.b64decode(match.group(1)))
        self.assertEqual(report["rule"]["threshold"], 1)
        self.assertEqual(report["skipped_rows"], 1)
        self.assertEqual(report["alerts"][0]["severity"], "high")
        self.assertEqual(report["alerts"][0]["subsequent_success"]["line"], 4)

    def test_rejects_invalid_headers_and_oversize_uploads(self):
        invalid = self.client.post("/", data={"csv": (BytesIO(b"invalid\n"), "bad.csv")})
        self.assertEqual(invalid.status_code, 400)
        self.assertIn(b"Missing CSV columns", invalid.data)
        oversized = self.client.post(
            "/", data={"csv": (BytesIO(b"x" * app.config["MAX_CONTENT_LENGTH"]), "big.csv")}
        )
        self.assertEqual(oversized.status_code, 413)
        self.assertIn(b"The upload request is too large.", oversized.data)
