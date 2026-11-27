import unittest
from pathlib import Path

try:
    from streamlit.testing.v1 import AppTest
except ModuleNotFoundError as error:
    if error.name != "streamlit":
        raise
    AppTest = None

APP = Path(__file__).resolve().parents[1] / "streamlit_app.py"


@unittest.skipUnless(AppTest, "Optional Streamlit dependency is unavailable.")
class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.app = AppTest.from_file(str(APP), default_timeout=15).run()
        self.assertFalse(self.app.exception)

    def test_sample_counts_filter_alerts_and_select_evidence(self):
        self.assertEqual([metric.value for metric in self.app.metric], ["16", "2", "1", "1"])
        self.assertEqual(self.app.dataframe[0].value["Alert"].tolist(), ["SOC-002", "SOC-001"])
        self.assertEqual(self.app.dataframe[1].value["Outcome"].tolist()[-1], "success")
        self.app.multiselect(key="severity").set_value(["Medium"]).run()
        self.assertFalse(self.app.exception)
        self.assertEqual(self.app.dataframe[0].value["Alert"].tolist(), ["SOC-001"])
        self.assertEqual(self.app.dataframe[1].value["CSV line"].tolist(), list(range(6, 12)))
        self.assertEqual(len(self.app.download_button), 1)

    def test_normal_demo_and_adjustable_detection(self):
        self.app.radio(key="dataset").set_value("Normal login").run()
        self.assertFalse(self.app.exception)
        self.assertEqual([metric.value for metric in self.app.metric], ["1", "0", "0", "0"])
        self.assertEqual(len(self.app.success), 1)
        self.app.radio(key="dataset").set_value("Mixed activity").run()
        self.app.number_input(key="threshold").set_value(7).run()
        self.assertFalse(self.app.exception)
        self.assertEqual(self.app.metric[1].value, "0")

    def test_upload_validation_and_recovery(self):
        self.app.radio(key="dataset").set_value("Upload CSV").run()
        self.assertEqual(len(self.app.info), 1)
        self.app.file_uploader(key="upload").upload("bad.csv", b"wrong,header\n", "text/csv").run()
        self.assertIn("Missing CSV columns", self.app.error[0].value)
        content = (
            b"timestamp,source_ip,username,outcome\n"
            b"bad,row\n"
            b"2026-11-27T09:00:00Z,192.0.2.10,alex,success\n"
        )
        self.app.file_uploader(key="upload").upload("custom.csv", content, "text/csv").run()
        self.assertFalse(self.app.exception)
        self.assertFalse(self.app.error)
        self.assertEqual(self.app.metric[0].value, "1")
        self.assertIn("Skipped rows (1)", [item.label for item in self.app.expander])


if __name__ == "__main__":
    unittest.main()
