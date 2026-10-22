import os
import sys
import unittest
import pandas as pd

# Pastikan dataset-maker dapat di-import
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "dataset-maker")))
from main import extract_features, enrich_dataframe, generate_seed_dataset

class TestDatasetMaker(unittest.TestCase):
    """Test suite untuk fungsi generator dan pemrosesan dataset."""

    def test_01_seed_dataset_generation(self):
        """Memastikan generator seed menghasilkan data berlabel seimbang."""
        count = 20
        records = generate_seed_dataset(count=count)

        self.assertEqual(len(records), count)
        for rec in records:
            self.assertIn("url", rec)
            self.assertIn("title", rec)
            self.assertIn("meta_description", rec)
            self.assertIn("label", rec)
            self.assertIn("triggered_signals", rec)
            self.assertIn(rec["label"], ["judol", "safe"])

        labels = [r["label"] for r in records]
        self.assertEqual(labels.count("judol"), count // 2)
        self.assertEqual(labels.count("safe"), count - (count // 2))

    def test_02_feature_extraction(self):
        """Memastikan extract_features mengembalikan 14 atribut numerik valid."""
        sample_url = "https://slot777-gacor.xyz/maxwin"
        features = extract_features(
            url=sample_url,
            title="Slot Gacor 777",
            meta_description="Bonus maxwin hari ini",
            triggered_signals="slot gacor 777"
        )

        self.assertEqual(len(features), 14)
        self.assertEqual(features["https"], 1)
        self.assertGreater(features["keyword_density"], 0.0)
        self.assertGreaterEqual(features["domain_entropy"], 0.0)

    def test_03_enrich_dataframe(self):
        """Memastikan enrich_dataframe menambahkan 14 kolom ke dataframe."""
        df = pd.DataFrame([
            {
                "url": "https://slot-zeus.xyz/gacor",
                "title": "Zeus Slot Gacor",
                "meta_description": "Maxwin jackpot",
                "label": "judol",
                "triggered_signals": "slot gacor zeus"
            },
            {
                "url": "https://kemkes.go.id/layanan",
                "title": "Kemenkes RI",
                "meta_description": "Portal kesehatan",
                "label": "safe",
                "triggered_signals": ""
            }
        ])

        enriched_df = enrich_dataframe(df)
        self.assertEqual(len(enriched_df), 2)

        required_cols = [
            "url_length", "domain_length", "path_length",
            "dot_count", "dash_count", "digit_count",
            "special_char_count", "https",
            "keyword_density", "repeated_words_count",
            "symbol_ratio", "domain_entropy",
            "suspicious_subdomain_score", "redirect_indicator_score"
        ]
        for col in required_cols:
            self.assertIn(col, enriched_df.columns)
            self.assertFalse(enriched_df[col].isna().any())

if __name__ == "__main__":
    unittest.main()
