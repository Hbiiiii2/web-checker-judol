import os
import unittest
import joblib
import numpy as np
import pandas as pd
from scipy.sparse import hstack

from app import (
    ml_model,
    ml_vectorizer,
    ml_scaler,
    calculate_entropy,
    build_ml_features,
    predict_url,
    normalize_prediction_label,
)

class TestMLModel(unittest.TestCase):
    """Test suite untuk model ML, ekstraksi fitur, dan pipeline prediksi."""

    @classmethod
    def setUpClass(cls):
        """Pastikan artefak model di folder ML/ tersedia."""
        cls.model_path = os.path.join("ML", "model.pkl")
        cls.tfidf_path = os.path.join("ML", "tfidf.pkl")
        cls.scaler_path = os.path.join("ML", "scaler.pkl")

    def test_01_model_files_exist(self):
        """Memastikan semua file model .pkl ada di folder ML/."""
        self.assertTrue(os.path.exists(self.model_path), "File model.pkl tidak ditemukan di ML/")
        self.assertTrue(os.path.exists(self.tfidf_path), "File tfidf.pkl tidak ditemukan di ML/")
        self.assertTrue(os.path.exists(self.scaler_path), "File scaler.pkl tidak ditemukan di ML/")

    def test_02_model_artifacts_load_properly(self):
        """Memastikan model, tfidf, dan scaler dapat di-load tanpa corrupt."""
        model = joblib.load(self.model_path)
        tfidf = joblib.load(self.tfidf_path)
        scaler = joblib.load(self.scaler_path)

        self.assertIsNotNone(model)
        self.assertIsNotNone(tfidf)
        self.assertIsNotNone(scaler)

        # Cek kelas target
        self.assertTrue(hasattr(model, "classes_"))
        classes = list(model.classes_)
        self.assertIn("judol", classes)
        self.assertIn("safe", classes)

        # Cek scaler memiliki 14 fitur numerik
        self.assertTrue(hasattr(scaler, "feature_names_in_"))
        self.assertEqual(len(scaler.feature_names_in_), 14)

    def test_03_entropy_calculation(self):
        """Memastikan fungsi calculate_entropy berjalan akurat."""
        # String kosong harus bernilai 0.0
        self.assertEqual(calculate_entropy(""), 0.0)

        # Domain monoton (misal: "aaaa") harus bernilai 0.0
        self.assertEqual(calculate_entropy("aaaa"), 0.0)

        # Domain acak/kompleks harus memiliki entropy lebih tinggi dari domain sederhana
        simple_entropy = calculate_entropy("google")
        random_entropy = calculate_entropy("x9a8f7z6w5e4")
        self.assertGreater(random_entropy, simple_entropy)

    def test_04_feature_extraction_structure(self):
        """Memastikan build_ml_features menghasilkan 14 fitur numerik lengkap."""
        url = "https://slot777-gacor.xyz/maxwin?ref=123"
        title = "Situs Slot Gacor Maxwin Hari Ini"
        meta = "Daftar slot online deposit dana gacor"
        signals = "slot gacor maxwin rtp"

        features = build_ml_features(url, title, meta, signals)

        expected_keys = [
            "url_length", "domain_length", "path_length",
            "dot_count", "dash_count", "digit_count",
            "special_char_count", "https",
            "keyword_density", "repeated_words_count",
            "symbol_ratio", "domain_entropy",
            "suspicious_subdomain_score", "redirect_indicator_score"
        ]

        for key in expected_keys:
            self.assertIn(key, features, f"Fitur '{key}' hilang dari ekstraksi fitur!")
            self.assertIsInstance(features[key], (int, float), f"Fitur '{key}' harus numerik!")

    def test_05_feature_extraction_heuristics(self):
        """Memastikan fitur heuristik mendeteksi sinyal judol dengan tepat."""
        # Domain judol dengan TLD mencurigakan (.xyz) dan keyword judol
        judol_features = build_ml_features(
            url="https://slot-zeus.xyz/gacor-maxwin",
            title="Slot Gacor Sensational Zeus",
            meta_description="Jackpot rtp live pragmatic",
            triggered_signals="slot gacor zeus"
        )
        self.assertGreater(judol_features["keyword_density"], 0.0)
        self.assertEqual(judol_features["https"], 1)

        # Domain safe resmi
        safe_features = build_ml_features(
            url="https://kemkes.go.id/layanan-publik",
            title="Kementerian Kesehatan Republik Indonesia",
            meta_description="Layanan informasi publik kesehatan",
            triggered_signals=""
        )
        self.assertEqual(safe_features["keyword_density"], 0.0)

    def test_06_model_inference_pipeline(self):
        """Menguji end-to-end prediksi manual menggunakan model & vectorizer."""
        text = "https://slot777-gacor.xyz/maxwin Situs Slot Gacor Maxwin Hari Ini daftar slot online gacor slot gacor maxwin rtp"
        X_text = ml_vectorizer.transform([text])

        features = build_ml_features(
            url="https://slot777-gacor.xyz/maxwin",
            title="Situs Slot Gacor Maxwin Hari Ini",
            meta_description="daftar slot online gacor",
            triggered_signals="slot gacor maxwin rtp"
        )

        scaler_cols = list(ml_scaler.feature_names_in_)
        num_df = pd.DataFrame(
            [[features.get(col, 0.0) for col in scaler_cols]],
            columns=scaler_cols
        )
        X_num = ml_scaler.transform(num_df)

        X_final = hstack([X_text, X_num])
        pred_label = ml_model.predict(X_final)[0]
        proba = ml_model.predict_proba(X_final)[0]

        self.assertIn(pred_label, ["judol", "safe"])
        self.assertEqual(pred_label, "judol")
        self.assertAlmostEqual(sum(proba), 1.0, places=4)

    def test_07_predict_url_function(self):
        """Menguji fungsi predict_url dari app.py."""
        # Test URL Judol
        result_judol = predict_url("https://slot777-gacor.xyz/maxwin")
        self.assertIsInstance(result_judol, dict)
        self.assertIn("label", result_judol)
        self.assertIn("confidence", result_judol)
        self.assertIn("probabilities", result_judol)
        self.assertEqual(result_judol["label"], "judol")
        self.assertGreater(result_judol["confidence"], 0.5)

        # Test URL Safe
        result_safe = predict_url("https://kemkes.go.id/layanan-publik")
        self.assertIsInstance(result_safe, dict)
        self.assertIn("label", result_safe)
        self.assertEqual(result_safe["label"], "safe")

    def test_08_normalize_prediction_label(self):
        """Memastikan fungsi label normalizer berjalan dengan benar."""
        self.assertEqual(normalize_prediction_label("judol"), "malicious")
        self.assertEqual(normalize_prediction_label("JUDOL"), "malicious")
        self.assertEqual(normalize_prediction_label("safe"), "safe")
        self.assertEqual(normalize_prediction_label("unknown"), "unknown")

if __name__ == "__main__":
    unittest.main()
