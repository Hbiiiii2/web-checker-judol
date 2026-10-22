#!/usr/bin/env python3
"""
TRAINING PIPELINE — Web Checker Malicious / Judol URL
Menerapkan:
1. Dataset Splitting (Stratified Split 80% Train : 20% Test, Strict Featurization Ordering Tanpa Data Leakage)
2. Pelatihan Model & Penyetelan (Logistic Regression balanced/calibrated dengan opsi multi-model)
3. Evaluasi Metrik Lengkap (Accuracy, Balanced Accuracy, Precision, Recall, F1-Score, ROC-AUC, PR-AUC, Confusion Matrix)
"""

import os
import re
import time
import joblib
import pandas as pd
import numpy as np
from urllib.parse import urlparse
from scipy.sparse import hstack

from sklearn.model_selection import train_test_split, StratifiedKFold, cross_val_score
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
)

from text_preprocessor import (
    clean_text_general,
    normalize_leetspeak,
    ALL_STOPWORDS,
    extract_url_tokens,
)

# ============================================
# CONFIGURATION
# ============================================

DATASET_PATH = "dataset_web_clean_noleak.csv"
if not os.path.exists(DATASET_PATH):
    DATASET_PATH = "merged_dataset_clean.csv"

ML_DIR = "ML"
os.makedirs(ML_DIR, exist_ok=True)

MODEL_OUTPUT = os.path.join(ML_DIR, "model.pkl")
TFIDF_OUTPUT = os.path.join(ML_DIR, "tfidf.pkl")
SCALER_OUTPUT = os.path.join(ML_DIR, "scaler.pkl")

RANDOM_STATE = 42
TEST_SIZE = 0.2
MAX_FEATURES = 5000

NUMERICAL_COLUMNS = [
    "url_length", "domain_length", "path_length",
    "dot_count", "dash_count", "digit_count",
    "special_char_count", "https",
    "keyword_density", "repeated_words_count",
    "symbol_ratio", "domain_entropy",
    "suspicious_subdomain_score", "redirect_indicator_score",
]

# ============================================
# 1. LOAD & CLEAN DATASET (NO TARGET LEAKAGE)
# ============================================

print("=" * 65)
print("  WEB CHECKER JUDOL & BANNER ML TRAINING PIPELINE (CLEAN / NO-LEAK)  ")
print("=" * 65)

print(f"\n[INFO] Loading dataset from: {DATASET_PATH}...")
df = pd.read_csv(DATASET_PATH)
print(f"[INFO] Total baris sebelum pembersihan: {len(df)}")

# Remove duplicates & validate labels
df = df.drop_duplicates(subset=["url"])
df = df.dropna(subset=["url", "label"])
df["label"] = df["label"].astype(str).str.lower().str.strip()
df = df[df["label"].isin(["judol", "safe"])]
df = df[df["url"].astype(str).str.len() > 5]

# Impute text columns (HANYA teks alami: url, title, meta_description — TANPA triggered_signals)
for col in ["title", "meta_description"]:
    if col in df.columns:
        df[col] = df[col].fillna("").astype(str)
    else:
        df[col] = ""

# ============================================
# 2. TEXT PREPROCESSING HELPER (INDONESIAN & LEETSPEAK)
# ============================================

print("[INFO] Melakukan praproses teks dengan normalisasi leetspeak dan stopwords dwi-bahasa...")
df["clean_combined_text"] = (
    df["url"].astype(str) + " " +
    df["title"].astype(str) + " " +
    df["meta_description"].astype(str)
).apply(lambda t: clean_text_general(t, apply_leetspeak=True))

# Ensure numerical columns exist
for col in NUMERICAL_COLUMNS:
    if col not in df.columns:
        df[col] = 0.0
    else:
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0)

# ============================================
# 3. DATASET SPLITTING (STRICT ORDERING: NO LEAKAGE)
# ============================================

print(f"\n[INFO] Membagi dataset (Train={int((1-TEST_SIZE)*100)}% : Test={int(TEST_SIZE*100)}%, Stratified)...")

df_train, df_test, y_train, y_test = train_test_split(
    df,
    df["label"].values,
    test_size=TEST_SIZE,
    random_state=RANDOM_STATE,
    stratify=df["label"].values
)

print(f"  - Train Set : {len(df_train)} baris ({pd.Series(y_train).value_counts().to_dict()})")
print(f"  - Test Set  : {len(df_test)} baris ({pd.Series(y_test).value_counts().to_dict()})")

# ============================================
# 4. FEATURIZATION (FIT ON TRAIN ONLY)
# ============================================

print("\n[INFO] Mengekstrak TF-IDF (Fit hanya pada Train Set)...")
vectorizer = TfidfVectorizer(
    max_features=MAX_FEATURES,
    ngram_range=(1, 2),
    stop_words=ALL_STOPWORDS,
    sublinear_tf=True
)
X_train_text = vectorizer.fit_transform(df_train["clean_combined_text"])
X_test_text = vectorizer.transform(df_test["clean_combined_text"])
print(f"  - TF-IDF Shape: Train {X_train_text.shape}, Test {X_test_text.shape}")

print("[INFO] Standarisasi Fitur Numerik (Fit hanya pada Train Set)...")
scaler = StandardScaler()
X_train_num = scaler.fit_transform(df_train[NUMERICAL_COLUMNS])
X_test_num = scaler.transform(df_test[NUMERICAL_COLUMNS])

print("[INFO] Menggabungkan fitur teks (TF-IDF) + numerik...")
X_train = hstack([X_train_text, X_train_num]).tocsr()
X_test = hstack([X_test_text, X_test_num]).tocsr()
print(f"  - Feature Matrix: Train {X_train.shape}, Test {X_test.shape}")

# ============================================
# 5. MODEL TRAINING & CROSS-VALIDATION
# ============================================

print("\n[INFO] Melakukan Cross-Validation (5-Fold Stratified)...")
base_model = LogisticRegression(
    C=5.0,
    max_iter=2500,
    class_weight="balanced",
    random_state=RANDOM_STATE,
    solver="lbfgs"
)

skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE)
cv_scores = cross_val_score(base_model, X_train, y_train, cv=skf, scoring="f1_weighted")
print(f"  - 5-Fold CV F1-Score: {cv_scores.mean():.4f} (+/- {cv_scores.std():.4f})")

print("\n[INFO] Melatih Model Final pada seluruh Train Set...")
start_fit = time.time()
model = base_model.fit(X_train, y_train)
fit_time = time.time() - start_fit
print(f"[SUCCESS] Model selesai dilatih dalam {fit_time:.2f} detik")

# ============================================
# 6. COMPREHENSIVE EVALUATION METRICS
# ============================================

print("\n[INFO] Mengevaluasi performa model pada Test Set...")
predictions = model.predict(X_test)
proba = model.predict_proba(X_test)
judol_idx = list(model.classes_).index("judol")
proba_judol = proba[:, judol_idx]
y_test_binary = (y_test == "judol").astype(int)

# Metrik Utama
acc = accuracy_score(y_test, predictions)
bal_acc = balanced_accuracy_score(y_test, predictions)
f1_weighted = f1_score(y_test, predictions, average="weighted")
f1_macro = f1_score(y_test, predictions, average="macro")

# Metrik per Kelas
prec_judol = precision_score(y_test, predictions, pos_label="judol")
rec_judol = recall_score(y_test, predictions, pos_label="judol")
f1_judol = f1_score(y_test, predictions, pos_label="judol")

prec_safe = precision_score(y_test, predictions, pos_label="safe")
rec_safe = recall_score(y_test, predictions, pos_label="safe")
f1_safe = f1_score(y_test, predictions, pos_label="safe")

roc_auc = roc_auc_score(y_test_binary, proba_judol)
pr_auc = average_precision_score(y_test_binary, proba_judol)

cm = confusion_matrix(y_test, predictions, labels=["safe", "judol"])
tn, fp, fn, tp = cm.ravel()

print("\n" + "=" * 65)
print("                     HASIL EVALUASI METRIK                     ")
print("=" * 65)
print(f"Akurasi Global (Accuracy)          : {acc * 100:.2f}%")
print(f"Balanced Accuracy                  : {bal_acc * 100:.2f}%")
print(f"F1-Score (Weighted)                : {f1_weighted:.4f}")
print(f"F1-Score (Macro)                   : {f1_macro:.4f}")
print(f"ROC-AUC Score                      : {roc_auc:.4f}")
print(f"PR-AUC Score (Precision-Recall)    : {pr_auc:.4f}")

print("\n" + "-" * 65)
print(" PERFORMA PER KELAS:")
print(f"  [JUDOL] Precision: {prec_judol*100:6.2f}% | Recall: {rec_judol*100:6.2f}% | F1: {f1_judol:.4f}")
print(f"  [SAFE]  Precision: {prec_safe*100:6.2f}% | Recall: {rec_safe*100:6.2f}% | F1: {f1_safe:.4f}")

print("\n" + "-" * 65)
print(" CONFUSION MATRIX:")
print(f"                  Prediksi SAFE       Prediksi JUDOL")
print(f"  Aktual SAFE     TN = {tn:<15} FP = {fp:<15} (False Alarm)")
print(f"  Aktual JUDOL    FN = {fn:<15} TP = {tp:<15} (Detected)")

print("\n" + "-" * 65)
print(" CLASSIFICATION REPORT:")
print(classification_report(y_test, predictions, digits=4))

# ============================================
# 7. SAVE PRODUCTION ARTIFACTS
# ============================================

print("\n" + "=" * 65)
print("[INFO] Menyimpan artefak model ke folder ML/ dan root...")

# Simpan ke ML/
joblib.dump(model, MODEL_OUTPUT)
joblib.dump(vectorizer, TFIDF_OUTPUT)
joblib.dump(scaler, SCALER_OUTPUT)

# Mirror ke root untuk kompatibilitas
joblib.dump(model, "model.pkl")
joblib.dump(vectorizer, "tfidf.pkl")
joblib.dump(scaler, "scaler.pkl")

print("\n[SUCCESS] File model berhasil disimpan:")
print(f" - {MODEL_OUTPUT} & model.pkl")
print(f" - {TFIDF_OUTPUT} & tfidf.pkl")
print(f" - {SCALER_OUTPUT} & scaler.pkl")
print("=" * 65)
