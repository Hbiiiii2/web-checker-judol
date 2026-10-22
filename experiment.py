#!/usr/bin/env python3
"""
EXPERIMENT & MODEL TUNING HARNESS — Web Checker Judol
Mengimplementasikan:
1. Dataset Splitting (Stratified Train-Val-Test, Pencegahan Data Leakage)
2. Pelatihan Multi-Model & Penyetelan Hyperparameter (GridSearchCV / StratifiedKFold)
3. Evaluasi Metrik Komprehensif (Accuracy, F1, Precision, Recall, ROC-AUC, PR-AUC, Confusion Matrix, Error Analysis)
"""

import os
import re
import time
import json
import argparse
import joblib
import numpy as np
import pandas as pd
from urllib.parse import urlparse
from scipy.sparse import hstack

from sklearn.model_selection import train_test_split, StratifiedKFold, GridSearchCV, cross_validate
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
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
    brier_score_loss,
)

# ============================================
# CONFIGURATION
# ============================================

DEFAULT_DATASET = "merged_dataset_clean.csv"
if not os.path.exists(DEFAULT_DATASET) and os.path.exists(os.path.join("dataset-maker", "merged_dataset_clean.csv")):
    DEFAULT_DATASET = os.path.join("dataset-maker", "merged_dataset_clean.csv")

ML_DIR = "ML"
os.makedirs(ML_DIR, exist_ok=True)

REPORT_JSON = "experiment_results.json"
REPORT_MD = "experiment_report.md"

RANDOM_STATE = 42
MAX_TEXT_FEATURES = 10000

NUMERICAL_COLUMNS = [
    "url_length", "domain_length", "path_length",
    "dot_count", "dash_count", "digit_count",
    "special_char_count", "https",
    "keyword_density", "repeated_words_count",
    "symbol_ratio", "domain_entropy",
    "suspicious_subdomain_score", "redirect_indicator_score",
]

# ============================================
# 1. DATA PREPARATION & CLEANING
# ============================================

def clean_text(text: str) -> str:
    text = str(text or "").lower()
    text = re.sub(r"\s+", " ", text)
    text = re.sub(r"[^a-zA-Z0-9:/._ -]", " ", text)
    return text.strip()

def load_and_clean_data(dataset_path: str = DEFAULT_DATASET) -> pd.DataFrame:
    """Load dataset, filter invalid records, and clean text fields."""
    if not os.path.exists(dataset_path):
        raise FileNotFoundError(f"File dataset '{dataset_path}' tidak ditemukan!")

    df = pd.read_csv(dataset_path)
    initial_rows = len(df)

    # 1. Clean URLs & Labels
    df = df.dropna(subset=["url", "label"])
    df = df.drop_duplicates(subset=["url"])
    df["label"] = df["label"].astype(str).str.lower().str.strip()
    df = df[df["label"].isin(["judol", "safe"])]
    df = df[df["url"].astype(str).str.len() > 5]

    # 2. Impute text columns
    for col in ["title", "meta_description", "triggered_signals"]:
        if col in df.columns:
            df[col] = df[col].fillna("").astype(str)
        else:
            df[col] = ""

    # 3. Create cleaned combined text feature
    df["clean_combined_text"] = (
        df["url"] + " " +
        df["title"] + " " +
        df["meta_description"] + " " +
        df["triggered_signals"]
    ).apply(clean_text)

    # 4. Ensure numerical features exist
    for col in NUMERICAL_COLUMNS:
        if col not in df.columns:
            df[col] = 0.0
        else:
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0)

    print(f"[DATA] Initial rows: {initial_rows} -> Cleaned rows: {len(df)}")
    print(f"[DATA] Label distribution:\n{df['label'].value_counts().to_string()}")

    return df

# ============================================
# 2. DATASET SPLITTING (NO DATA LEAKAGE)
# ============================================

def perform_dataset_split(
    df: pd.DataFrame,
    test_size: float = 0.2,
    val_size: float = 0.0,
    random_state: int = RANDOM_STATE
) -> dict:
    """
    Membagi dataset secara Stratified menjadi Train, (Validation), dan Test.
    PENTING: Preprocessing (fit TF-IDF & StandardScaler) dilakukan HANYA pada Train set.
    """
    y = df["label"].values

    if val_size > 0.0:
        # Split: Train vs (Val + Test)
        temp_size = test_size + val_size
        df_train, df_temp, y_train, y_temp = train_test_split(
            df, y, test_size=temp_size, random_state=random_state, stratify=y
        )
        # Split: Val vs Test
        val_ratio = val_size / temp_size
        df_val, df_test, y_val, y_test = train_test_split(
            df_temp, y_temp, test_size=(1.0 - val_ratio), random_state=random_state, stratify=y_temp
        )
    else:
        df_train, df_test, y_train, y_test = train_test_split(
            df, y, test_size=test_size, random_state=random_state, stratify=y
        )
        df_val, y_val = None, None

    print(f"\n[SPLIT] Train set : {len(df_train)} rows ({pd.Series(y_train).value_counts().to_dict()})")
    if df_val is not None:
        print(f"[SPLIT] Val set   : {len(df_val)} rows ({pd.Series(y_val).value_counts().to_dict()})")
    print(f"[SPLIT] Test set  : {len(df_test)} rows ({pd.Series(y_test).value_counts().to_dict()})")

    # Featurization strictly fitted on df_train
    print("\n[FEAT] Fitting TfidfVectorizer & StandardScaler strictly on Train set...")
    vectorizer = TfidfVectorizer(
        max_features=MAX_TEXT_FEATURES,
        ngram_range=(1, 2),
        stop_words="english",
        sublinear_tf=True
    )
    X_train_text = vectorizer.fit_transform(df_train["clean_combined_text"])
    X_test_text = vectorizer.transform(df_test["clean_combined_text"])

    scaler = StandardScaler()
    X_train_num = scaler.fit_transform(df_train[NUMERICAL_COLUMNS])
    X_test_num = scaler.transform(df_test[NUMERICAL_COLUMNS])

    X_train = hstack([X_train_text, X_train_num]).tocsr()
    X_test = hstack([X_test_text, X_test_num]).tocsr()

    splits = {
        "df_train": df_train,
        "df_test": df_test,
        "X_train": X_train,
        "y_train": y_train,
        "X_test": X_test,
        "y_test": y_test,
        "vectorizer": vectorizer,
        "scaler": scaler,
    }

    if df_val is not None:
        X_val_text = vectorizer.transform(df_val["clean_combined_text"])
        X_val_num = scaler.transform(df_val[NUMERICAL_COLUMNS])
        X_val = hstack([X_val_text, X_val_num]).tocsr()
        splits["df_val"] = df_val
        splits["X_val"] = X_val
        splits["y_val"] = y_val

    return splits

# ============================================
# 3. EXPERIMENTATION & HYPERPARAMETER TUNING
# ============================================

def define_candidate_models():
    """Definisi model-model kandidat beserta parameter grid untuk penyetelan."""
    candidates = {
        "LogisticRegression": {
            "estimator": LogisticRegression(max_iter=2500, random_state=RANDOM_STATE),
            "param_grid": {
                "C": [0.1, 1.0, 5.0, 10.0],
                "penalty": ["l2"],
                "class_weight": ["balanced", None],
                "solver": ["lbfgs", "saga"],
            }
        },
        "RandomForest": {
            "estimator": RandomForestClassifier(random_state=RANDOM_STATE, n_jobs=-1),
            "param_grid": {
                "n_estimators": [100, 200],
                "max_depth": [15, 25, None],
                "min_samples_split": [2, 5],
                "class_weight": ["balanced", None],
            }
        },
        "LinearSVC (Calibrated)": {
            "estimator": CalibratedClassifierCV(
                estimator=LinearSVC(random_state=RANDOM_STATE, max_iter=2500),
                cv=3
            ),
            "param_grid": {
                "estimator__C": [0.1, 1.0, 5.0],
                "estimator__class_weight": ["balanced", None],
            }
        },
        "SGDClassifier (LogLoss)": {
            "estimator": SGDClassifier(loss="log_loss", random_state=RANDOM_STATE, max_iter=2000),
            "param_grid": {
                "alpha": [1e-4, 1e-3, 1e-2],
                "penalty": ["l2", "elasticnet"],
                "class_weight": ["balanced", None],
            }
        }
    }
    return candidates

def run_experiment(splits: dict, cv_folds: int = 5) -> dict:
    """
    Melatih semua model kandidat dengan GridSearchCV / StratifiedKFold,
    mengevaluasi metrik lengkap, dan membandingkan hasilnya.
    """
    X_train = splits["X_train"]
    y_train = splits["y_train"]
    X_test = splits["X_test"]
    y_test = splits["y_test"]
    df_test = splits["df_test"]

    candidates = define_candidate_models()
    skf = StratifiedKFold(n_splits=cv_folds, shuffle=True, random_state=RANDOM_STATE)

    leaderboard = []
    trained_models = {}

    print("\n" + "=" * 70)
    print(" MEMULAI EKSPERIMEN & PENYETELAN HYPERPARAMETER (5-FOLD STRATIFIED CV) ")
    print("=" * 70)

    for name, config in candidates.items():
        print(f"\n[MODEL] Menyetel hyperparameter untuk: {name} ...")
        start_time = time.time()

        grid_search = GridSearchCV(
            estimator=config["estimator"],
            param_grid=config["param_grid"],
            cv=skf,
            scoring="f1_weighted",
            n_jobs=-1,
            refit=True,
            return_train_score=True
        )

        grid_search.fit(X_train, y_train)
        elapsed_train = time.time() - start_time

        best_model = grid_search.best_estimator_
        best_params = grid_search.best_params_
        cv_f1 = grid_search.best_score_
        train_f1 = grid_search.cv_results_["mean_train_score"][grid_search.best_index_]

        # Evaluasi Test Set
        start_infer = time.time()
        y_pred = best_model.predict(X_test)
        elapsed_infer = (time.time() - start_infer) * 1000  # ms

        # Probabilitas untuk ROC-AUC & Brier
        if hasattr(best_model, "predict_proba"):
            y_proba = best_model.predict_proba(X_test)
            judol_idx = list(best_model.classes_).index("judol")
            prob_judol = y_proba[:, judol_idx]
            y_test_binary = (y_test == "judol").astype(int)
            roc_auc = float(roc_auc_score(y_test_binary, prob_judol))
            pr_auc = float(average_precision_score(y_test_binary, prob_judol))
            brier = float(brier_score_loss(y_test_binary, prob_judol))
        else:
            roc_auc = 0.0
            pr_auc = 0.0
            brier = 0.0

        # Metrik Klasifikasi
        acc = float(accuracy_score(y_test, y_pred))
        bal_acc = float(balanced_accuracy_score(y_test, y_pred))
        f1_weight = float(f1_score(y_test, y_pred, average="weighted"))
        f1_macro = float(f1_score(y_test, y_pred, average="macro"))

        prec_judol = float(precision_score(y_test, y_pred, pos_label="judol"))
        rec_judol = float(recall_score(y_test, y_pred, pos_label="judol"))
        f1_judol = float(f1_score(y_test, y_pred, pos_label="judol"))

        prec_safe = float(precision_score(y_test, y_pred, pos_label="safe"))
        rec_safe = float(recall_score(y_test, y_pred, pos_label="safe"))
        f1_safe = float(f1_score(y_test, y_pred, pos_label="safe"))

        cm = confusion_matrix(y_test, y_pred, labels=["safe", "judol"])
        tn, fp, fn, tp = cm.ravel()

        record = {
            "model_name": name,
            "best_params": best_params,
            "cv_f1_score": float(cv_f1),
            "train_f1_score": float(train_f1),
            "test_accuracy": acc,
            "test_balanced_accuracy": bal_acc,
            "test_f1_weighted": f1_weight,
            "test_f1_macro": f1_macro,
            "judol_precision": prec_judol,
            "judol_recall": rec_judol,
            "judol_f1": f1_judol,
            "safe_precision": prec_safe,
            "safe_recall": rec_safe,
            "safe_f1": f1_safe,
            "roc_auc": roc_auc,
            "pr_auc": pr_auc,
            "brier_score": brier,
            "confusion_matrix": {
                "TP (Judol terdeteksi)": int(tp),
                "FP (Safe salah dituduh)": int(fp),
                "TN (Safe terdeteksi)": int(tn),
                "FN (Judol lolos)": int(fn),
            },
            "train_time_sec": round(elapsed_train, 2),
            "inference_time_ms": round(elapsed_infer, 2),
        }

        leaderboard.append(record)
        trained_models[name] = best_model

        print(f"  Best Params      : {best_params}")
        print(f"  CV F1-Score      : {cv_f1:.4f} (Train: {train_f1:.4f})")
        print(f"  Test Accuracy    : {acc * 100:.2f}% | Test F1-Weighted: {f1_weight:.4f}")
        print(f"  Judol Recall     : {rec_judol * 100:.2f}% | Safe Precision: {prec_safe * 100:.2f}%")
        print(f"  ROC-AUC          : {roc_auc:.4f} | PR-AUC: {pr_auc:.4f}")
        print(f"  Durasi Training  : {elapsed_train:.2f} detik")

    # Urutkan Leaderboard berdasarkan Test F1-Weighted lalu ROC-AUC
    leaderboard = sorted(leaderboard, key=lambda x: (x["test_f1_weighted"], x["roc_auc"], x["judol_recall"]), reverse=True)
    best_candidate_name = leaderboard[0]["model_name"]
    best_candidate_model = trained_models[best_candidate_name]

    print("\n" + "=" * 70)
    print("                   LEADERBOARD EKSPERIMEN MODEL                   ")
    print("=" * 70)
    print(f"{'Peringkat':<10} {'Model':<24} {'CV F1':<8} {'Test F1':<9} {'Accuracy':<9} {'Judol Rec':<10} {'ROC-AUC':<8}")
    print("-" * 78)
    for rank, entry in enumerate(leaderboard, 1):
        star = "[BEST WINNER]" if rank == 1 else ""
        print(
            f"#{rank:<8} {entry['model_name']:<24} "
            f"{entry['cv_f1_score']:.4f}   "
            f"{entry['test_f1_weighted']:.4f}    "
            f"{entry['test_accuracy']*100:5.2f}%    "
            f"{entry['judol_recall']*100:5.2f}%     "
            f"{entry['roc_auc']:.4f}  {star}"
        )
    print("=" * 78)

    # Error Analysis pada Best Model
    y_pred_best = best_candidate_model.predict(X_test)
    misclassified_mask = (y_pred_best != y_test)
    misclassified_df = df_test[misclassified_mask].copy()
    misclassified_df["predicted"] = y_pred_best[misclassified_mask]

    errors_list = []
    if len(misclassified_df) > 0:
        print(f"\n[ERROR ANALYSIS] Ditemukan {len(misclassified_df)} sampel salah prediksi pada Test Set:")
        for idx, row in misclassified_df.iterrows():
            item = {
                "url": row["url"],
                "actual": row["label"],
                "predicted": row["predicted"],
                "title": row.get("title", "")[:60]
            }
            errors_list.append(item)
            print(f" - [{item['actual'].upper()} -> {item['predicted'].upper()}] {item['url']} ({item['title']})")
    else:
        print("\n[ERROR ANALYSIS] Sempurna! Tidak ada sampel yang salah diprediksi pada Test Set (0 Error).")

    # Export hasil ke JSON
    results = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "best_model_name": best_candidate_name,
        "best_metrics": leaderboard[0],
        "leaderboard": leaderboard,
        "error_analysis": {
            "total_errors": len(errors_list),
            "samples": errors_list
        }
    }

    with open(REPORT_JSON, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"\n[REPORT] Hasil eksperimen tersimpan di: {REPORT_JSON}")

    # Buat laporan Markdown
    generate_markdown_report(results, REPORT_MD)
    print(f"[REPORT] Laporan markdown tersimpan di : {REPORT_MD}")

    return {
        "best_model_name": best_candidate_name,
        "best_model": best_candidate_model,
        "vectorizer": splits["vectorizer"],
        "scaler": splits["scaler"],
        "results": results,
    }

def generate_markdown_report(results: dict, output_path: str):
    """Membuat laporan evaluasi formal dalam format Markdown."""
    best = results["best_metrics"]
    lb = results["leaderboard"]
    cm = best["confusion_matrix"]

    md = f"""# Laporan Eksperimen Pelatihan & Evaluasi Model ML (Web Checker Judol)

Tanggal Eksekusi: **{results['timestamp']}**  
Model Terpilih: **{results['best_model_name']}** (Rank #1)

---

## 1. Ringkasan Model Terbaik ({results['best_model_name']})

- **Akurasi (Test Accuracy)**: **{best['test_accuracy'] * 100:.2f}%**
- **F1-Score (Weighted)**: **{best['test_f1_weighted']:.4f}**
- **F1-Score (Macro)**: **{best['test_f1_macro']:.4f}**
- **ROC-AUC Score**: **{best['roc_auc']:.4f}**
- **Precision-Recall AUC (PR-AUC)**: **{best['pr_auc']:.4f}**
- **Waktu Inferensi**: **{best['inference_time_ms']:.2f} ms** per test batch

### Performa per Kelas:
| Kelas | Precision | Recall | F1-Score | Keterangan |
| :--- | :--- | :--- | :--- | :--- |
| **JUDOL** | {best['judol_precision']*100:.2f}% | {best['judol_recall']*100:.2f}% | {best['judol_f1']:.4f} | Daya tangkap situs judi online |
| **SAFE** | {best['safe_precision']*100:.2f}% | {best['safe_recall']*100:.2f}% | {best['safe_f1']:.4f} | Keamanan portal berita/resmi |

### Confusion Matrix:
- **True Positives (TP)**: {cm['TP (Judol terdeteksi)']} situs judol berhasil dijaring
- **False Positives (FP)**: {cm['FP (Safe salah dituduh)']} portal aman yang salah dituduh judol
- **True Negatives (TN)**: {cm['TN (Safe terdeteksi)']} portal aman lolos verifikasi
- **False Negatives (FN)**: {cm['FN (Judol lolos)']} situs judol yang lolos

---

## 2. Leaderboard Komparasi Model

| Peringkat | Algoritma Model | CV F1-Score | Test F1 | Test Acc | Judol Recall | ROC-AUC | Waktu Latih |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
"""
    for idx, m in enumerate(lb, 1):
        winner = " (Pemenang)" if idx == 1 else ""
        md += f"| #{idx} | **{m['model_name']}**{winner} | {m['cv_f1_score']:.4f} | {m['test_f1_weighted']:.4f} | {m['test_accuracy']*100:.2f}% | {m['judol_recall']*100:.2f}% | {m['roc_auc']:.4f} | {m['train_time_sec']}s |\n"

    md += f"""
---

## 3. Hyperparameter Terbaik Terpilih
```json
{json.dumps(best['best_params'], indent=2)}
```

---

## 4. Analisis Kesalahan (Error Analysis)
Total sampel salah klasifikasi pada Test Set: **{results['error_analysis']['total_errors']} sampel**.
"""
    if results['error_analysis']['total_errors'] > 0:
        md += "\n| Actual | Predicted | URL |\n| :--- | :--- | :--- |\n"
        for err in results['error_analysis']['samples']:
            md += f"| `{err['actual']}` | `{err['predicted']}` | {err['url']} |\n"
    else:
        md += "\n> [!NOTE]\n> Model mencapai pemisahan biner sempurna pada Test Set (0 False Positive, 0 False Negative).\n"

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(md)

# ============================================
# 4. SAVE PRODUCTION ARTIFACTS
# ============================================

def save_production_artifacts(best_model, vectorizer, scaler):
    """Menyimpan artefak model terbaik untuk inference web & predict script."""
    print("\n[DEPLOY] Menyimpan artefak model terbaik terpilih ke ML/ dan root...")

    model_path = os.path.join(ML_DIR, "model.pkl")
    tfidf_path = os.path.join(ML_DIR, "tfidf.pkl")
    scaler_path = os.path.join(ML_DIR, "scaler.pkl")

    joblib.dump(best_model, model_path)
    joblib.dump(vectorizer, tfidf_path)
    joblib.dump(scaler, scaler_path)

    # Mirroring to root
    joblib.dump(best_model, "model.pkl")
    joblib.dump(vectorizer, "tfidf.pkl")
    joblib.dump(scaler, "scaler.pkl")

    print("[SUCCESS] Berhasil menyimpan:")
    print(f" - {model_path} & model.pkl")
    print(f" - {tfidf_path} & tfidf.pkl")
    print(f" - {scaler_path} & scaler.pkl")

# ============================================
# MAIN ENTRYPOINT
# ============================================

def main():
    parser = argparse.ArgumentParser(description="Experiment & Model Tuning Runner — Web Checker Judol")
    parser.add_argument("--dataset", type=str, default=DEFAULT_DATASET, help="Path ke file dataset clean CSV")
    parser.add_argument("--test-size", type=float, default=0.2, help="Rasio Test Set (default: 0.2 atau 20%)")
    parser.add_argument("--cv", type=int, default=5, help="Jumlah fold Stratified K-Fold CV (default: 5)")
    parser.add_argument("--deploy", action="store_true", default=True, help="Otomatis deploy model terbaik ke ML/ (default: True)")
    args = parser.parse_args()

    print("=" * 70)
    print("      WEB CHECKER JUDOL — EXPERIMENT, SPLIT & EVALUATION PIPELINE      ")
    print("=" * 70)

    # 1. Load Data
    df = load_and_clean_data(args.dataset)

    # 2. Split Data (Strict ordering: featurization fitted only on train)
    splits = perform_dataset_split(df, test_size=args.test_size, random_state=RANDOM_STATE)

    # 3. Run Experiments, Tuning & Metrics
    exp_output = run_experiment(splits, cv_folds=args.cv)

    # 4. Deploy Best Model
    if args.deploy:
        save_production_artifacts(
            best_model=exp_output["best_model"],
            vectorizer=exp_output["vectorizer"],
            scaler=exp_output["scaler"]
        )

    print("\n" + "=" * 70)
    print("                 SELURUH RANGKAIAN PIPELINE SELESAI                   ")
    print("=" * 70)

if __name__ == "__main__":
    main()
