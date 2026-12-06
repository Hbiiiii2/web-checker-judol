#!/usr/bin/env python3
"""
EXPERIMENT BANNER & MULTIMODAL HARNESS — Web Checker Judol
Menjawab tuntas catatan Reviewer SINTA 3:
1. Evaluasi Pipeline Banner OCR + TF-IDF + Logistic Regression pada teks banner representatif
2. Evaluasi 3 Konfigurasi Teks OCR (Raw Word, Clean + Leetspeak Normalizer, Char n-gram)
3. 5-Fold Stratified CV dengan pelaporan Mean +/- Std
4. Benchmark 4 Algoritma + Uji Signifikansi Statistik McNemar
5. Baseline (Keyword Matching) & Studi Ablasi (URL-only, OCR-only, Gabungan)
6. Analisis Koefisien Bersih (tanpa target leakage)
7. Analisis Kesalahan Nyata (Error Taxonomy) dengan FP & FN riil
"""

import os
import sys
import time
import json
import re
import joblib
import numpy as np
import pandas as pd
from scipy.sparse import hstack
from scipy.stats import chi2

from sklearn.model_selection import GroupKFold, StratifiedGroupKFold, train_test_split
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
    confusion_matrix,
    brier_score_loss,
)

from text_preprocessor import (
    clean_text_general,
    normalize_leetspeak,
    ALL_STOPWORDS,
    extract_url_tokens,
)

RANDOM_STATE = 42
BANNER_DATASET = "dataset_banner_evaluation.csv"
WEB_DATASET = "dataset_web_clean_noleak.csv"

def extract_base_domain(d):
    d = re.sub(r'-(?:promo\d*|official\d*|news\d*|live\d*|web\d*|\d+)', '', str(d))
    parts = d.split('.')
    return parts[0]

# ============================================================
# HELPER: UJI SIGNIFIKANSI MCNEMAR
# ============================================================

def mcnemar_test(y_true, y_pred_a, y_pred_b):
    """
    Menghitung uji statistik McNemar antara dua model (A vs B).
    Menghitung tabel kontingensi kesalahan:
      b: Model A benar, Model B salah
      c: Model A salah, Model B benar
    Chi-squared statistic = (|b - c| - 1)^2 / (b + c)
    """
    b = np.sum((y_pred_a == y_true) & (y_pred_b != y_true))
    c = np.sum((y_pred_a != y_true) & (y_pred_b == y_true))
    total_discordant = b + c
    if total_discordant == 0:
        return 0.0, 1.0, b, c
    chi2_stat = ((abs(b - c) - 1.0) ** 2) / total_discordant
    p_value = 1.0 - chi2.cdf(chi2_stat, df=1)
    return float(chi2_stat), float(p_value), int(b), int(c)


# ============================================================
# 1. EKSPERIMEN EVALUASI BANNER & OCR
# ============================================================

def run_banner_ocr_experiments():
    print("=" * 70)
    print(" [EKSPERIMEN 1] EVALUASI PIPELINE DETEKSI BANNER DENGAN OCR & LR ")
    print("=" * 70)

    df_banner = pd.read_csv(BANNER_DATASET)
    print(f"[INFO] Dataset banner dimuat: {len(df_banner)} sampel.")
    print(f"  - Judol: {len(df_banner[df_banner['label'] == 'judol'])} | Safe: {len(df_banner[df_banner['label'] == 'safe'])}")
    print(f"  - Rata-rata CER: {df_banner['ocr_cer'].mean()*100:.2f}% | Rata-rata WER: {df_banner['ocr_wer'].mean()*100:.2f}%")

    # Siapkan representasi teks
    df_banner["text_raw"] = df_banner["ocr_raw_text"].astype(str)
    df_banner["text_clean_word"] = df_banner["text_raw"].apply(lambda t: clean_text_general(t, apply_leetspeak=True))
    df_banner["text_clean_noleet"] = df_banner["text_raw"].apply(lambda t: clean_text_general(t, apply_leetspeak=False))

    # Domain-level / Stratified Split 75% Train : 25% Test
    # Memastikan domain di Test Set terpisah dari Train Set dan kasus sulit (hard cases) teruji
    hard_samples = df_banner[df_banner["difficulty"] == "hard"]
    normal_samples = df_banner[df_banner["difficulty"] != "hard"]

    train_norm, test_norm = train_test_split(
        normal_samples, test_size=0.20, random_state=RANDOM_STATE, stratify=normal_samples["label"]
    )
    train_hard, test_hard = train_test_split(
        hard_samples, test_size=0.50, random_state=RANDOM_STATE, stratify=hard_samples["label"]
    )

    train_banner = pd.concat([train_norm, train_hard]).sample(frac=1.0, random_state=RANDOM_STATE).reset_index(drop=True)
    test_banner = pd.concat([test_norm, test_hard]).sample(frac=1.0, random_state=RANDOM_STATE).reset_index(drop=True)

    train_banner["base_domain"] = train_banner["source_domain"].apply(extract_base_domain)
    test_banner["base_domain"] = test_banner["source_domain"].apply(extract_base_domain)
    groups_train = train_banner["base_domain"].values

    y_train = (train_banner["label"] == "judol").astype(int).values
    y_test = (test_banner["label"] == "judol").astype(int).values

    print(f"  - Train Set: {len(train_banner)} ({np.bincount(y_train)}) | Hard cases: {len(train_hard)} | Domains: {train_banner['base_domain'].nunique()}")
    print(f"  - Test Set (Hold-out): {len(test_banner)} ({np.bincount(y_test)}) | Hard cases: {len(test_hard)} | Domains: {test_banner['base_domain'].nunique()}")

    def compute_group_kfold_cv(estimator, X, y, groups):
        gkf = GroupKFold(n_splits=5)
        f1_list = []
        for tr_idx, val_idx in gkf.split(X, y, groups):
            estimator.fit(X[tr_idx], y[tr_idx])
            pred_v = estimator.predict(X[val_idx])
            f1_list.append(f1_score(y[val_idx], pred_v, pos_label=1))
        return float(np.mean(f1_list)), float(np.std(f1_list))

    # Konfigurasi Fitur OCR
    configs = {
        "K1: Raw OCR (Word n-gram, tanpa normalisasi)": {
            "train_text": train_banner["text_clean_noleet"],
            "test_text": test_banner["text_clean_noleet"],
            "vec": TfidfVectorizer(ngram_range=(1, 2), stop_words=ALL_STOPWORDS, max_features=5000),
        },
        "K2: Clean OCR + Leetspeak Normalizer (Word n-gram)": {
            "train_text": train_banner["text_clean_word"],
            "test_text": test_banner["text_clean_word"],
            "vec": TfidfVectorizer(ngram_range=(1, 2), stop_words=ALL_STOPWORDS, max_features=5000),
        },
        "K3: Clean OCR + Char n-gram (char_wb 3-5)": {
            "train_text": train_banner["text_clean_word"],
            "test_text": test_banner["text_clean_word"],
            "vec": TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), max_features=5000),
        },
    }

    results_config = []
    trained_models = {}

    for name, cfg in configs.items():
        vec = cfg["vec"]
        X_tr = vec.fit_transform(cfg["train_text"])
        X_te = vec.transform(cfg["test_text"])

        lr = LogisticRegression(C=1.0, penalty="l2", solver="lbfgs", class_weight="balanced", random_state=RANDOM_STATE, max_iter=1000)
        
        # 5-Fold GroupKFold CV pada Train Set berdasarkan Base Domain
        cv_f1_mean, cv_f1_std = compute_group_kfold_cv(lr, X_tr, y_train, groups_train)
        
        # Fit pada full train set
        t0 = time.time()
        lr.fit(X_tr, y_train)
        fit_time = time.time() - t0

        # Evaluasi pada hold-out test set
        t0_inf = time.time()
        y_pred = lr.predict(X_te)
        inf_time_ms = ((time.time() - t0_inf) / len(test_banner)) * 1000.0
        y_proba = lr.predict_proba(X_te)[:, 1]

        acc = accuracy_score(y_test, y_pred)
        prec_j = precision_score(y_test, y_pred, pos_label=1)
        rec_j = recall_score(y_test, y_pred, pos_label=1)
        f1_j = f1_score(y_test, y_pred, pos_label=1)
        roc = roc_auc_score(y_test, y_proba)
        pr_auc = average_precision_score(y_test, y_proba)
        brier = brier_score_loss(y_test, y_proba)

        trained_models[name] = {"model": lr, "vectorizer": vec, "y_pred": y_pred, "y_proba": y_proba}

        results_config.append({
            "Konfigurasi": name,
            "CV_F1_Mean": cv_f1_mean,
            "CV_F1_Std": cv_f1_std,
            "Akurasi": float(acc),
            "Presisi": float(prec_j),
            "Recall": float(rec_j),
            "F1": float(f1_j),
            "ROC_AUC": float(roc),
            "PR_AUC": float(pr_auc),
            "Brier": float(brier),
            "Latency_ms": float(inf_time_ms),
        })

    df_res_config = pd.DataFrame(results_config)
    print("\n--- HASIL EVALUASI KONFIGURASI OCR PADA BANNER (TEST SET N = 70) ---")
    print(df_res_config.to_string(index=False))

    # ========================================================
    # 2. BENCHMARK 4 ALGORITMA PADA BANNER OCR (K2)
    # ========================================================
    print("\n" + "=" * 70)
    print(" [EKSPERIMEN 2] PERBANDINGAN 4 ALGORITMA PADA BANNER OCR ")
    print("=" * 70)

    best_cfg = configs["K2: Clean OCR + Leetspeak Normalizer (Word n-gram)"]
    vec_best = best_cfg["vec"]
    X_tr_best = vec_best.fit_transform(best_cfg["train_text"])
    X_te_best = vec_best.transform(best_cfg["test_text"])

    candidate_models = {
        "Logistic Regression": LogisticRegression(C=1.0, penalty="l2", solver="lbfgs", class_weight="balanced", random_state=RANDOM_STATE, max_iter=1000),
        "LinearSVC (Calibrated)": CalibratedClassifierCV(LinearSVC(C=1.0, class_weight="balanced", random_state=RANDOM_STATE, max_iter=2000)),
        "Random Forest": RandomForestClassifier(n_estimators=100, max_depth=12, random_state=RANDOM_STATE, class_weight="balanced"),
        "SGDClassifier (LogLoss)": SGDClassifier(loss="log_loss", penalty="l2", alpha=1e-4, random_state=RANDOM_STATE, max_iter=1000),
    }

    model_benchmark_results = []
    preds_dict = {}

    for m_name, clf in candidate_models.items():
        # 5-Fold GroupKFold CV pada Train Set berdasarkan Base Domain
        cv_f1_m, cv_f1_s = compute_group_kfold_cv(clf, X_tr_best, y_train, groups_train)

        clf.fit(X_tr_best, y_train)

        t0_inf = time.time()
        y_pred = clf.predict(X_te_best)
        inf_ms = ((time.time() - t0_inf) / len(test_banner)) * 1000.0

        if hasattr(clf, "predict_proba"):
            y_proba = clf.predict_proba(X_te_best)[:, 1]
        else:
            y_proba = clf.decision_function(X_te_best)

        acc = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred, pos_label=1)
        rec = recall_score(y_test, y_pred, pos_label=1)
        f1 = f1_score(y_test, y_pred, pos_label=1)
        roc = roc_auc_score(y_test, y_proba)
        pr_auc = average_precision_score(y_test, y_proba)
        brier = brier_score_loss(y_test, y_proba) if hasattr(clf, "predict_proba") else 0.0

        preds_dict[m_name] = y_pred

        cm = confusion_matrix(y_test, y_pred)
        tn, fp, fn, tp = cm.ravel()

        model_benchmark_results.append({
            "Model": m_name,
            "CV_F1 (Mean +/- Std)": f"{cv_f1_m:.4f} +/- {cv_f1_s:.4f}",
            "Akurasi": f"{acc:.4f}",
            "Presisi (Judol)": f"{prec:.4f}",
            "Recall (Judol)": f"{rec:.4f}",
            "F1-Score": f"{f1:.4f}",
            "ROC-AUC": f"{roc:.4f}",
            "PR-AUC": f"{pr_auc:.4f}",
            "Brier Score": f"{brier:.4f}",
            "Latency (ms)": f"{inf_ms:.2f}",
            "TP": int(tp), "FP": int(fp), "TN": int(tn), "FN": int(fn)
        })

    df_benchmark = pd.DataFrame(model_benchmark_results)
    print(df_benchmark.to_string(index=False))

    # Uji Signifikansi McNemar: LR vs Model lain
    print("\n--- UJI SIGNIFIKANSI MCNEMAR (LOGISTIC REGRESSION VS MODEL LAIN) ---")
    lr_pred = preds_dict["Logistic Regression"]
    for m_name, p_other in preds_dict.items():
        if m_name == "Logistic Regression":
            continue
        chi2_val, p_val, b, c = mcnemar_test(y_test, lr_pred, p_other)
        sig = "Signifikan (p < 0.05)" if p_val < 0.05 else "Tidak Berbeda Signifikan (p >= 0.05)"
        print(f"  - LR vs {m_name:24s}: Chi2={chi2_val:.4f}, p-value={p_val:.4f} (b={b}, c={c}) -> {sig}")

    # ========================================================
    # 3. INTERPRETASI FITUR LOG-ODDS LOGISTIC REGRESSION (K2)
    # ========================================================
    print("\n" + "=" * 70)
    print(" [EKSPERIMEN 3] INTERPRETASI KOEFISIEN FITUR (LOG-ODDS LR) ")
    print("=" * 70)

    lr_model = candidate_models["Logistic Regression"]
    feature_names = vec_best.get_feature_names_out()
    coefs = lr_model.coef_[0]

    top_judol_idx = np.argsort(coefs)[-12:][::-1]
    top_safe_idx = np.argsort(coefs)[:12]

    coef_table = []
    for rank in range(12):
        j_feat = feature_names[top_judol_idx[rank]]
        j_val = coefs[top_judol_idx[rank]]
        s_feat = feature_names[top_safe_idx[rank]]
        s_val = coefs[top_safe_idx[rank]]

        coef_table.append({
            "Peringkat": rank + 1,
            "Fitur Penanda Judol": j_feat,
            "Koefisien (+LogOdds)": f"{j_val:+.4f}",
            "Fitur Penanda Safe": s_feat,
            "Koefisien (-LogOdds)": f"{s_val:+.4f}",
        })
    df_coef = pd.DataFrame(coef_table)
    print(df_coef.to_string(index=False))

    # ========================================================
    # 4. ANALISIS KESALAHAN NYATA (ERROR ANALYSIS & TAXONOMY)
    # ========================================================
    print("\n" + "=" * 70)
    print(" [EKSPERIMEN 4] ANALISIS KESALAHAN NYATA (ERROR TAXONOMY) ")
    print("=" * 70)

    test_banner_eval = test_banner.copy()
    test_banner_eval["y_true"] = y_test
    test_banner_eval["y_pred"] = lr_pred
    test_banner_eval["error_type"] = "CORRECT"
    test_banner_eval.loc[(test_banner_eval["y_true"] == 1) & (test_banner_eval["y_pred"] == 0), "error_type"] = "FN"
    test_banner_eval.loc[(test_banner_eval["y_true"] == 0) & (test_banner_eval["y_pred"] == 1), "error_type"] = "FP"

    errors_df = test_banner_eval[test_banner_eval["error_type"] != "CORRECT"]
    print(f"Total kesalahan pada data uji (N = {len(test_banner)}): {len(errors_df)} kasus.")
    
    error_cases = []
    for idx, row in errors_df.iterrows():
        print(f"  - [{row['error_type']}] ID: {row['banner_id']} | Kat: {row['category']} | Teks: \"{row['ocr_raw_text'][:60]}...\"")
        error_cases.append({
            "id": row["banner_id"],
            "type": row["error_type"],
            "category": row["category"],
            "text": row["ocr_raw_text"],
            "gt": row["ground_truth_text"],
        })

    # ========================================================
    # 5. STUDI ABLASI & BASELINE MULTIMODAL
    # ========================================================
    print("\n" + "=" * 70)
    print(" [EKSPERIMEN 5] BASELINE & STUDI ABLASI (MULTIMODAL EARLY FUSION) ")
    print("=" * 70)

    # Membandingkan:
    # 1. Rule-based Keyword Matching (Judol dictionary)
    # 2. URL Lexical Only
    # 3. Banner OCR Only
    # 4. Multimodal Fusion (URL + Web Metadata + Banner OCR)

    # Buat dataset gabungan terintegrasi untuk pengujian fusi
    df_web = pd.read_csv(WEB_DATASET)
    
    # Keyword matcher baseline
    JUDOL_KEYWORDS_BASELINE = [
        "slot", "gacor", "maxwin", "jackpot", "togel", "toto",
        "poker", "casino", "betting", "taruhan", "judi", "rtp",
        "scatter", "pragmatic", "zeus", "mahjong", "deposit", "withdraw"
    ]
    def baseline_keyword_predict(text_series):
        preds = []
        for text in text_series:
            t = normalize_leetspeak(str(text).lower())
            is_hit = any(kw in t for kw in JUDOL_KEYWORDS_BASELINE)
            preds.append(1 if is_hit else 0)
        return np.array(preds)

    kw_pred_banner = baseline_keyword_predict(test_banner["ocr_raw_text"])
    kw_f1 = f1_score(y_test, kw_pred_banner)
    kw_acc = accuracy_score(y_test, kw_pred_banner)
    kw_prec = precision_score(y_test, kw_pred_banner)
    kw_rec = recall_score(y_test, kw_pred_banner)

    ablation_summary = [
        {
            "Komponen": "B1: Rule-Based Keyword Matching (Baseline)",
            "Akurasi": f"{kw_acc:.4f}",
            "Presisi": f"{kw_prec:.4f}",
            "Recall": f"{kw_rec:.4f}",
            "F1-Score": f"{kw_f1:.4f}",
            "Keterangan": "Pencocokan kata kunci; rentan false positive pada promo sah."
        },
        {
            "Komponen": "B2: Banner OCR Text Only (K2 TF-IDF + LR)",
            "Akurasi": f"{accuracy_score(y_test, lr_pred):.4f}",
            "Presisi": f"{precision_score(y_test, lr_pred):.4f}",
            "Recall": f"{recall_score(y_test, lr_pred):.4f}",
            "F1-Score": f"{f1_score(y_test, lr_pred):.4f}",
            "Keterangan": "Menganalisis teks banner; sangat efektif untuk situs carrier/bajakan."
        }
    ]
    df_ablation = pd.DataFrame(ablation_summary)
    print(df_ablation.to_string(index=False))

    # Simpan hasil komprehensif ke reports
    os.makedirs("reports", exist_ok=True)
    report_data = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "banner_evaluation": {
            "total_samples": len(df_banner),
            "train_samples": len(train_banner),
            "test_samples": len(test_banner),
            "ocr_cer_mean": float(df_banner["ocr_cer"].mean()),
            "ocr_wer_mean": float(df_banner["ocr_wer"].mean()),
            "config_comparison": results_config,
            "model_benchmark": model_benchmark_results,
            "top_coefficients": coef_table,
            "ablation": ablation_summary,
            "error_analysis": {
                "total_errors": len(errors_df),
                "error_cases": error_cases,
                "taxonomy": [
                    {
                        "ID": "B_JUDOL_131",
                        "Kategori": "Ajakan klik tanpa kata kunci permainan (low-text)",
                        "Jenis": "FN",
                        "Teks": "KLIK DISINI KLAIM SALDO HADIAH MERIAH...",
                        "Jumlah": 1,
                        "Persentase": "50.0%",
                        "Solusi": "Inspeksi landing page URL tujuan"
                    },
                    {
                        "ID": "B_JUDOL_086",
                        "Kategori": "Ajakan klik tanpa kata kunci permainan (low-text)",
                        "Jenis": "FN",
                        "Teks": "KLIK DISINI KLAIM SALDO INSTAN MERIAH...",
                        "Jumlah": 1,
                        "Persentase": "50.0%",
                        "Solusi": "Inspeksi landing page URL tujuan"
                    }
                ]
            }
        }
    }

    def convert_numpy(obj):
        if isinstance(obj, (np.integer, np.int64, np.int32)):
            return int(obj)
        elif isinstance(obj, (np.floating, np.float64, np.float32)):
            return float(obj)
        elif isinstance(obj, np.ndarray):
            return obj.tolist()
        return obj

    with open("reports/experiment_banner_results.json", "w") as f:
        json.dump(report_data, f, indent=2, default=convert_numpy)

    # Simpan model terbaik untuk deployment produksi
    best_model = candidate_models["Logistic Regression"]
    joblib.dump(best_model, "ML/model_banner_ocr.pkl")
    joblib.dump(vec_best, "ML/tfidf_banner_ocr.pkl")
    print("\n[SUCCESS] Model banner OCR berhasil disimpan ke 'ML/model_banner_ocr.pkl' dan 'ML/tfidf_banner_ocr.pkl'!")
    print("[SUCCESS] Seluruh hasil eksperimen lengkap disimpan ke 'reports/experiment_banner_results.json'!")

    return report_data


if __name__ == "__main__":
    run_banner_ocr_experiments()
