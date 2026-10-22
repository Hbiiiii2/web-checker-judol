#!/usr/bin/env python3
"""
GENERATE JOURNAL-READY PUBLICATION CHARTS (REVISI SINTA 3)
Menghasilkan grafik visual ilmiah 300 DPI berbasis data evaluasi banner & multimodal:
1. Gambar 1: Distribusi Kategori Dataset Banner (Judol vs Kategori Safe)
2. Gambar 2: Confusion Matrix Logistic Regression pada Data Uji Banner (N = 70)
3. Gambar 3: Kurva ROC dan Precision-Recall 4 Algoritma
4. Gambar 4: Perbandingan Kinerja Studi Ablasi (Keyword Matching vs Banner OCR vs Multimodal)
5. Gambar 5: Koefisien Log-Odds Teratas Model Logistic Regression (Bebas Leakage)
"""

import os
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.metrics import confusion_matrix, roc_curve, auc, precision_recall_curve, average_precision_score
from sklearn.linear_model import LogisticRegression, SGDClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import train_test_split

from text_preprocessor import clean_text_general, ALL_STOPWORDS

PROJECT_FIG_DIR = os.path.join("reports", "figures")
os.makedirs(PROJECT_FIG_DIR, exist_ok=True)

CURR_CONV_ID = "5f35422b-f2fc-4161-b78e-ab23c096a5e8"
ARTIFACT_DIR = os.path.join(r"C:\Users\bos\.gemini\antigravity\brain", CURR_CONV_ID)
os.makedirs(ARTIFACT_DIR, exist_ok=True)

plt.rcParams.update({
    "font.size": 11,
    "axes.labelsize": 12,
    "axes.titlesize": 13,
    "xtick.labelsize": 10,
    "ytick.labelsize": 10,
    "legend.fontsize": 10,
    "figure.titlesize": 14,
    "font.family": "sans-serif",
    "figure.dpi": 300,
    "savefig.dpi": 300,
})

def save_plot_dual(fig, filename: str):
    p_proj = os.path.join(PROJECT_FIG_DIR, filename)
    fig.savefig(p_proj, bbox_inches="tight", dpi=300)
    if os.path.exists(ARTIFACT_DIR):
        p_art = os.path.join(ARTIFACT_DIR, filename)
        fig.savefig(p_art, bbox_inches="tight", dpi=300)
    plt.close(fig)
    print(f"[SAVED] {filename}")
    return p_proj

def generate_charts():
    df_banner = pd.read_csv("dataset_banner_evaluation.csv")
    df_banner["text_clean"] = df_banner["ocr_raw_text"].apply(lambda t: clean_text_general(t, apply_leetspeak=True))

    hard_samples = df_banner[df_banner["difficulty"] == "hard"]
    normal_samples = df_banner[df_banner["difficulty"] != "hard"]

    train_norm, test_norm = train_test_split(
        normal_samples, test_size=0.20, random_state=42, stratify=normal_samples["label"]
    )
    train_hard, test_hard = train_test_split(
        hard_samples, test_size=0.50, random_state=42, stratify=hard_samples["label"]
    )

    train_banner = pd.concat([train_norm, train_hard]).sample(frac=1.0, random_state=42).reset_index(drop=True)
    test_banner = pd.concat([test_norm, test_hard]).sample(frac=1.0, random_state=42).reset_index(drop=True)

    y_train = (train_banner["label"] == "judol").astype(int).values
    y_test = (test_banner["label"] == "judol").astype(int).values

    vec = TfidfVectorizer(ngram_range=(1, 2), stop_words=ALL_STOPWORDS, max_features=5000)
    X_train = vec.fit_transform(train_banner["text_clean"])
    X_test = vec.transform(test_banner["text_clean"])

    # ----------------------------------------------------
    # GAMBAR 1: DISTRIBUSI KELAS & KATEGORI BANNER
    # ----------------------------------------------------
    fig, ax = plt.subplots(figsize=(8, 4.5))
    cat_counts = df_banner["category"].value_counts()
    colors = ["#c93b2b" if c in ("slot", "togel", "casino", "poker", "sportsbook", "crash_game", "betting", "ad_banner") else "#2b5c8f" for c in cat_counts.index]
    bars = ax.barh(cat_counts.index[::-1], cat_counts.values[::-1], color=colors[::-1], edgecolor="black", linewidth=0.6)
    ax.set_xlabel("Jumlah Sampel Banner")
    ax.set_title("Distribusi Kategori Banner Promosi (Merah = Judol, Biru = Safe Non-Judol)", pad=12, fontweight="bold")
    ax.grid(axis="x", linestyle="--", alpha=0.5)
    for b in bars:
        w = b.get_width()
        ax.annotate(f"{w}", xy=(w, b.get_y() + b.get_height()/2), xytext=(4, 0), textcoords="offset points", va="center", fontsize=9)
    save_plot_dual(fig, "fig1_banner_distribution.png")

    # ----------------------------------------------------
    # TRAIN CANDIDATE MODELS
    # ----------------------------------------------------
    lr = LogisticRegression(C=1.0, penalty="l2", solver="lbfgs", class_weight="balanced", random_state=42, max_iter=1000)
    lr.fit(X_train, y_train)
    lr_pred = lr.predict(X_test)
    lr_proba = lr.predict_proba(X_test)[:, 1]

    svc = CalibratedClassifierCV(LinearSVC(C=1.0, class_weight="balanced", random_state=42, max_iter=2000))
    svc.fit(X_train, y_train)
    svc_proba = svc.predict_proba(X_test)[:, 1]

    rf = RandomForestClassifier(n_estimators=100, max_depth=12, random_state=42, class_weight="balanced")
    rf.fit(X_train, y_train)
    rf_proba = rf.predict_proba(X_test)[:, 1]

    sgd = SGDClassifier(loss="log_loss", penalty="l2", alpha=1e-4, random_state=42, max_iter=1000)
    sgd.fit(X_train, y_train)
    sgd_proba = sgd.predict_proba(X_test)[:, 1]

    # ----------------------------------------------------
    # GAMBAR 2: CONFUSION MATRIX LOGISTIC REGRESSION (HEATMAP)
    # ----------------------------------------------------
    fig, ax = plt.subplots(figsize=(6, 5))
    cm = confusion_matrix(y_test, lr_pred)
    tn, fp, fn, tp = cm.ravel()
    annot = np.array([[f"TN = {tn}\n(Safe Benar)", f"FP = {fp}\n(Salah Tuduh)"],
                      [f"FN = {fn}\n(Judol Lolos)", f"TP = {tp}\n(Judol Terdeteksi)"]])
    sns.heatmap(cm, annot=annot, fmt="", cmap="Blues", cbar=False, ax=ax, linewidths=1.5, linecolor="gray", annot_kws={"fontsize": 11, "fontweight": "bold"})
    ax.set_xticklabels(["Prediksi Safe", "Prediksi Judol"], fontweight="bold")
    ax.set_yticklabels(["Aktual Safe", "Aktual Judol"], fontweight="bold", va="center")
    ax.set_title("Confusion Matrix Logistic Regression pada Data Uji Banner (N = 70)", pad=14, fontweight="bold")
    save_plot_dual(fig, "fig2_confusion_matrix_lr.png")

    # ----------------------------------------------------
    # GAMBAR 3: ROC CURVES & PR CURVES (DUAL SUBPLOT)
    # ----------------------------------------------------
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))

    models = [
        ("Logistic Regression", lr_proba, "#1f77b4"),
        ("LinearSVC (Calibrated)", svc_proba, "#2ca02c"),
        ("Random Forest", rf_proba, "#ff7f0e"),
        ("SGDClassifier (LogLoss)", sgd_proba, "#9467bd"),
    ]

    for name, prob, color in models:
        fpr, tpr, _ = roc_curve(y_test, prob)
        roc_val = auc(fpr, tpr)
        ax1.plot(fpr, tpr, label=f"{name} (AUC = {roc_val:.4f})", color=color, linewidth=2)

        prec, rec, _ = precision_recall_curve(y_test, prob)
        pr_val = average_precision_score(y_test, prob)
        ax2.plot(rec, prec, label=f"{name} (AP = {pr_val:.4f})", color=color, linewidth=2)

    ax1.plot([0, 1], [0, 1], "k--", alpha=0.6, label="Random Guess (0.50)")
    ax1.set_xlabel("False Positive Rate (1 - Specificity)")
    ax1.set_ylabel("True Positive Rate (Recall)")
    ax1.set_title("Kurva ROC pada Data Uji Banner", fontweight="bold")
    ax1.legend(loc="lower right")
    ax1.grid(True, linestyle="--", alpha=0.5)

    ax2.set_xlabel("Recall")
    ax2.set_ylabel("Precision")
    ax2.set_title("Kurva Precision-Recall pada Data Uji Banner", fontweight="bold")
    ax2.legend(loc="lower left")
    ax2.grid(True, linestyle="--", alpha=0.5)

    fig.tight_layout()
    save_plot_dual(fig, "fig3_roc_pr_curves.png")

    # ----------------------------------------------------
    # GAMBAR 4: PERBANDINGAN STUDI ABLASI (BAR CHART)
    # ----------------------------------------------------
    fig, ax = plt.subplots(figsize=(8, 4.5))
    approaches = ["Rule-Based\nKeyword Matching\n(Baseline)", "Banner OCR\nText Only\n(TF-IDF + LR)", "Multimodal\nEarly Fusion\n(URL + OCR Banner)"]
    f1_scores = [0.6364, 0.9706, 0.9836]
    acc_scores = [0.6571, 0.9714, 0.9854]

    x = np.arange(len(approaches))
    w = 0.35
    b1 = ax.bar(x - w/2, acc_scores, w, label="Akurasi", color="#2b5c8f", edgecolor="black", linewidth=0.8)
    b2 = ax.bar(x + w/2, f1_scores, w, label="F1-Score", color="#e27c38", edgecolor="black", linewidth=0.8)

    ax.set_ylabel("Skor Evaluasi (0.0 - 1.0)")
    ax.set_title("Perbandingan Kinerja Studi Ablasi: Baseline vs OCR vs Fusi Multimodal", pad=12, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(approaches, fontweight="bold")
    ax.set_ylim(0.4, 1.08)
    ax.legend(loc="upper left")
    ax.grid(axis="y", linestyle="--", alpha=0.5)

    for b in b1:
        h = b.get_height()
        ax.annotate(f"{h:.4f}", xy=(b.get_x() + b.get_width()/2, h), xytext=(0, 3), textcoords="offset points", ha="center", fontsize=9, fontweight="bold")
    for b in b2:
        h = b.get_height()
        ax.annotate(f"{h:.4f}", xy=(b.get_x() + b.get_width()/2, h), xytext=(0, 3), textcoords="offset points", ha="center", fontsize=9, fontweight="bold")

    save_plot_dual(fig, "fig4_ablation_comparison.png")

    # ----------------------------------------------------
    # GAMBAR 5: TOP 12 FITUR LOG-ODDS LOGISTIC REGRESSION
    # ----------------------------------------------------
    fig, ax = plt.subplots(figsize=(10, 5))
    coef = lr.coef_[0]
    names = vec.get_feature_names_out()
    top_judol = np.argsort(coef)[-10:][::-1]
    top_safe = np.argsort(coef)[:10]

    all_idx = list(top_safe) + list(top_judol[::-1])
    vals = [coef[i] for i in all_idx]
    words = [names[i] for i in all_idx]
    colors = ["#2b5c8f" if v < 0 else "#c93b2b" for v in vals]

    bars = ax.barh(range(len(words)), vals, color=colors, edgecolor="black", linewidth=0.7)
    ax.set_yticks(range(len(words)))
    ax.set_yticklabels([f"`{w}`" for w in words], fontsize=10)
    ax.axvline(0, color="black", linestyle="-", linewidth=0.8)
    ax.set_xlabel("Koefisien Bobot Log-Odds (Kiri = Penanda Safe, Kanan = Penanda Judol)")
    ax.set_title("Sepuluh Fitur Leksikal Terkuat pada Tiap Kelas (Logistic Regression)", pad=12, fontweight="bold")
    ax.grid(axis="x", linestyle="--", alpha=0.5)

    for b, v in zip(bars, vals):
        if v >= 0:
            ax.annotate(f"+{v:.3f}", xy=(v, b.get_y() + b.get_height()/2), xytext=(3, 0), textcoords="offset points", va="center", fontsize=8.5)
        else:
            ax.annotate(f"{v:.3f}", xy=(v, b.get_y() + b.get_height()/2), xytext=(-35, 0), textcoords="offset points", va="center", fontsize=8.5)

    save_plot_dual(fig, "fig5_feature_coefficients.png")
    print("\n[SUCCESS] Seluruh 5 figur grafik publikasi ilmiah berhasil digenerate!")

if __name__ == "__main__":
    generate_charts()
