# Laporan Eksperimen Pelatihan & Evaluasi Model ML (Web Checker Judol)

Tanggal Eksekusi: **2026-10-16 22:16:12**  
Model Terpilih: **LogisticRegression** (Rank #1)

---

## 1. Ringkasan Model Terbaik (LogisticRegression)

- **Akurasi (Test Accuracy)**: **100.00%**
- **F1-Score (Weighted)**: **1.0000**
- **F1-Score (Macro)**: **1.0000**
- **ROC-AUC Score**: **1.0000**
- **Precision-Recall AUC (PR-AUC)**: **1.0000**
- **Waktu Inferensi**: **1.00 ms** per test batch

### Performa per Kelas:
| Kelas | Precision | Recall | F1-Score | Keterangan |
| :--- | :--- | :--- | :--- | :--- |
| **JUDOL** | 100.00% | 100.00% | 1.0000 | Daya tangkap situs judi online |
| **SAFE** | 100.00% | 100.00% | 1.0000 | Keamanan portal berita/resmi |

### Confusion Matrix:
- **True Positives (TP)**: 112 situs judol berhasil dijaring
- **False Positives (FP)**: 0 portal aman yang salah dituduh judol
- **True Negatives (TN)**: 114 portal aman lolos verifikasi
- **False Negatives (FN)**: 0 situs judol yang lolos

---

## 2. Leaderboard Komparasi Model

| Peringkat | Algoritma Model | CV F1-Score | Test F1 | Test Acc | Judol Recall | ROC-AUC | Waktu Latih |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| #1 | **LogisticRegression** (Pemenang) | 0.9967 | 1.0000 | 100.00% | 100.00% | 1.0000 | 13.97s |
| #2 | **LinearSVC (Calibrated)** | 0.9967 | 1.0000 | 100.00% | 100.00% | 1.0000 | 0.97s |
| #3 | **SGDClassifier (LogLoss)** | 0.9978 | 1.0000 | 100.00% | 100.00% | 1.0000 | 0.72s |
| #4 | **RandomForest** | 0.9900 | 0.9911 | 99.12% | 98.21% | 0.9999 | 48.79s |

---

## 3. Hyperparameter Terbaik Terpilih
```json
{
  "C": 5.0,
  "class_weight": "balanced",
  "penalty": "l2",
  "solver": "lbfgs"
}
```

---

## 4. Analisis Kesalahan (Error Analysis)
Total sampel salah klasifikasi pada Test Set: **0 sampel**.

> [!NOTE]
> Model mencapai pemisahan biner sempurna pada Test Set (0 False Positive, 0 False Negative).
