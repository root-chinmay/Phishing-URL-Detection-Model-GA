# Multi-Model Baseline Evaluation Report (Layer 1)

**Framework**: MobiURL-Guard Cyber Defense Engine  
**Dataset**: `data/raw/dataset.csv` (Stratified 220,000 URLs)  
**Partitioning**: 70% Train (154,000) / 15% Held-out Calibration (33,000) / 15% Test (33,000)  
**Features**: 42 Extended Lexical, Structural, Entropy, Brand & Char N-gram TF-IDF Indicators  

---

## 1. Comprehensive Performance Benchmark

| Model Architecture | Accuracy | Precision | Recall | F1-Score | MCC | Specificity | ROC-AUC | PR-AUC | FPR | FNR | Train (ms) | Infer (ms/sample) | Size (KB) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **Logistic Regression** | 0.9499 | 0.9486 | 0.9508 | **0.9497** | 0.8998 | 0.9490 | 0.9893 | 0.9901 | 0.0510 | 0.0492 | 971.59 | 0.0005 | 2.19 |
| **Decision Tree** | 0.9487 | 0.9488 | 0.9480 | **0.9484** | 0.8974 | 0.9494 | 0.9828 | 0.9814 | 0.0506 | 0.0520 | 2681.99 | 0.0003 | 153.69 |
| **Random Forest** | 0.9535 | 0.9506 | 0.9561 | **0.9534** | 0.9069 | 0.9508 | 0.9910 | 0.9918 | 0.0492 | 0.0439 | 8972.32 | 0.0046 | 17249.95 |
| **Extra Trees** | 0.9533 | 0.9481 | 0.9586 | **0.9533** | 0.9066 | 0.9480 | 0.9910 | 0.9918 | 0.0520 | 0.0414 | 8273.84 | 0.0024 | 10089.64 |
| **HistGradientBoosting** | 0.9548 | 0.9532 | 0.9562 | **0.9547** | 0.9097 | 0.9535 | 0.9918 | 0.9924 | 0.0465 | 0.0438 | 2641.44 | 0.0025 | 584.71 |
| **XGBoost** | 0.9550 | 0.9530 | 0.9568 | **0.9549** | 0.9101 | 0.9533 | 0.9920 | 0.9926 | 0.0467 | 0.0432 | 3376.86 | 0.0009 | 2249.01 |
| **LightGBM** | 0.9550 | 0.9529 | 0.9569 | **0.9549** | 0.9100 | 0.9531 | 0.9919 | 0.9925 | 0.0469 | 0.0431 | 1362.77 | 0.0025 | 2024.46 |

---

## 2. Key Observations
1. **Tree Ensembles**: Random Forest, Extra Trees, and LightGBM capture high-order non-linear feature interactions (such as brand impersonation flags combined with high entropy and punycode prefixes).
2. **Inference Latency Trade-Off**: Single decision trees and linear models achieve microsecond-level latency (<0.02ms), whereas deep gradient boosting trees require ~0.05-0.12ms per sample.
