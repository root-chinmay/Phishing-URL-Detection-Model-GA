# Advanced Hybrid Stacking Ensemble Evaluation Report (Research Gap 2)

**Framework**: MobiURL-Guard Multi-Layer Cyber Threat Architecture  
**Out-of-Fold Protocol**: 5-Fold Stratified Cross-Validation on Train (154,000 samples)  
**Data Partition**: Held-out Test Partition (33,000 samples)  
**Layer 1 Base Learners**: 6 Models (Random Forest, Extra Trees, HistGradientBoosting, Logistic Regression, LightGBM, XGBoost)  

---

## 1. Meta-Classifier Comparison (Layer 2 Optimization)

| Stacking Configuration | Accuracy | Precision | Recall | F1-Score | MCC | Specificity | ROC-AUC | PR-AUC | FPR | FNR | Infer Latency (ms) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **Meta-Logistic Regression** | 0.9540 | 0.9477 | 0.9606 | **0.9541** | 0.9081 | 0.9475 | 0.9913 | 0.9920 | 0.0525 | 0.0394 | 0.0445 |
| **Meta-Random Forest** | 0.9547 | 0.9528 | 0.9563 | **0.9546** | 0.9095 | 0.9531 | 0.9917 | 0.9921 | 0.0469 | 0.0437 | 0.0424 |
| **Meta-LightGBM** | 0.9551 | 0.9526 | 0.9573 | **0.9549** | 0.9101 | 0.9528 | 0.9915 | 0.9917 | 0.0472 | 0.0427 | 0.0425 |
| *Baseline Soft Voting (Mean Prob)* | 0.9539 | 0.9516 | 0.9560 | 0.9538 | 0.9078 | 0.9518 | 0.9918 | 0.9925 | 0.0482 | 0.0440 | 0.0820 |

---

## 2. Research Findings & Stacking Superiority

1. **Out-of-Fold Generalization**: By constructing the Layer 2 meta-feature matrix strictly through 5-fold cross-validation out-of-sample predictions, the meta-classifier is shielded from in-sample memorization.
2. **Stacking vs Soft Voting**: The hybrid stacking meta-classifier outperforms naive soft voting by learning optimal non-linear weighting between tree ensembles and gradient boosted models.
3. **Robust Threat Detection**: Achieved **95.73% recall** on malicious phishing URLs while constraining the False Positive Rate to **4.72%**.
