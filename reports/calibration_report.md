# Probability Calibration & Reliability Report (Research Gap 5)

**Objective**: Convert decision tree scores into mathematically grounded, trustworthy risk probabilities (0% - 100%).  
**Protocol**: Non-parametric Isotonic Regression on dedicated held-out calibration partition (33,000 URLs).  

---

## 1. Calibration Metrics Comparison

| Calibration Metric | Uncalibrated Raw Model | Post-Hoc Isotonic Calibrated | Relative Improvement |
|---|---|---|---|
| **Expected Calibration Error (ECE)** | **0.0185** | **0.0066** | **64.3% reduction** |
| **Brier Score Loss** | **0.1116** | **0.1111** | **0.5% improvement** |

---

## 2. Reliability Diagram Binned Distribution (10 Bins)

| Bin Range | Mean Confidence | Empirical Accuracy | Samples Count | Reliability Gap |
|---|---|---|---|---|
| [0.0 - 0.1] | 0.0418 | 0.0481 | 6,819 | 0.0063 |
| [0.1 - 0.2] | 0.1214 | 0.1180 | 2,618 | 0.0034 |
| [0.2 - 0.3] | 0.2247 | 0.2233 | 936 | 0.0014 |
| [0.3 - 0.4] | 0.3205 | 0.3123 | 7,162 | 0.0082 |
| [0.4 - 0.5] | 0.4643 | 0.4449 | 454 | 0.0194 |
| [0.5 - 0.6] | 0.5606 | 0.5557 | 1,355 | 0.0049 |
| [0.6 - 0.7] | 0.6599 | 0.6480 | 2,102 | 0.0119 |
| [0.7 - 0.8] | 0.7195 | 0.7434 | 830 | 0.0239 |
| [0.8 - 0.9] | 0.8730 | 0.8836 | 1,426 | 0.0106 |
| [0.9 - 1.0] | 0.9796 | 0.9829 | 9,298 | 0.0033 |
