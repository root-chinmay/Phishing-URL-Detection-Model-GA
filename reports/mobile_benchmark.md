# Mobile Edge Performance & Latency Benchmark Report (Gaps 7 & 11)

**Framework**: MobiURL-Guard Lightweight Edge Detection Engine  
**Hardware Evaluated**: Host CPU (Multi-core x86_64, portable to ARM64 Android)  
**Evaluated Artifact**: `models/exported/student_model.json` (Pure-Python Zero-Dependency JSON Tree)  

---

## 1. Edge Footprint & Compression Metrics

| Metric | Heavy Stacking Teacher Model | Distilled Student JSON Model | Optimization Advantage |
|---|---|---|---|
| **Storage / Disk Size** | **35,875.6 KB** (35.03 MB) | **137.17 KB** | **99.6% reduction** |
| **RAM Footprint (Estimated)** | ~45.0 MB | **< 2.5 MB** | Lightweight for low-RAM mobile devices |
| **Dependency Requirement** | Scikit-learn, XGBoost, LightGBM | **Zero C-Extensions / Pure Python Interpreter** | 100% Android Kivy compatible |

---

## 2. Real-Time Inference Latency Profiling

| Inference Stage | Metric | Measured Value | Mobile User Experience Assessment |
|---|---|---|---|
| **Pure Decision Tree Traversal** | Mean Latency per URL | **0.0011 ms** (1.1 µs) | Instantaneous (<1 microsecond / step) |
| **Pure Decision Tree Throughput** | Evaluations / Second | **932,140 URLs/sec** | Extreme batch scanning speed |
| **Full End-to-End Pipeline** | Mean Latency (Lexical + Entropy + Unicode + Inference) | **5.39 ms** | Seamless (imperceptible to human user) |
| **End-to-End Median (P50)** | Median Latency | **5.04 ms** | Real-time browser/SMS intercept |
| **End-to-End P95** | 95th Percentile Latency | **9.84 ms** | Well within 50ms mobile SLA |
| **End-to-End P99** | 99th Percentile Tail Latency | **11.84 ms** | Upper-bound safety constraint |

---

## 3. Two-Stage Real-Time Architecture (Research Gap 7)

1. **Stage A (Microsecond Lexical & Student Screen)**: Evaluates the static URL string using the zero-dependency pure-Python tree in `0.0011 ms`. If the conformal prediction set is singleton `{Legitimate}` or `{Malicious}` with low uncertainty, Stage A returns immediately.
2. **Stage B (Advanced Explanatory & Redirect Diagnostic)**: Activated only when conformal prediction signals ambiguity `{Legitimate, Malicious}` or when the user requests detailed explainability breakdown.
