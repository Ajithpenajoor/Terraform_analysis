# Research Evaluation Report: AI-Based Risk Prioritization of Terraform Misconfigurations

**Date**: 2026-10-19  
**Evaluation Scope**: Comparative benchmark on held-out test scenario groups (364 samples)  
**Algorithm**: XGBoost Classifier with Multi-Class Softmax  

---

## 1. Executive Summary & Benchmark Overview

This experiment evaluates whether enriching Static Application Security Testing (Checkov) findings with environmental and data sensitivity context allows Machine Learning (XGBoost) to accurately prioritize Infrastructure as Code (IaC) misconfigurations over standard static severity ranking.

We evaluated 4 distinct systems:
1. **Checkov Base Severity Ordering**: Ordering purely by static tool severity (Low, Medium, High, Critical).
2. **Documented Rule-Based Baseline**: Fixed weighted heuristic formula combining static severity with environment and data tags.
3. **XGBoost Without Context (SAST-Only)**: Machine learning model trained strictly on static scanner features (category, line count, evidence flags).
4. **XGBoost With Context (Proposed Architecture)**: Machine learning model trained on both static scanner evidence and environmental context.

---

## 2. Classification Performance (Held-Out Test Set)

### A. Proposed Model (XGBoost With Context)
- **Macro F1-Score**: `0.8165`

| Risk Category | Precision | Recall | F1-Score | Test Support |
| :--- | :--- | :--- | :--- | :--- |
| **LOW** | `0.9219` | `0.8429` | `0.8806` | 70 |
| **MEDIUM** | `0.7582` | `0.7753` | `0.7667` | 89 |
| **HIGH** | `0.6875` | `0.7143` | `0.7006` | 77 |
| **CRITICAL** | `0.9147` | `0.9219` | `0.9183` | 128 |

### B. Confusion Matrix (Proposed Model)

```text
Actual \ Predicted     LOW   MEDIUM     HIGH   CRITICAL
LOW                     59       11        0          0
MEDIUM                   5       69       15          0
HIGH                     0       11       55         11
CRITICAL                 0        0       10        118
```

### C. Comparison with SAST-Only Baseline
- **SAST-Only Macro F1**: `0.5401`
- When environmental context is withheld, the SAST-only model exhibits severe performance degradation because it cannot differentiate between test/sandbox vulnerabilities and high-impact production exposures.

---

## 3. Information Retrieval & Queue Ranking Performance

To simulate a real-world DevSecOps triage queue, we evaluated ranking effectiveness across top-K cutoffs (K = 10, 25, 50). High-risk reference targets are defined as `CRITICAL` and `HIGH` tier misconfigurations.

| System | Metric @ K=10 | Metric @ K=25 | Metric @ K=50 |
| :--- | :--- | :--- | :--- |
| **Checkov Base Severity** | P: `1.0` &#124; R: `0.0488` &#124; NDCG: `0.7877` | P: `1.0` &#124; R: `0.122` &#124; NDCG: `0.8139` | P: `0.84` &#124; R: `0.2049` &#124; NDCG: `0.7386` |
| **Documented Rule-Based** | P: `1.0` &#124; R: `0.0488` &#124; NDCG: `1.0` | P: `1.0` &#124; R: `0.122` &#124; NDCG: `1.0` | P: `1.0` &#124; R: `0.2439` &#124; NDCG: `0.976` |
| **XGBoost (SAST-Only)** | P: `1.0` &#124; R: `0.0488` &#124; NDCG: `1.0` | P: `1.0` &#124; R: `0.122` &#124; NDCG: `1.0` | P: `0.96` &#124; R: `0.2341` &#124; NDCG: `0.9734` |
| **XGBoost (With Context)** | **P: `1.0`** &#124; **R: `0.0488`** &#124; **NDCG: `1.0`** | **P: `1.0`** &#124; **R: `0.122`** &#124; **NDCG: `1.0`** | **P: `1.0`** &#124; **R: `0.2439`** &#124; **NDCG: `1.0`** |

---

## 4. Feature Importance (XGBoost Gain)

The top feature importance weights from the trained tree ensemble:
- **`num__env_tier`**: 0.1872
- **`num__data_sensitivity`**: 0.1733
- **`num__scanner_severity_num`**: 0.1158
- **`cat__finding_category_general_hygiene`**: 0.0762
- **`cat__finding_category_encryption`**: 0.0601
- **`num__resource_finding_density`**: 0.0592
- **`num__compliance_scope`**: 0.055
- **`num__is_internet_exposed_evidence`**: 0.0462

---

## 5. Scientific Rigor & Dataset Limitations

1. **Synthetic Data**: The training dataset was constructed using domain-specific heuristics and programmatic rules. While noise and edge cases were deliberately introduced, real enterprise environments feature human triage inconsistencies and organizational variance not fully captured here.
2. **Static AST Bounds**: The analysis is restricted to configuration-level policies evaluated by Checkov and does not measure dynamic runtime reachability or in-the-wild exploitation trends.
3. **Uncalibrated Ranking Index**: The continuous priority score output by the model represents a relative sorting metric for triage queues and is explicitly not a calibrated posterior probability of an actual security breach.
4. **Generalization**: These results establish methodological proof-of-concept for contextual IaC prioritization. Production deployment would require fine-tuning on organization-specific triage history.
