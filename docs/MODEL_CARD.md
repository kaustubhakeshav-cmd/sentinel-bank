# SENTINEL BANK — Model Card & NIST AI RMF Governance

- **Model Release:** `v1.0.0` (Feature Schema `1.0.0`)
- **Primary Unsupervised Detector:** `IsolationForest` (`n_estimators=250`, `max_samples=2048`, `RobustScaler`, `SimpleImputer(median)`)
- **Supporting Comparison Models:** `LocalOutlierFactor(n_neighbors=35, novelty=True)`, `RandomForestClassifier(n_estimators=180, class_weight="balanced")`, and Statistical Rolling Median/MAD z-score.
- **Training Dataset:** `sentinel_synthetic_v1` (`50,000` chronological transactions across `450` customer cohorts, `2.5%` anomaly prevalence across 6 labeled scenarios). External CSV adapters provided for Kaggle ULB, IEEE-CIS, PaySim (excluding balance leakage), and BankSim.
- **Chronological Partitioning:** `35,000` Training (70%) / `7,500` Validation (15%) / `7,500` Held-out Test (15%). Unsupervised models fitted strictly on benign training-window transactions.

## Held-Out Chronological Test Metrics (`n = 7,500`, `214` positives)

| Algorithm | Precision | Recall | F1-Score | PR-AUC | ROC-AUC | False Positive Rate | Confusion Matrix (TN/FP/FN/TP) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Isolation Forest (Primary)** | 0.8565 | 0.8925 | 0.8741 | 0.9474 | 0.9987 | 0.004392 | 7254 / 32 / 23 / 191 |
| **Local Outlier Factor (Novelty)** | 0.3333 | 0.6075 | 0.4305 | 0.5907 | 0.9411 | 0.035685 | 7026 / 260 / 84 / 130 |
| **Random Forest (Supervised Ref.)** | 1.0000 | 0.9626 | 0.9810 | 1.0000 | 1.0000 | 0.000000 | 7286 / 0 / 8 / 206 |
| **Statistical MAD Baseline** | 0.9119 | 0.9673 | 0.9388 | 0.9814 | 0.9995 | 0.002745 | 7266 / 20 / 7 / 207 |

## Limitations & Responsible AI (NIST AI RMF)
1. **Not Proof of Fraud:** Normalized scores `[0, 1]` measure isolation depth / deviation from prior behaviour, not calibrated fraud probability or criminal intent.
2. **Sparse History Guard:** Customers with `< 5` prior transactions receive `insufficient_history` warnings (demonstrated explicitly in the `FOREN.pptx` ₹1,000–₹2,000 vs ₹80,000 walkthrough).
3. **Synthetic Scope:** Metrics reflect the synthetic simulation generator; production banking requires bank-approved historical validation and periodic drift monitoring.
4. **Human-in-the-Loop:** High-risk scores route to the Analyst Intelligence Lab and Cyber Forensics Centre; false-positive decisions create audited records without overwriting immutable model outputs.
