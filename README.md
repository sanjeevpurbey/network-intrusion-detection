# Automated Network Intrusion & Anomaly Detection System

## Overview
A hybrid Python, SQL, and Machine Learning pipeline built to analyze NSL-KDD network packet logs, identify malicious traffic patterns (DoS, Probe, Brute Force), and detect zero-day anomalies while evaluating false-positive trade-offs for Security Operations Center (SOC) workflows.

## SQL Protocol Investigation
Loaded raw packet logs into SQLite to aggregate attack rates across transport protocols:

| Protocol | Total Packets | Malicious Packets | Attack Rate (%) |
| :--- | :---: | :---: | :---: |
| **ICMP** | 8,291 | 6,982 | 84.21% |
| **TCP** | 102,689 | 49,089 | 47.80% |
| **UDP** | 14,993 | 2,559 | 17.07% |

* **Key Finding:** ICMP showed the highest attack concentration (84.21%), reflecting heavy abuse in scanning and flood attacks, while TCP accounted for the largest absolute volume of malicious packets (49,089).

![Top Features](feature_importance.png)

## Model Performance
| Model Approach | Primary Use Case | Precision (Attack) | Recall (Attack) | F1-Score |
| :--- | :--- | :---: | :---: | :---: |
| **Random Forest** | Known Attack Signatures | 1.00 | 1.00 | 1.00 |
| **Isolation Forest** | Unsupervised / Zero-Day Anomalies | 0.66 | 0.63 | 0.64 |

*(Note: High Random Forest scores reflect strong performance on known signatures within the same dataset distribution; Isolation Forest provides a label-free baseline for unknown/zero-day anomalies.)*

## How to Run
```bash
pip install pandas numpy scikit-learn matplotlib seaborn
python intrusion_detection.py