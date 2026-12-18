import sqlite3
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import classification_report, confusion_matrix

# 1. Load NSL-KDD Dataset directly (no manual download needed to start)
url = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/KDDTrain%2B.txt"
columns = [
    'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
    'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
    'num_compromised', 'root_shell', 'su_attempted', 'num_root', 'num_file_creations',
    'num_shells', 'num_access_files', 'num_outbound_cmds', 'is_host_login',
    'is_guest_login', 'count', 'srv_count', 'serror_rate', 'srv_serror_rate',
    'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate',
    'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
    'dst_host_same_srv_rate', 'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
    'dst_host_srv_diff_host_rate', 'dst_host_serror_rate', 'dst_host_srv_serror_rate',
    'dst_host_rerror_rate', 'dst_host_srv_rerror_rate', 'attack_type', 'difficulty'
]

print("Loading network traffic logs...")
df = pd.read_csv(url, names=columns)
df['is_attack'] = df['attack_type'].apply(lambda x: 0 if x == 'normal' else 1)

# 2. SQL Security Investigation (In-Memory SQLite)
conn = sqlite3.connect(':memory:')
df.to_sql('network_logs', conn, index=False, if_exists='replace')

sql_query = """
SELECT 
    protocol_type,
    COUNT(*) AS total_packets,
    SUM(is_attack) AS malicious_packets,
    ROUND(100.0 * SUM(is_attack) / COUNT(*), 2) AS attack_rate_pct
FROM network_logs
GROUP BY protocol_type
ORDER BY attack_rate_pct DESC;
"""
print("\n--- SQL Protocol Vulnerability Summary ---")
print(pd.read_sql(sql_query, conn))

# 3. Feature Preprocessing
features = ['duration', 'protocol_type', 'service', 'flag', 'src_bytes', 
            'dst_bytes', 'count', 'srv_count', 'serror_rate', 'same_srv_rate']
X = pd.get_dummies(df[features], drop_first=True)
y = df['is_attack']

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, random_state=42)

# 4. Supervised Model: Random Forest (Known Attack Signatures)
rf = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
rf.fit(X_train, y_train)
rf_preds = rf.predict(X_test)

print("\n--- Random Forest (Known Signatures) Report ---")
print(classification_report(y_test, rf_preds, target_names=['Normal', 'Attack']))

# 5. Unsupervised Model: Isolation Forest (Zero-Day Anomaly Detection)
iso = IsolationForest(contamination=0.45, random_state=42, n_jobs=-1)
iso_preds = np.where(iso.fit_predict(X_test) == -1, 1, 0)

print("\n--- Isolation Forest (Zero-Day Anomaly) Report ---")
print(classification_report(y_test, iso_preds, target_names=['Normal', 'Attack']))

# 6. Export Feature Importance Chart for GitHub README
importances = pd.Series(rf.feature_importances_, index=X.columns).nlargest(8)
plt.figure(figsize=(9, 5))
sns.barplot(x=importances.values, y=importances.index, palette="viridis")
plt.title("Top Network Features Driving Intrusion Detection")
plt.xlabel("Relative Importance Score")
plt.tight_layout()
plt.savefig("feature_importance.png", dpi=300)
print("\nSaved 'feature_importance.png' for your GitHub README.")