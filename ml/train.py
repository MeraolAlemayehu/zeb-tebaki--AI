"""Trains on SYNTHETIC windows: shows the pipeline works, not real-world accuracy."""
import os
import joblib, numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split

rng = np.random.default_rng(42)
n_total = int(os.environ.get("ML_SAMPLES", "50000"))
n_norm = n_total // 2
n_spike = n_total // 6
n_flood = n_total - n_norm - n_spike

def make(n, *ranges):  # rps, clients, top share, latency ms, error rate, path diversity
    return np.column_stack([rng.uniform(*r, n) for r in ranges])

# Overlapping ranges + Gaussian noise so the decision boundary is non-trivial
normal = make(n_norm, (.2, 90), (1, 120), (.02, .9), (1, 300), (0, .08), (.002, 1))
spike = make(n_spike, (40, 900), (50, 500), (.002, .25), (1, 500), (0, .12), (.002, .8))
flood = make(n_flood, (35, 900), (1, 60), (.25, 1), (1, 2000), (0, .6), (.0002, .15))

X = np.vstack([normal, spike, flood])
X += rng.normal(0, [5.0, 3.0, 0.03, 15.0, 0.015, 0.02], size=X.shape)
X = np.clip(X, 0.0, None)
y = np.r_[np.zeros(n_norm + n_spike), np.ones(n_flood)]

a, b, ya, yb = train_test_split(X, y, test_size=.25, stratify=y, random_state=42)
m = RandomForestClassifier(n_estimators=100, max_depth=12, n_jobs=-1, random_state=42).fit(a, ya)
print(classification_report(yb, m.predict(b), digits=3))
joblib.dump(m, "ml/model.joblib")
