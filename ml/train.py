"""Trains on SYNTHETIC windows: shows the pipeline works, not real-world accuracy."""
import joblib, numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split

rng = np.random.default_rng(42)
def make(n, *ranges):  # rps, clients, top share, latency ms, error rate, path diversity
    return np.column_stack([rng.uniform(*r, n) for r in ranges])

normal = make(1500, (.2, 60), (1, 80), (.02, 1), (1, 200), (0, .05), (.002, 1))
spike = make(500, (60, 900), (80, 500), (.002, .1), (1, 400), (0, .08), (.002, .8))
flood = make(1000, (50, 900), (1, 30), (.4, 1), (1, 2000), (0, .6), (.0002, .08))
X = np.vstack([normal, spike, flood])
y = np.r_[np.zeros(2000), np.ones(1000)]
a, b, ya, yb = train_test_split(X, y, test_size=.25, stratify=y, random_state=42)
m = RandomForestClassifier(n_estimators=50, max_depth=8, random_state=42).fit(a, ya)
print(classification_report(yb, m.predict(b), digits=3))
joblib.dump(m, "ml/model.joblib")
