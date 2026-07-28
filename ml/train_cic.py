"""Offline flow-level evaluation on CIC-IDS2017 MachineLearningCVE CSVs.
Train and test on DIFFERENT files, e.g. train Wednesday (DoS), test Friday DDoS.
These models use flow features; the gateway cannot use them."""
import argparse, json, joblib, numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import confusion_matrix
from xgboost import XGBClassifier

def load(files):
    d = pd.concat([pd.read_csv(f, encoding="latin1", low_memory=False) for f in files])
    d.columns = d.columns.str.strip()
    d = d.replace([np.inf, -np.inf], np.nan).dropna().drop_duplicates()
    y = (d.pop("Label").str.strip() != "BENIGN").astype(int)
    # identifiers would let a model memorise the lab setup
    d = d.drop(columns=["Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Timestamp"], errors="ignore")
    return d, y

def report(y, p):
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    return {"precision": tp / max(tp + fp, 1), "recall": tp / max(tp + fn, 1),
            "false_positive_rate": fp / max(fp + tn, 1), "false_negative_rate": fn / max(fn + tp, 1)}

a = argparse.ArgumentParser()
a.add_argument("--train", nargs="+", required=True)
a.add_argument("--test", nargs="+", required=True)
args = a.parse_args()
if set(args.train) & set(args.test): a.error("train and test files must differ")
X, y = load(args.train)
T, ty = load(args.test)
T = T[X.columns]
out = {}
for name, m in [("random_forest", RandomForestClassifier(n_estimators=100, max_depth=16, n_jobs=-1, random_state=42)),
                ("xgboost", XGBClassifier(n_estimators=200, max_depth=6, random_state=42))]:
    out[name] = report(ty, m.fit(X, y).predict(T))
    joblib.dump(m, f"ml/cic_{name}.joblib")
iso = IsolationForest(random_state=42, contamination=0.02).fit(X[y == 0])
out["isolation_forest"] = report(ty, (iso.predict(T) == -1).astype(int))
print(json.dumps(out, indent=2))
json.dump({"train": args.train, "test": args.test, "results": out}, open("ml/cic_results.json", "w"), indent=2)
