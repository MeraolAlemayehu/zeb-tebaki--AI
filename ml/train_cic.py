"""Offline flow-level evaluation on CIC-IDS2017 CSVs or Parquet collections.
These models use flow features; the gateway cannot use them directly."""
import argparse, json, joblib, numpy as np, pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.metrics import confusion_matrix
from sklearn.model_selection import train_test_split

try:
    from xgboost import XGBClassifier
except ImportError:
    XGBClassifier = None

DROP_COLS = ["Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Timestamp", "ClassLabel"]

def clean(d):
    d.columns = d.columns.str.strip()
    d = d.replace([np.inf, -np.inf], np.nan).dropna().drop_duplicates()
    y = (d.pop("Label").astype(str).str.strip().str.upper() != "BENIGN").astype(int)
    d = d.drop(columns=DROP_COLS, errors="ignore")
    return d, y

def load_csvs(files):
    return clean(pd.concat([pd.read_csv(f, encoding="latin1", low_memory=False) for f in files]))

def load_parquet(path, sample):
    d = pd.read_parquet(path)
    if sample and len(d) > sample:
        d = d.sample(n=sample, random_state=42)
    return clean(d)

def report(y, p):
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    return {"precision": tp / max(tp + fp, 1), "recall": tp / max(tp + fn, 1),
            "false_positive_rate": fp / max(fp + tn, 1), "false_negative_rate": fn / max(fn + tp, 1)}

a = argparse.ArgumentParser()
a.add_argument("--train", nargs="+")
a.add_argument("--test", nargs="+")
a.add_argument("--parquet")
a.add_argument("--sample", type=int, default=200000)
args = a.parse_args()

if args.parquet:
    X_all, y_all = load_parquet(args.parquet, args.sample)
    X, T, y, ty = train_test_split(X_all, y_all, test_size=0.25, stratify=y_all, random_state=42)
elif args.train and args.test:
    if set(args.train) & set(args.test): a.error("train and test files must differ")
    X, y = load_csvs(args.train)
    T, ty = load_csvs(args.test)
    T = T[X.columns]
else:
    a.error("provide either --parquet <file> or --train <files> --test <files>")

models = [
    ("random_forest", RandomForestClassifier(n_estimators=200, max_depth=None, class_weight="balanced_subsample", n_jobs=-1, random_state=42)),
    ("hist_gradient_boosting", HistGradientBoostingClassifier(max_iter=300, max_depth=10, learning_rate=0.1, random_state=42)),
]
if XGBClassifier is not None:
    models.append(("xgboost", XGBClassifier(n_estimators=200, max_depth=6, random_state=42)))

out = {}
for name, m in models:
    out[name] = report(ty, m.fit(X, y).predict(T))
    joblib.dump(m, f"ml/cic_{name}.joblib")
iso = IsolationForest(random_state=42, contamination=0.02, n_jobs=-1).fit(X[y == 0])
out["isolation_forest"] = report(ty, (iso.predict(T) == -1).astype(int))
print(json.dumps(out, indent=2))
json.dump({"parquet": args.parquet, "train": args.train, "test": args.test, "sample": args.sample, "results": out}, open("ml/cic_results.json", "w"), indent=2)
