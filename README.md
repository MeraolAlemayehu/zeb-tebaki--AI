# ዘብ-AI
Defensive HTTP gateway: monitors traffic, scores risk with a concurrent ML service plus load signals, rate limits, and serves a live interactive dashboard.

## Quick Start

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install scikit-learn numpy joblib pandas pyarrow
python3 ml/train.py && python3 ml/serve.py &
python3 -m http.server 9000 --bind 127.0.0.1 &   # demo backend
cargo test && cargo run --release                # proxy :8080, dashboard 127.0.0.1:8081
```

- **Dashboard**: `http://127.0.0.1:8081` (default login: `admin` / `zeb-ai`, configurable via `DASHBOARD_USER` and `DASHBOARD_PASS`).
  - Live KPI cards (Severity, Detected Attack Type, RPS, ML Score, Latency, Error Rate), SVG trend chart, incident search/export, and pause/interval controls.
- **Traffic simulator**: `python3 tests/mixed.py`
- **Settings**: `UPSTREAM`, `ML_ADDR`, `LISTEN`, `CAPACITY_RPS`, `ENFORCE=1` (default is dry run), `ML_SAMPLES` (default `50000`).
- **Emergency off**: create a file named `DISABLE` in the working folder.
- Test only against your own machines.

## Offline Evaluation (CIC-IDS2017 / Parquet)

Evaluate `RandomForestClassifier`, `HistGradientBoostingClassifier`, `XGBClassifier` (optional), and `IsolationForest` on CIC-IDS2017 CSVs or Parquet collections:

```bash
python3 ml/train_cic.py --parquet "cic-collection (4).parquet" --sample 500000
# or with CSVs:
python3 ml/train_cic.py --train Wednesday-workingHours.pcap_ISCX.csv --test Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
```

## Kafka & ETL Pipeline

```bash
docker compose up -d
pip install kafka-python
python3 ml/etl.py --source file --input "cic-collection (4).parquet" --sample 50000
# or consume live metrics from Kafka:
python3 ml/etl.py --source kafka --bootstrap localhost:9092 --topic zeb-ai.metrics
```
