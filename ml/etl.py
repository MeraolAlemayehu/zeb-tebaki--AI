"""ETL pipeline for ዘብ-AI: Extract from Kafka or Parquet/CSV, Transform, Load to Parquet."""
import argparse, json, os
import numpy as np, pandas as pd

os.makedirs("ml/data", exist_ok=True)


def transform_df(d: pd.DataFrame) -> pd.DataFrame:
    d.columns = d.columns.str.strip()
    d = d.replace([np.inf, -np.inf], np.nan).dropna().drop_duplicates()
    if "Label" in d.columns:
        d["is_attack"] = (d["Label"].astype(str).str.strip().str.upper() != "BENIGN").astype(int)
    return d


def etl_file(src: str, out: str, sample: int) -> None:
    d = pd.read_parquet(src) if src.endswith(".parquet") else pd.read_csv(src, encoding="latin1", low_memory=False)
    if sample and len(d) > sample:
        d = d.sample(n=sample, random_state=42)
    d = transform_df(d)
    d.to_parquet(out, index=False)
    print(f"Loaded {len(d)} clean rows -> {out}")


def etl_kafka(bootstrap: str, topic: str, out: str, max_events: int) -> None:
    try:
        from kafka import KafkaConsumer
    except ImportError:
        raise SystemExit("Install kafka-python first: pip install kafka-python")

    consumer = KafkaConsumer(
        topic,
        bootstrap_servers=bootstrap,
        auto_offset_reset="earliest",
        value_deserializer=lambda v: json.loads(v.decode("utf-8")),
        consumer_timeout_ms=5000,
    )
    rows = []
    for msg in consumer:
        rows.append(msg.value)
        if len(rows) >= max_events:
            break
    if not rows:
        print("No events received from Kafka.")
        return
    d = transform_df(pd.DataFrame(rows))
    d.to_parquet(out, index=False)
    print(f"Loaded {len(d)} Kafka events -> {out}")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--source", choices=["file", "kafka"], default="file")
    p.add_argument("--input", default="cic-collection (4).parquet")
    p.add_argument("--output", default="ml/data/etl_clean.parquet")
    p.add_argument("--sample", type=int, default=100000)
    p.add_argument("--bootstrap", default="localhost:9092")
    p.add_argument("--topic", default="zeb-ai.metrics")
    p.add_argument("--max-events", type=int, default=10000)
    args = p.parse_args()

    if args.source == "kafka":
        etl_kafka(args.bootstrap, args.topic, args.output, args.max_events)
    else:
        etl_file(args.input, args.output, args.sample)
