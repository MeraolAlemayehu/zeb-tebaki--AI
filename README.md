# ዘብ-AI
Defensive HTTP gateway: monitors traffic, scores risk with a model plus load signals, rate limits.

    pip install scikit-learn numpy joblib
    python3 ml/train.py && python3 ml/serve.py &
    python3 -m http.server 9000 --bind 127.0.0.1 &   # demo backend, run in an empty folder
    cargo test && cargo run --release                # proxy :8080, dashboard 127.0.0.1:8081

Settings: UPSTREAM, ML_ADDR, LISTEN, CAPACITY_RPS, ENFORCE=1 (default is dry run).
Emergency off: create a file named DISABLE in the working folder.
Test only against your own machines.

## Not built yet
Tokio/Axum, React, XGBoost, autoencoder, Isolation Forest, public datasets, databases,
Prometheus/Grafana, Docker, API authentication, LLM incident reports, POST bodies, P95/P99, benchmarks.
The training data is synthetic.

## Real data (CIC-IDS2017)
Download MachineLearningCSV.zip from the University of New Brunswick (UNB) site and cite the dataset.

    pip install pandas xgboost
    python3 ml/train_cic.py --train Wednesday-workingHours.pcap_ISCX.csv --test Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv

This is a separate offline experiment and does not change the gateway's model.