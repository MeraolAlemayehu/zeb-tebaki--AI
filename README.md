# ዘብ-AI
Defensive HTTP gateway: monitors traffic, scores risk with a model plus load signals, rate limits.

    pip install scikit-learn numpy joblib
    python3 ml/train.py && python3 ml/serve.py &
    python3 -m http.server 9000 --bind 127.0.0.1 &   # demo backend, run in an empty folder
    cargo test && cargo run --release                # proxy :8080, dashboard 127.0.0.1:8081
