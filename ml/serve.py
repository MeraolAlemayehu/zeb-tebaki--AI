from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import joblib, numpy as np

model = joblib.load("ml/model.joblib")  # load only model files you trained yourself

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
        else:
            self.send_error(404)

    def do_POST(self):
        try:
            length = min(int(self.headers.get("Content-Length", 0)), 512)
            x = np.fromstring(self.rfile.read(length).decode("ascii"), sep=",", dtype=np.float64)
            assert x.shape == (6,) and np.isfinite(x).all()
        except Exception:
            return self.send_error(400)
        prob = float(model.predict_proba(x.reshape(1, 6))[0, 1])
        self.send_response(200)
        self.end_headers()
        self.wfile.write(f"{prob:.6f}".encode("ascii"))

    def log_message(self, *a): pass

class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

if __name__ == "__main__":
    host = os.environ.get("ML_HOST", "127.0.0.1")
    port = int(os.environ.get("ML_PORT", "8500"))
    Server((host, port), H).serve_forever()
