from http.server import BaseHTTPRequestHandler, HTTPServer
import joblib, numpy as np

model = joblib.load("ml/model.joblib")  # load only model files you trained yourself

class H(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            x = np.array([float(v) for v in self.rfile.read(min(int(self.headers["Content-Length"]), 512)).split(b",")])
            assert x.shape == (6,) and np.isfinite(x).all()
        except Exception:
            return self.send_error(400)
        self.send_response(200); self.end_headers()
        self.wfile.write(str(model.predict_proba([x])[0][1]).encode())
    def log_message(self, *a): pass

HTTPServer(("127.0.0.1", 8500), H).serve_forever()
