"""Entry point:  python app.py   ->  http://127.0.0.1:5000"""
import os
import sys

from webapp import create_app

app = create_app()

if __name__ == "__main__":
    host = os.environ.get("NTA_HOST", "127.0.0.1")
    port = int(os.environ.get("NTA_PORT", "5000"))
    if host not in ("127.0.0.1", "localhost", "::1") and not app.config["ACCESS_KEY"]:
        sys.exit("Refusing to listen on a non-local address without NTA_ACCESS_KEY set.")
    app.run(host=host, port=port, debug=False, threaded=True)   # never enable debug: it allows remote code execution
