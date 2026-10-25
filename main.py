"""SecureFin - secure authentication & authorisation prototype (Flask over HTTPS).

    python main.py      ->  https://127.0.0.1:5000
"""
import logging

from app import config
from app.web import create_app
from app.web.tls import ensure_cert

logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(name)s %(levelname)s %(message)s")


def main() -> None:
    app = create_app()
    cert, key = ensure_cert()
    print(f"\n  SecureFin running at https://{config.HOST}:{config.PORT}")
    print("  (self-signed certificate: your browser will warn once - choose Advanced > Proceed)\n")
    # debug=False: the debugger would expose source code and a remote shell.
    app.run(host=config.HOST, port=config.PORT, ssl_context=(cert, key), debug=False)


if __name__ == "__main__":
    main()
