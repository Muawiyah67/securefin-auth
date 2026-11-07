"""TC-08: send 12 failed logins in a few seconds and print the HTTP status of each.

Run from the project folder while the app is running:

    python scripts/flood_test.py          (Windows / default port 5000)
    python scripts/flood_test.py 5001     (macOS, where the app uses port 5001)

Expected with the default rate limit of 10 per minute: attempts 1-10 -> 401, attempts 11-12 -> 429.
Your own IP is blocked for about a minute afterwards. Uses only the Python standard library.
"""
import http.cookiejar
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

def main() -> None:
    port = sys.argv[1] if len(sys.argv) > 1 else "5000"
    base = f"https://127.0.0.1:{port}"

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE          # the prototype uses a self-signed certificate
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        urllib.request.HTTPSHandler(context=ctx),
    )

    html = opener.open(base + "/login").read().decode()
    token = re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)
    body = urllib.parse.urlencode(
        {"csrf_token": token, "username": "nobody", "password": "wrong-password-1"}
    ).encode()

    print(f"TC-08 flood test against {base}  ({datetime.now():%Y-%m-%d %H:%M:%S})")
    for i in range(1, 13):
        request = urllib.request.Request(base + "/login", data=body, headers={"Referer": base + "/login"})
        try:
            status = opener.open(request).status
        except urllib.error.HTTPError as err:
            status = err.code
        print(f"attempt {i:>2} -> HTTP {status}")


if __name__ == "__main__":
    main()