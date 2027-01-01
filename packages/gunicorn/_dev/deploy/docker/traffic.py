import time
import urllib.error
import urllib.request

PATHS = ["/", "/hello?name=elastic", "/missing", "/boom", "/slow?s=0.1"]
while True:
    for p in PATHS:
        try:
            urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8000" + p, headers={"User-Agent": "system-test/1.0"}))
        except urllib.error.URLError:
            pass
    time.sleep(2)
