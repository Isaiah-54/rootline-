"""Probe v4: can VM Chromium reach the live site + wallet proxy via the egress proxy?
Also probes the localhost flow page (what the recording browser will actually show).
Credentials are read from the environment only, never printed or written.
Screenshots to v4/probe/."""
import os, json
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright

EXE = "/home/hatch/.cache/ms-playwright/chromium_headless_shell-1248/chrome-headless-shell-linux64/chrome-headless-shell"
LOCAL = "http://127.0.0.1:8901"
LIVE = "https://isaiah-54.github.io/rootline-"
OUT = "/home/hatch/workspace/rootline/demo/work/v4/probe"
os.makedirs(OUT, exist_ok=True)

def proxy_cfg():
    raw = os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY") or ""
    u = urlparse(raw)
    if not u.hostname:
        return None
    return {"server": f"{u.scheme}://{u.hostname}:{u.port or 3128}",
            "username": u.username, "password": u.password,
            "bypass": "localhost,127.0.0.1"}

def dump_flow(pg, label):
    pg.wait_for_timeout(9000)
    mode = pg.text_content("#flowModeLine") or ""
    rev = pg.text_content("#flowRevocation") or ""
    print(f"[{label}] mode line: {mode[:220]}")
    print(f"[{label}] revocation div: {rev[:260]}")
    print(f"[{label}] step6 text present: {'Revocation kills the branch' in pg.evaluate('document.body.innerText')}")
    print(f"[{label}] LIVE badges on page: {pg.evaluate('document.body.innerText').count('LIVE')}")

with sync_playwright() as pw:
    # 1. localhost, no proxy (the v3 approach)
    b = pw.chromium.launch(executable_path=EXE, args=["--no-sandbox", "--disable-gpu", "--force-device-scale-factor=1"])
    ctx = b.new_context(viewport={"width": 1280, "height": 720})
    pg = ctx.new_page()
    pg.goto(LOCAL + "/app/flow.html", wait_until="domcontentloaded", timeout=60000)
    dump_flow(pg, "localhost flow")
    pg.screenshot(path=os.path.join(OUT, "flow_localhost.png"))
    ctx.close()
    b.close()

    # 2. live site via the egress proxy
    cfg = proxy_cfg()
    print("proxy configured:", bool(cfg))
    b = pw.chromium.launch(executable_path=EXE, args=["--no-sandbox", "--disable-gpu", "--force-device-scale-factor=1"])
    ctx = b.new_context(viewport={"width": 1280, "height": 720}, proxy=cfg)
    pg = ctx.new_page()
    try:
        pg.goto(LIVE + "/app/flow.html", wait_until="domcontentloaded", timeout=60000)
        dump_flow(pg, "LIVE github flow")
        pg.screenshot(path=os.path.join(OUT, "flow_live.png"))
    except Exception as e:
        print("LIVE flow FAILED:", str(e)[:200])
    try:
        pg.goto("https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dhash=59dfcb23f82784669884ea56a567981dbb948d57dc3070dbe074f450f245094f",
                wait_until="domcontentloaded", timeout=60000)
        pg.wait_for_timeout(8000)
        txt = pg.evaluate("document.body.innerText")[:400]
        print("CCDScan tx page text:", repr(txt))
        pg.screenshot(path=os.path.join(OUT, "ccdscan_revocation.png"))
    except Exception as e:
        print("CCDScan FAILED:", str(e)[:200])
    ctx.close()
    b.close()
print("PROBE DONE")
