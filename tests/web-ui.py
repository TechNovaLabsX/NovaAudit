"""Run with Playwright installed and CHROMIUM_PATH set to its executable."""
import json, os, threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[1]
with ThreadingHTTPServer(("127.0.0.1",0),partial(SimpleHTTPRequestHandler,directory=ROOT/"web")) as server:
    threading.Thread(target=server.serve_forever,daemon=True).start()
    with sync_playwright() as p:
        browser=p.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"),args=["--no-sandbox"])
        for width in (390,1280):
            page=browser.new_page(viewport={"width":width,"height":940},accept_downloads=True)
            requests=[]; errors=[]
            page.on("request",lambda req:requests.append(req.url))
            page.on("pageerror",lambda error:errors.append(str(error)))
            page.goto(f"http://127.0.0.1:{server.server_port}/",wait_until="networkidle")
            assert len(requests)==4, requests
            requests.clear()
            page.get_by_role("button",name="Load example").click()
            expect(page.locator("#summary")).to_have_text("7 observed · 0 for review · 0 not assessed")
            page.get_by_role("button",name="Set as baseline").click()
            headers=page.get_by_label("Response headers")
            headers.fill(headers.input_value().replace("nosniff","other")+"\nSet-Cookie: PRIVATE-SENTINEL\nServer: INTERNAL-HOST")
            expect(page.get_by_role("button",name="Save JSON report")).to_be_disabled()
            page.get_by_role("button",name="Review snapshot").click()
            expect(page.locator("#changes")).to_contain_text("MIME sniffing: Observed → Review")
            with page.expect_download() as event:
                page.get_by_role("button",name="Save JSON report").click()
            content=event.value.path().read_text()
            assert "PRIVATE-SENTINEL" not in content and "INTERNAL-HOST" not in content
            assert json.loads(content)["changes"][0]["id"]=="mime"
            assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
            assert not requests and not errors, (requests,errors)
            # Use only the built-in synthetic fixture on saved screenshots.
            if os.environ.get("CAPTURE_SCREENSHOTS") == "1":
                page.get_by_role("button",name="Clear all").click()
                page.get_by_role("button",name="Load example").click()
                page.screenshot(path=ROOT/"docs"/f"header-review-{width}.png",full_page=True)
            page.get_by_role("button",name="Clear all").click()
            expect(headers).to_have_value("")
            expect(page.locator("#comparison")).to_contain_text("No baseline set")
            assert page.evaluate("localStorage.length === 0 && sessionStorage.length === 0")
            page.close()
print("Browser flows passed at 390 and 1280 px.")
