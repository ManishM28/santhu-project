from pathlib import Path

from playwright.sync_api import sync_playwright

folder = Path(__file__).parent / "screenshots"
folder.mkdir(exist_ok=True)
with sync_playwright() as pw:
    b = pw.chromium.launch(channel="msedge", headless=True)
    p = b.new_page(viewport={"width": 1350, "height": 960})
    p.on("pageerror", lambda e: print(e))
    p.goto("http://127.0.0.1:15173", wait_until="networkidle")

    def shot(name):
        p.wait_for_timeout(550)
        p.screenshot(path=folder / (name + ".png"), full_page=True)

    shot("Dashboard")
    for label in [
        "Website Scanner",
        "Email Analyzer",
        "QR Scanner",
        "Threat Intelligence",
        "URL Scanner",
    ]:
        p.locator("nav").get_by_text(label).click()
        shot(label)
    p.get_by_role("textbox").fill("https://example.org/")
    p.get_by_text("Analyze", exact=True).click()
    p.get_by_text("Download PDF").wait_for(timeout=6000)
    shot("Risk")
    with p.expect_download() as download:
        p.get_by_text("Download PDF").click()
    assert download.value.path().read_bytes().startswith(b"%PDF")
    p.locator("nav").get_by_text("Reports").click()
    p.locator("button.line").click()
    shot("Reports")
    p.set_viewport_size({"width": 390, "height": 844})
    p.locator("nav").get_by_text("Dashboard").click()
    shot("Mobile")
    assert p.evaluate("document.documentElement.scrollWidth") <= 390
    p.get_by_text("Clear session").click()
    p.get_by_text("No scans yet").wait_for()
    p.set_viewport_size({"width": 1350, "height": 960})
    p.goto("http://127.0.0.1:18082/docs")
    p.locator(".swagger-ui").first.wait_for(timeout=7000)
    shot("API")
    b.close()
