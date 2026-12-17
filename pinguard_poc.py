import json
import re
import urllib.parse
from dataclasses import asdict, dataclass
from typing import List, Optional
import easyocr
import requests
from bs4 import BeautifulSoup
from playwright.sync_api import sync_playwright


@dataclass
class PinAnalysisPayload:
    pin_url: str
    title: Optional[str]
    description: Optional[str]
    image_url: Optional[str]
    raw_destination_link: Optional[str]
    unshortened_destination_url: Optional[str]
    redirect_chain: List[str]
    ocr_extracted_text: List[str]
    ocr_full_text: str


class PinGuardIngestionPipeline:
    def __init__(self, use_gpu: bool = False):
        # Initialize EasyOCR reader (loads weights for English)
        self.ocr_reader = easyocr.Reader(["en"], gpu=use_gpu)
        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/124.0.0.0 Safari/537.36"
                )
            }
        )

    def scrape_pin(self, pin_url: str) -> dict:
        """Loads the Pin page in headless Chromium with evasion flags and fallback handling."""
        data = {
            "title": None,
            "description": None,
            "image_url": None,
            "destination_link": None,
        }

        html = ""
        try:
            with sync_playwright() as p:
                # Evasion flag: disable automated flags
                browser = p.chromium.launch(
                    headless=True,
                    args=[
                        "--disable-blink-features=AutomationControlled",
                        "--no-sandbox",
                        "--disable-setuid-sandbox",
                        "--disable-dev-shm-usage",
                        "--disable-infobars",
                    ],
                )
                context = browser.new_context(
                    viewport={"width": 1280, "height": 800},
                    user_agent=(
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) "
                        "Chrome/124.0.0.0 Safari/537.36"
                    ),
                    extra_http_headers={
                        "Accept-Language": "en-US,en;q=0.9",
                        "Sec-Ch-Ua": '"Chromium";v="124", "Google Chrome";v="124"',
                        "Sec-Ch-Ua-Mobile": "?0",
                        "Sec-Ch-Ua-Platform": '"Windows"',
                    },
                )
                page = context.new_page()

                # Mask webdriver flag
                page.add_init_script("delete Object.getPrototypeOf(navigator).webdriver")

                try:
                    # Use 'commit' or shorter timeout with retry
                    page.goto(pin_url, wait_until="commit", timeout=20000)
                    page.wait_for_timeout(2000)
                except Exception as nav_err:
                    print(f"[!] Playwright navigation warning: {nav_err}. Attempting partial recovery...")

                # 1. Extract links from live DOM if loaded
                try:
                    link_selectors = [
                        "a[data-test-id='pin-link-button']",
                        "a[data-test-id='pin-attribution-link']",
                        "a[data-test-id='canonical-link']",
                        "a[aria-label*='Link']",
                        "a[rel*='noopener']",
                        "a[rel*='nofollow']",
                        "div[data-test-id='pin-action-buttons'] a",
                        "div[data-test-id='truncated-description'] a",
                    ]
                    for selector in link_selectors:
                        elem = page.locator(selector).first
                        if elem.count() > 0:
                            href = elem.get_attribute("href")
                            if href and not href.startswith("https://www.pinterest.com") and not href.startswith("/") and not href.startswith("#"):
                                data["destination_link"] = href
                                break

                    if not data["destination_link"]:
                        anchors = page.locator("a[href^='http']").all()
                        for a in anchors:
                            href = a.get_attribute("href") or ""
                            if "pinterest.com" not in href and "pin.it" not in href and not href.startswith("https://policy."):
                                data["destination_link"] = href
                                break

                    html = page.content()
                except Exception as dom_err:
                    print(f"[!] Error inspecting DOM: {dom_err}")

                browser.close()
        except Exception as err:
            print(f"[-] Playwright scraping failed: {err}")

        # Fallback to requests if browser scraping fails completely
        if not html:
            try:
                import requests
                resp = requests.get(
                    pin_url,
                    headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
                    timeout=10,
                )
                if resp.status_code == 200:
                    html = resp.text
            except Exception:
                pass

        if not html:
            return data

        soup = BeautifulSoup(html, "html.parser")

        # 2. Extract JSON-LD / Meta tags
        json_ld_tags = soup.find_all("script", type="application/ld+json")
        for tag in json_ld_tags:
            try:
                content = json.loads(tag.string)
                if isinstance(content, dict):
                    data["title"] = data["title"] or content.get("name")
                    data["description"] = data["description"] or content.get("description")
                    if "image" in content:
                        data["image_url"] = (
                            content["image"]
                            if isinstance(content["image"], str)
                            else content["image"].get("url")
                        )
                    if not data["destination_link"]:
                        data["destination_link"] = content.get("url") if content.get("url") and "pinterest.com" not in content.get("url") else None
            except Exception:
                continue

        if not data["title"]:
            og_title = soup.find("meta", property="og:title")
            data["title"] = og_title["content"] if og_title and og_title.get("content") else (soup.title.string if soup.title else None)

        if not data["description"]:
            og_desc = soup.find("meta", property="og:description")
            data["description"] = og_desc["content"] if og_desc and og_desc.get("content") else None

        if not data["image_url"]:
            og_img = soup.find("meta", property="og:image")
            data["image_url"] = og_img["content"] if og_img and og_img.get("content") else None

        return data

    def extract_ocr_text(self, image_url: str) -> List[str]:
        """Downloads the image into memory and runs OCR inference."""
        if not image_url:
            return []

        try:
            resp = self.session.get(image_url, timeout=10)
            resp.raise_for_status()
            image_bytes = resp.content

            # detail=0 returns a clean list of detected strings
            detected_chunks = self.ocr_reader.readtext(image_bytes, detail=0)
            return detected_chunks
        except Exception as e:
            print(f"[-] OCR failed for {image_url}: {e}")
            return []

    def unshorten_url(self, target_url: str, max_hops: int = 10) -> tuple:
        """Unfolds shorteners/cloaked redirects and records each hop in the chain."""
        if not target_url:
            return None, []

        redirect_chain = [target_url]
        current_url = target_url

        try:
            for _ in range(max_hops):
                # HEAD request first to save bandwidth; fall back to GET if disallowed
                resp = self.session.head(
                    current_url, allow_redirects=False, timeout=8
                )
                if resp.status_code in (405, 501):
                    resp = self.session.get(
                        current_url,
                        allow_redirects=False,
                        stream=True,
                        timeout=8,
                    )

                if 300 <= resp.status_code < 400 and "Location" in resp.headers:
                    next_url = urllib.parse.urljoin(
                        current_url, resp.headers["Location"]
                    )
                    redirect_chain.append(next_url)
                    current_url = next_url
                else:
                    break
        except Exception as e:
            print(f"[-] URL unshortening failed on {current_url}: {e}")

        return current_url, redirect_chain

    def process(self, pin_url: str) -> PinAnalysisPayload:
        """Runs the complete ingestion, extraction, and unrolling pipeline."""
        print(f"[*] Ingesting Pin: {pin_url}")
        meta = self.scrape_pin(pin_url)

        print(f"[*] Found image: {meta.get('image_url')}")
        ocr_chunks = (
            self.extract_ocr_text(meta["image_url"])
            if meta.get("image_url")
            else []
        )

        dest_link = meta.get("destination_link")
        final_dest, chain = (
            self.unshorten_url(dest_link) if dest_link else (None, [])
        )

        return PinAnalysisPayload(
            pin_url=pin_url,
            title=meta.get("title"),
            description=meta.get("description"),
            image_url=meta.get("image_url"),
            raw_destination_link=dest_link,
            unshortened_destination_url=final_dest,
            redirect_chain=chain,
            ocr_extracted_text=ocr_chunks,
            ocr_full_text=" ".join(ocr_chunks),
        )


if __name__ == "__main__":
    pipeline = PinGuardIngestionPipeline(use_gpu=False)

    sample_pin = "https://www.pinterest.com/pin/123456789012345678/"
    result = pipeline.process(sample_pin)

    print("\n--- INGESTION RESULT ---")
    print(json.dumps(asdict(result), indent=2))