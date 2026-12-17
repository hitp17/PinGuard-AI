from pptx import Presentation
from pptx.util import Inches, Pt
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.enum.shapes import MSO_CONNECTOR
from pathlib import Path

# ============================================================
# PinGuard AI
# Automated Multimodal Threat Inspection Pipeline
#
# Requirements:
#   pip install python-pptx
#
# Run:
#   python create_ping_guard_ppt.py
#
# Output:
#   PinGuard_AI_Automated_Threat_Inspection.pptx
#
# Design based on the uploaded 15-slide reference PPT:
# dark SOC/cybersecurity theme, Aptos typography, rounded
# dark cards, turquoise/purple/blue/green/yellow/red accents.
# ============================================================

prs = Presentation()
prs.slide_width = Inches(13.333333)
prs.slide_height = Inches(7.5)

# -----------------------------
# Theme colors
# -----------------------------
BG = RGBColor(0x06, 0x0A, 0x12)
CARD = RGBColor(0x0D, 0x15, 0x24)
CARD_ALT = RGBColor(0x10, 0x1A, 0x2C)
SHADOW = RGBColor(0x02, 0x05, 0x0A)
BORDER = RGBColor(0x2A, 0x3B, 0x56)

WHITE = RGBColor(0xF5, 0xF8, 0xFC)
MUTED = RGBColor(0x9A, 0xA6, 0xB8)
MUTED2 = RGBColor(0x70, 0x7D, 0x92)

TEAL = RGBColor(0x2D, 0xD4, 0xBF)
PURPLE = RGBColor(0x8B, 0x5C, 0xF6)
BLUE = RGBColor(0x38, 0xBD, 0xF8)
GREEN = RGBColor(0x34, 0xD3, 0x99)
YELLOW = RGBColor(0xFB, 0xBF, 0x24)
RED = RGBColor(0xF8, 0x71, 0x71)

# -----------------------------
# Fonts / sizes
# -----------------------------
FONT_BODY = "Aptos"
FONT_DISPLAY = "Aptos Display"

TITLE_SIZE = 28
SECTION_SIZE = 14
SUBTITLE_SIZE = 16
CARD_TITLE_SIZE = 18
BODY_SIZE = 14
SMALL_SIZE = 11
FOOTER_SIZE = 8

# ============================================================
# Helpers
# ============================================================

def add_bg(slide):
    bg = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, 0, 0,
        prs.slide_width, prs.slide_height
    )
    bg.fill.solid()
    bg.fill.fore_color.rgb = BG
    bg.line.fill.background()

    top = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE, 0, 0,
        prs.slide_width, Inches(0.035)
    )
    top.fill.solid()
    top.fill.fore_color.rgb = TEAL
    top.line.fill.background()

   


def add_ring(slide, x, y, d, color, width=0.7):
    ring = slide.shapes.add_shape(
        MSO_SHAPE.OVAL, Inches(x), Inches(y), Inches(d), Inches(d)
    )
    ring.fill.background()
    ring.line.color.rgb = color
    ring.line.width = Pt(width)


def add_text(slide, text, x, y, w, h, size=16, color=WHITE,
             bold=False, font=FONT_BODY, align=PP_ALIGN.LEFT,
             valign=MSO_ANCHOR.TOP):
    box = slide.shapes.add_textbox(
        Inches(x), Inches(y), Inches(w), Inches(h)
    )
    tf = box.text_frame
    tf.clear()
    tf.word_wrap = True
    tf.vertical_anchor = valign
    p = tf.paragraphs[0]
    p.alignment = align
    r = p.add_run()
    r.text = text
    r.font.name = font
    r.font.size = Pt(size)
    r.font.bold = bold
    r.font.color.rgb = color
    return box


def add_header(slide, section, title, subtitle=None, slide_no=None):
    add_text(
        slide, section.upper(), 0.82, 0.60, 10.8, 0.35,
        SECTION_SIZE, PURPLE, True, FONT_BODY
    )
    add_text(
        slide, title, 0.82, 0.98, 11.65, 0.70,
        TITLE_SIZE, WHITE, True, FONT_DISPLAY
    )
    if subtitle:
        add_text(
            slide, subtitle, 0.82, 1.72, 11.4, 0.45,
            SUBTITLE_SIZE, MUTED, False, FONT_BODY
        )
    

    
def add_footer(slide, text=""):
    pass


def add_card(slide, x, y, w, h, title, body, accent=TEAL,
             title_size=CARD_TITLE_SIZE, body_size=BODY_SIZE):
    shadow = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(x + 0.055), Inches(y + 0.07),
        Inches(w), Inches(h)
    )
    shadow.fill.solid()
    shadow.fill.fore_color.rgb = SHADOW
    shadow.line.fill.background()

    card = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(x), Inches(y), Inches(w), Inches(h)
    )
    card.fill.solid()
    card.fill.fore_color.rgb = CARD
    card.line.color.rgb = BORDER
    card.line.width = Pt(0.8)

    bar = slide.shapes.add_shape(
        MSO_SHAPE.RECTANGLE,
        Inches(x), Inches(y + 0.03),
        Inches(0.055), Inches(h - 0.06)
    )
    bar.fill.solid()
    bar.fill.fore_color.rgb = accent
    bar.line.fill.background()

    add_text(
        slide, title, x + 0.40, y + 0.50, w - 0.65, 0.65,
        title_size, WHITE, True, FONT_BODY
    )
    add_text(
        slide, body, x + 0.40, y + 1.22, w - 0.65, h - 1.45,
        body_size, MUTED, False, FONT_BODY
    )


def add_number_card(slide, x, y, w, h, number, title, body, accent=TEAL):
    shadow = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(x + 0.05), Inches(y + 0.06),
        Inches(w), Inches(h)
    )
    shadow.fill.solid()
    shadow.fill.fore_color.rgb = SHADOW
    shadow.line.fill.background()

    card = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(x), Inches(y), Inches(w), Inches(h)
    )
    card.fill.solid()
    card.fill.fore_color.rgb = CARD
    card.line.color.rgb = BORDER
    card.line.width = Pt(0.8)

    circle = slide.shapes.add_shape(
        MSO_SHAPE.OVAL, Inches(x + 0.23), Inches(y + 0.22),
        Inches(0.42), Inches(0.42)
    )
    circle.fill.solid()
    circle.fill.fore_color.rgb = accent
    circle.line.fill.background()

    add_text(
        slide, str(number), x + 0.23, y + 0.235, 0.42, 0.28,
        10, BG, True, FONT_BODY, PP_ALIGN.CENTER, MSO_ANCHOR.MIDDLE
    )
    add_text(
        slide, title, x + 0.80, y + 0.22, w - 1.0, 0.42,
        17, WHITE, True
    )
    add_text(
        slide, body, x + 0.32, y + 0.82, w - 0.55, h - 1.0,
        13, MUTED
    )


def add_connector(slide, x1, y1, x2, y2, color=TEAL, width=1.5):
    line = slide.shapes.add_connector(
        MSO_CONNECTOR.STRAIGHT,
        Inches(x1), Inches(y1),
        Inches(x2), Inches(y2)
    )
    line.line.color.rgb = color
    line.line.width = Pt(width)
    return line


def add_pill(slide, text, x, y, w, color=TEAL, text_color=BG):
    p = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(x), Inches(y), Inches(w), Inches(0.36)
    )
    p.fill.solid()
    p.fill.fore_color.rgb = color
    p.line.fill.background()
    add_text(
        slide, text, x, y + 0.02, w, 0.25,
        10, text_color, True, FONT_BODY,
        PP_ALIGN.CENTER, MSO_ANCHOR.MIDDLE
    )


def new_slide(section, title, subtitle=None, slide_no=None, footer=True):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_bg(slide)
    add_header(slide, section, title, subtitle, slide_no)
    if footer:
        add_footer(slide)
    return slide


# ============================================================
# Slide 1 — System Flow Overview
# ============================================================

def slide_01():
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    add_bg(slide)

    add_text(slide, "SYSTEM FLOW OVERVIEW", 0.82, 0.65, 8.5, 0.35,
             SECTION_SIZE, PURPLE, True)
    add_text(slide, "End-to-End Automated Threat Inspection Pipeline",
             0.82, 1.05, 11.6, 0.75, 30, WHITE, True, FONT_DISPLAY)
    add_text(slide,
             "A single submission moves through parallel security checks and produces an explainable incident result.",
             0.82, 1.83, 10.9, 0.5, SUBTITLE_SIZE, MUTED)

    # Three-stage flow
    add_number_card(
        slide, 0.72, 2.65, 3.65, 3.55, 1, "INPUT",
        "Accepts Pinterest links or other URLs through the application.",
        TEAL
    )
    add_number_card(
        slide, 4.62, 2.65, 3.65, 3.55, 2, "PARALLEL INSPECTION",
        "Checks images, text, network details, and websites at the same time.",
        BLUE
    )
    add_number_card(
        slide, 8.52, 2.65, 4.05, 3.55, 3, "FINAL RESULT",
        "Produces a threat score, explains the result, maps threats to MITRE ATT&CK, and creates an incident ticket.",
        GREEN
    )

    add_connector(slide, 4.37, 4.42, 4.62, 4.42, TEAL, 2)
    add_connector(slide, 8.27, 4.42, 8.52, 4.42, BLUE, 2)
    add_footer(slide)


# ============================================================
# Slide 2 — Target Ingestion & Routing
# ============================================================

def slide_02():
    slide = new_slide(
        "STEP 1 • TARGET INGESTION & ROUTING",
        "Validating and Routing Submitted Links",
        "The application identifies the target type and creates a trackable scan.",
        2
    )
    add_card(
        slide, 0.72, 2.55, 3.65, 3.95,
        "Pinterest Link Detection",
        "Checks whether the submitted link is a Pinterest Pin or a pin.it link.",
        TEAL
    )
    add_card(
        slide, 4.62, 2.55, 3.65, 3.95,
        "Direct URL Routing",
        "Identifies normal external URLs and sends them directly for security checking.",
        BLUE
    )
    add_card(
        slide, 8.52, 2.55, 4.05, 3.95,
        "Scan Initialization",
        "Creates a unique scan_id, records the time, and saves the scan information in the database.",
        GREEN
    )


# ============================================================
# Slide 3 — Media Scraping
# ============================================================

def slide_03():
    slide = new_slide(
        "STEP 2 • MEDIA INGESTION",
        "Collecting Pin Information",
        "Browser-based collection and fallback retrieval make the inspection process more resilient.",
        3
    )
    add_card(
        slide, 0.72, 2.55, 3.65, 3.95,
        "Anti-Bot Handling",
        "Uses an automated browser that behaves like a normal Chrome browser to access Pinterest.",
        TEAL
    )
    add_card(
        slide, 4.62, 2.55, 3.65, 3.95,
        "Connection Fallback",
        "If browser access fails, the system uses another method to retrieve webpage data.",
        BLUE
    )
    add_card(
        slide, 8.52, 2.55, 4.05, 3.95,
        "Data Collection",
        "Collects the Pin title, description, image, and destination links.",
        GREEN
    )


# ============================================================
# Slide 4 — OCR
# ============================================================

def slide_04():
    slide = new_slide(
        "STEP 3 • COMPUTER VISION & OCR",
        "Finding Text Hidden Inside Images",
        "OCR turns text embedded inside visual content into searchable security data.",
        4
    )
    add_card(
        slide, 0.72, 2.55, 3.65, 3.95,
        "Image Processing",
        "Downloads the image into memory so it can be analyzed without saving unnecessary copies.",
        TEAL
    )
    add_card(
        slide, 4.62, 2.55, 3.65, 3.95,
        "Text Extraction",
        "Uses EasyOCR to read text written inside the Pin image.",
        BLUE
    )
    add_card(
        slide, 8.52, 2.55, 4.05, 3.95,
        "Data Enrichment",
        "Adds the extracted image text to the Pin information for further analysis.",
        GREEN
    )


# ============================================================
# Slide 5 — NLP
# ============================================================

def slide_05():
    slide = new_slide(
        "STEP 4 • NLP INTENT ANALYSIS",
        "Detecting Suspicious Language",
        "Text from the Pin and image is combined before phishing-intent analysis.",
        5
    )
    add_card(
        slide, 0.72, 2.55, 3.65, 3.95,
        "Text Combination",
        "Combines the Pin title, description, and text found inside the image.",
        TEAL
    )
    add_card(
        slide, 4.62, 2.55, 3.65, 3.95,
        "RoBERTa Analysis",
        "Uses the RoBERTa model to calculate how likely the content is to represent phishing.",
        BLUE
    )
    add_card(
        slide, 8.52, 2.55, 4.05, 3.95,
        "Scam Pattern Detection",
        "Detects common tricks such as fake urgency, fake rewards, and fake security warnings.",
        GREEN
    )


# ============================================================
# Slide 6 — Brand Verification
# ============================================================

def slide_06():
    slide = new_slide(
        "STEP 5 • BRAND INTEGRITY",
        "Detecting Fake or Misused Brand Logos",
        "Visual brand detection is cross-checked against the destination website.",
        6
    )
    add_card(
        slide, 0.72, 2.55, 3.65, 3.95,
        "Logo Detection",
        "Uses computer vision to find logos such as PayPal, Amazon, Cash App, and Shein.",
        TEAL
    )
    add_card(
        slide, 4.62, 2.55, 3.65, 3.95,
        "Domain Checking",
        "Compares the detected brand with the website linked from the Pin.",
        BLUE
    )
    add_card(
        slide, 8.52, 2.55, 4.05, 3.95,
        "Spoof Detection",
        "If the logo and website do not match, the system flags it as a possible fake brand or impersonation.",
        RED
    )


# ============================================================
# Slide 7 — Redirect Analysis
# ============================================================

def slide_07():
    slide = new_slide(
        "STEP 6 • LINK REDIRECTION ANALYSIS",
        "Finding the Real Destination of Links",
        "Redirect analysis reveals where shortened or chained links ultimately send the user.",
        7
    )

    # Pipeline visualization
    boxes = [
        (0.82, "PIN LINK", TEAL),
        (3.25, "SHORT URL", BLUE),
        (5.68, "REDIRECT 1", PURPLE),
        (8.11, "REDIRECT 2", YELLOW),
        (10.54, "FINAL SITE", RED),
    ]
    for x, label, accent in boxes:
        s = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE,
            Inches(x), Inches(2.65), Inches(1.85), Inches(0.78)
        )
        s.fill.solid()
        s.fill.fore_color.rgb = CARD
        s.line.color.rgb = BORDER
        s.line.width = Pt(0.8)
        add_text(slide, label, x, 2.82, 1.85, 0.28,
                 11, accent, True, FONT_BODY, PP_ALIGN.CENTER)
    for x1, x2, color in [
        (2.67, 3.25, TEAL),
        (5.10, 5.68, BLUE),
        (7.53, 8.11, PURPLE),
        (9.96, 10.54, YELLOW)
    ]:
        add_connector(slide, x1, 3.04, x2, 3.04, color, 2)

    add_card(
        slide, 0.72, 4.05, 3.65, 2.30,
        "Redirect Tracking",
        "Follows shortened links and multiple redirects such as 301 and 302.",
        TEAL, body_size=13
    )
    add_card(
        slide, 4.62, 4.05, 3.65, 2.30,
        "Redirect History",
        "Saves every step of the redirect path for investigation.",
        BLUE, body_size=13
    )
    add_card(
        slide, 8.52, 4.05, 4.05, 2.30,
        "Final Destination",
        "Finds the final website where the user will actually be sent.",
        RED, body_size=13
    )


# ============================================================
# Slide 8 — Sandbox
# ============================================================

def slide_08():
    slide = new_slide(
        "STEP 7 • SAFE WEB SANDBOX",
        "Safely Opening Suspicious Websites",
        "Dynamic websites are opened in an isolated environment instead of the analyst's normal browser.",
        8
    )
    add_card(
        slide, 0.72, 2.55, 3.65, 3.95,
        "Isolated Browser",
        "Opens suspicious websites inside an isolated environment to protect the analyst's computer.",
        TEAL
    )
    add_card(
        slide, 4.62, 2.55, 3.65, 3.95,
        "Screenshot Capture",
        "Takes a screenshot of the webpage and displays it in the application.",
        BLUE
    )
    add_card(
        slide, 8.52, 2.55, 4.05, 3.95,
        "Dynamic Website Analysis",
        "Allows JavaScript, timers, and automatic redirects to run so hidden website behavior can be detected.",
        PURPLE
    )


# ============================================================
# Slide 9 — Web Forms
# ============================================================

def slide_09():
    slide = new_slide(
        "STEP 8 • WEB FORM ANALYSIS",
        "Detecting Credential and Payment Theft",
        "The sandbox inspects live forms and page elements for sensitive-data collection.",
        9
    )
    add_card(
        slide, 0.72, 2.55, 3.65, 3.95,
        "Password Detection",
        "Checks whether the website contains password fields that may be used to steal login credentials.",
        TEAL
    )
    add_card(
        slide, 4.62, 2.55, 3.65, 3.95,
        "Payment Data Detection",
        "Checks for fields requesting card numbers, CVV, and expiry dates.",
        YELLOW
    )
    add_card(
        slide, 8.52, 2.55, 4.05, 3.95,
        "Personal Data Detection",
        "Finds forms requesting sensitive information and suspicious hidden elements such as unauthorized iframes.",
        RED
    )


# ============================================================
# Slide 10 — Threat Intelligence Dashboard
# ============================================================

def slide_10():
    slide = new_slide(
        "STEP 9 • DOMAIN & THREAT INTELLIGENCE",
        "Checking Website and Security Information",
        "Infrastructure-level signals are combined with external threat intelligence.",
        10
    )

    # Left metrics
    metrics = [
        ("DOMAIN AGE", "NEW / OLD", TEAL),
        ("SSL / TLS", "VALID / INVALID", BLUE),
        ("THREAT INTEL", "MATCH / NO MATCH", PURPLE),
    ]
    y = 2.45
    for label, value, accent in metrics:
        card = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE,
            Inches(0.72), Inches(y), Inches(2.55), Inches(1.15)
        )
        card.fill.solid()
        card.fill.fore_color.rgb = CARD
        card.line.color.rgb = BORDER
        add_text(slide, value, 0.96, y + 0.20, 2.05, 0.36,
                 15, WHITE, True)
        add_text(slide, label, 0.96, y + 0.65, 2.05, 0.22,
                 9, accent, True)
        y += 1.30

    # Center intelligence card
    c = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(3.55), Inches(2.45), Inches(4.25), Inches(4.25)
    )
    c.fill.solid()
    c.fill.fore_color.rgb = CARD
    c.line.color.rgb = BORDER
    add_text(slide, "DOMAIN INTELLIGENCE", 3.90, 2.78, 3.45, 0.35,
             14, TEAL, True)
    add_text(slide, "Domain Age", 3.90, 3.42, 1.8, 0.3, 13, WHITE, True)
    add_text(slide, "Checks whether the domain is unusually new.", 5.15, 3.42, 2.20, 0.55, 11, MUTED)
    add_text(slide, "SSL / TLS", 3.90, 4.20, 1.8, 0.3, 13, WHITE, True)
    add_text(slide, "Checks certificate validity and trust.", 5.15, 4.20, 2.20, 0.55, 11, MUTED)
    add_text(slide, "Reputation", 3.90, 4.98, 1.8, 0.3, 13, WHITE, True)
    add_text(slide, "Checks VirusTotal and other security sources.", 5.15, 4.98, 2.20, 0.70, 11, MUTED)

    # Right card
    r = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(8.08), Inches(2.45), Inches(4.48), Inches(4.25)
    )
    r.fill.solid()
    r.fill.fore_color.rgb = CARD
    r.line.color.rgb = BORDER
    add_text(slide, "THREAT INTELLIGENCE", 8.42, 2.78, 3.65, 0.35,
             14, PURPLE, True)

    rows = [
        ("Domain age", "New domain", YELLOW),
        ("SSL / TLS", "Valid", GREEN),
        ("VirusTotal", "Check result", BLUE),
        ("Other feeds", "Check result", TEAL),
    ]
    yy = 3.50
    for label, value, accent in rows:
        add_text(slide, label, 8.42, yy, 1.65, 0.25, 11, WHITE, True)
        add_pill(slide, value, 10.10, yy - 0.02, 1.72, accent, BG)
        yy += 0.70


# ============================================================
# Slide 11 — Feature Fusion
# ============================================================

def slide_11():
    slide = new_slide(
        "STEP 10 • FEATURE FUSION",
        "Combining All Security Findings",
        "Different inspection engines are converted into a common feature set for machine learning.",
        11
    )

    # Inputs
    input_data = [
        ("IMAGE", "OCR + vision", TEAL),
        ("TEXT", "NLP intent", BLUE),
        ("NETWORK", "redirects", PURPLE),
        ("WEB", "forms + DOM", YELLOW),
        ("DOMAIN", "reputation", GREEN),
    ]

    x_positions = [0.72, 0.72, 0.72, 0.72, 0.72]
    y_positions = [2.35, 3.12, 3.89, 4.66, 5.43]

    for (label, sub, accent), x, y in zip(input_data, x_positions, y_positions):
        card = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE,
            Inches(x), Inches(y), Inches(2.45), Inches(0.58)
        )
        card.fill.solid()
        card.fill.fore_color.rgb = CARD
        card.line.color.rgb = BORDER
        add_text(slide, label, x + 0.18, y + 0.08, 0.90, 0.22,
                 10, accent, True)
        add_text(slide, sub, x + 1.02, y + 0.08, 1.20, 0.22,
                 10, MUTED, False)
        add_connector(slide, 3.17, y + 0.29, 4.20, 3.80, accent, 1.2)

    # Fusion
    fusion = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(4.20), Inches(3.05), Inches(2.65), Inches(1.55)
    )
    fusion.fill.solid()
    fusion.fill.fore_color.rgb = CARD_ALT
    fusion.line.color.rgb = PURPLE
    fusion.line.width = Pt(1.2)
    add_text(slide, "FEATURE FUSION", 4.42, 3.40, 2.20, 0.30,
             16, PURPLE, True, FONT_BODY, PP_ALIGN.CENTER)
    add_text(slide, "Normalize • Combine • Validate", 4.40, 3.82, 2.25, 0.35,
             10, MUTED, False, FONT_BODY, PP_ALIGN.CENTER)

    # Output
    add_connector(slide, 6.85, 3.82, 8.05, 3.82, PURPLE, 2)

    model = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(8.05), Inches(2.70), Inches(4.40), Inches(2.25)
    )
    model.fill.solid()
    model.fill.fore_color.rgb = CARD
    model.line.color.rgb = BORDER
    add_text(slide, "MODEL INPUT", 8.42, 3.10, 3.65, 0.32,
             14, TEAL, True)
    add_text(slide,
             "Combined security features are sent to the threat-scoring model.",
             8.42, 3.62, 3.50, 0.75, 14, MUTED)

    add_card(
        slide, 4.20, 5.20, 8.25, 1.35,
        "Why Feature Fusion?",
        "It prevents one signal from making the entire decision. Image, text, network, web, and domain evidence are evaluated together.",
        TEAL, title_size=15, body_size=11
    )


# ============================================================
# Slide 12 — LightGBM + SHAP
# ============================================================

def slide_12():
    slide = new_slide(
        "STEP 11 • MACHINE LEARNING & XAI",
        "Calculating and Explaining the Threat Score",
        "LightGBM produces the risk score while SHAP explains the factors behind the result.",
        12
    )

    # Score card
    score = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(0.72), Inches(2.45), Inches(4.10), Inches(4.25)
    )
    score.fill.solid()
    score.fill.fore_color.rgb = CARD
    score.line.color.rgb = BORDER

    add_text(slide, "PIN SECURITY REPORT", 1.08, 2.85, 3.35, 0.32,
             14, TEAL, True)
    add_text(slide, "91", 1.08, 3.45, 1.55, 0.85,
             48, RED, True, FONT_DISPLAY)
    add_text(slide, "/100", 2.45, 3.86, 1.0, 0.35,
             18, MUTED, True)

    # Score bar
    bar_bg = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(1.08), Inches(4.55), Inches(3.25), Inches(0.18)
    )
    bar_bg.fill.solid()
    bar_bg.fill.fore_color.rgb = BORDER
    bar_bg.line.fill.background()

    bar_fg = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(1.08), Inches(4.55), Inches(2.96), Inches(0.18)
    )
    bar_fg.fill.solid()
    bar_fg.fill.fore_color.rgb = RED
    bar_fg.line.fill.background()

    add_text(slide, "SEVERITY", 1.08, 5.05, 1.3, 0.25,
             10, MUTED, True)
    add_text(slide, "HIGH RISK", 1.08, 5.38, 2.0, 0.30,
             14, RED, True)
    add_text(slide,
             "Explainable assessment based on multiple independent signals.",
             1.08, 5.95, 3.15, 0.55, 12, MUTED)

    # Signals
    panel = slide.shapes.add_shape(
        MSO_SHAPE.ROUNDED_RECTANGLE,
        Inches(5.10), Inches(2.45), Inches(7.45), Inches(4.25)
    )
    panel.fill.solid()
    panel.fill.fore_color.rgb = CARD
    panel.line.color.rgb = BORDER
    add_text(slide, "MODEL SIGNALS", 5.48, 2.82, 2.8, 0.35,
             14, PURPLE, True)

    signals = [
        ("URL risk", 92, RED),
        ("Text risk", 85, YELLOW),
        ("Image risk", 78, PURPLE),
        ("Domain risk", 94, RED),
        ("Threat intel", 90, BLUE),
    ]

    yy = 3.45
    for label, value, accent in signals:
        add_text(slide, label, 5.48, yy, 1.15, 0.25,
                 11, WHITE, True)

        track = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE,
            Inches(6.72), Inches(yy + 0.02),
            Inches(4.95), Inches(0.19)
        )
        track.fill.solid()
        track.fill.fore_color.rgb = BORDER
        track.line.fill.background()

        fill = slide.shapes.add_shape(
            MSO_SHAPE.ROUNDED_RECTANGLE,
            Inches(6.72), Inches(yy + 0.02),
            Inches(4.95 * value / 100), Inches(0.19)
        )
        fill.fill.solid()
        fill.fill.fore_color.rgb = accent
        fill.line.fill.background()

        add_text(slide, str(value), 11.82, yy - 0.02, 0.45, 0.25,
                 11, accent, True, FONT_BODY, PP_ALIGN.RIGHT)
        yy += 0.56

    # Classification
    add_pill(slide, "BENIGN 0–30", 5.48, 6.12, 1.55, GREEN, BG)
    add_pill(slide, "SUSPICIOUS 31–70", 7.18, 6.12, 2.10, YELLOW, BG)
    add_pill(slide, "MALICIOUS 71–100", 9.43, 6.12, 2.10, RED, BG)


# ============================================================
# Slide 13 — MITRE ATT&CK
# ============================================================

def slide_13():
    slide = new_slide(
        "STEP 12 • MITRE ATT&CK CORRELATION",
        "Connecting Findings to Known Attack Techniques",
        "Detected behaviors are connected to relevant attack techniques and analyst actions.",
        13
    )

    add_card(
        slide, 0.72, 2.55, 3.65, 3.95,
        "Technique Mapping",
        "Connects detected activities to relevant MITRE ATT&CK techniques.",
        TEAL
    )
    add_card(
        slide, 4.62, 2.55, 3.65, 3.95,
        "Attack Stage",
        "Identifies the main stage of the attack, such as Initial Access, Credential Access, or Defense Evasion.",
        YELLOW
    )
    add_card(
        slide, 8.52, 2.55, 4.05, 3.95,
        "Security Recommendations",
        "Provides useful actions for analysts, such as blocking malicious domains or enabling MFA.",
        RED
    )

    add_pill(slide, "INITIAL ACCESS", 0.92, 6.15, 1.55, TEAL, BG)
    add_pill(slide, "CREDENTIAL ACCESS", 2.62, 6.15, 1.90, PURPLE, BG)
    add_pill(slide, "DEFENSE EVASION", 4.67, 6.15, 1.75, RED, BG)


# ============================================================
# Slide 14 — Storage & Incident
# ============================================================

def slide_14():
    slide = new_slide(
        "STEP 13 • DATA STORAGE & INCIDENT CREATION",
        "Saving Evidence and Creating Incidents",
        "The system preserves the inspection record and automatically opens an incident when the configured threshold is reached.",
        14
    )

    add_card(
        slide, 0.72, 2.55, 3.65, 3.95,
        "Data Storage",
        "Saves scan information, features, scores, explanations, and timestamps in the database.",
        TEAL
    )
    add_card(
        slide, 4.62, 2.55, 3.65, 3.95,
        "Automatic Incident Creation",
        "If the threat score reaches the defined malicious level, the system automatically creates an incident for analyst review.",
        RED
    )
    add_card(
        slide, 8.52, 2.55, 4.05, 3.95,
        "Evidence Storage",
        "Keeps screenshots and redirect information for investigation and reporting.",
        PURPLE
    )


# ============================================================
# Slide 15 — Dashboard & Model Improvement
# ============================================================

def slide_15():
    slide = new_slide(
        "STEP 14 & 15 • SOC DASHBOARD & MODEL IMPROVEMENT",
        "Showing Results and Improving the System",
        "The final stage closes the loop: analysts review results and confirmed cases improve future detection.",
        15
    )

    add_card(
        slide, 0.72, 2.55, 3.65, 3.95,
        "Security Dashboard",
        "Shows threat levels, screenshots, explanations, and easy-to-understand reports.",
        TEAL
    )
    add_card(
        slide, 4.62, 2.55, 3.65, 3.95,
        "Analyst Feedback",
        "Analysts can confirm whether the detection is correct or incorrect.",
        BLUE
    )
    add_card(
        slide, 8.52, 2.55, 4.05, 3.95,
        "Model Improvement",
        "Saves confirmed cases and uses them as new training data to improve future threat detection.",
        GREEN
    )

    # Bottom loop indicator
    add_connector(slide, 10.55, 6.55, 2.50, 6.55, GREEN, 1.5)
    add_pill(slide, "CONTINUOUS IMPROVEMENT LOOP", 4.95, 6.32, 3.15, PURPLE, BG)


# ============================================================
# Build all slides
# ============================================================

slide_01()
slide_02()
slide_03()
slide_04()
slide_05()
slide_06()
slide_07()
slide_08()
slide_09()
slide_10()
slide_11()
slide_12()
slide_13()
slide_14()
slide_15()

# Save
output = Path(__file__).with_name("PinGuard_AI_Automated_Threat_Inspection.pptx")
prs.save(output)

print("=" * 60)
print("PinGuard AI PowerPoint created successfully!")
print(f"File: {output}")
print(f"Slides: {len(prs.slides)}")
print("=" * 60)
