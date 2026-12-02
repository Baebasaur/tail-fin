import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from xml.sax.saxutils import escape, unescape
from zoneinfo import ZoneInfo

from phrases import flaw_phrase, attack_line, device_type

CLAIMS_URL = "https://api.ransomware.live/v2/recentvictims"
KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

OUTPUT = "tail-fin.svg"
HERE = os.path.dirname(os.path.abspath(__file__))
EASTERN = ZoneInfo("America/New_York")
PER_SOURCE = 2

BG = "#111a21"
BAR_BG = "#192838"
EDGE = "#22333e"
BAR_EDGE = "#304858"
GRAY = "#8e949d"
TEXT = "#cbd1d8"
WHITE = "#f2efe7"
VALUE = "#eef7fe"
BLUE = "#aed2e5"
ALERT = "#a4d2f0"
LEAF = "#a0cd63"
YELLOW = "#eed683"
PINK = "#eecfd8"
MOSS = "#acc79e"
CURSOR = "#e3abb8"
MAX_GREEN = "#8cbc5f"

WIDTH = 830
BAR = 47
FIRST = 76
ROW = 26
GAP = 16
LEFT = 24
TAG_X = 98
TEXT_X = 164
MAX_TEXT = 74
COMMAND_SPEED = 0.07
OUTPUT_SPEED = 0.006
FONT = "Consolas,ui-monospace,SFMono-Regular,Menlo,monospace"

GROUPS = {
    "incransom": "INC Ransom",
    "lockbit3": "LockBit",
    "lockbit5": "LockBit",
    "ransomhub": "RansomHub",
    "blackbasta": "Black Basta",
    "safepay": "SafePay",
    "dragonforce": "DragonForce",
    "bianlian": "BianLian",
    "hunters": "Hunters International",
    "killsec": "KillSec",
    "nightspire": "NightSpire",
    "thegentlemen": "The Gentlemen",
    "worldleaks": "World Leaks",
    "silentransomgroup": "Silent Ransom Group",
    "coinbasecartel": "Coinbase Cartel",
    "everest": "Everest",
    "8base": "8Base",
}

COUNTRIES = {
    "US": "United States", "CA": "Canada", "MX": "Mexico", "BR": "Brazil", "AR": "Argentina",
    "GB": "United Kingdom", "UK": "United Kingdom", "DE": "Germany", "FR": "France", "IT": "Italy",
    "ES": "Spain", "NL": "Netherlands", "BE": "Belgium", "CH": "Switzerland", "AT": "Austria",
    "SE": "Sweden", "NO": "Norway", "DK": "Denmark", "FI": "Finland", "PL": "Poland", "IE": "Ireland",
    "PT": "Portugal", "CZ": "Czechia", "TR": "Turkey", "IL": "Israel", "AE": "UAE", "SA": "Saudi Arabia",
    "IN": "India", "CN": "China", "JP": "Japan", "KR": "South Korea", "TW": "Taiwan", "TH": "Thailand",
    "SG": "Singapore", "MY": "Malaysia", "ID": "Indonesia", "PH": "Philippines", "VN": "Vietnam",
    "AU": "Australia", "NZ": "New Zealand", "ZA": "South Africa", "EG": "Egypt", "NG": "Nigeria",
    "CO": "Colombia", "CL": "Chile", "PE": "Peru",
}


def get_json(url, headers):
    headers["User-Agent"] = "tail-fin"
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)


def parse_time(value):
    if not value:
        return None
    value = value.replace("T", " ").replace("Z", "")[:19]
    for pattern in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(value, pattern).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


def eastern(when):
    return when.astimezone(EASTERN)


def short(text, limit):
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) <= limit:
        return text
    return text[:limit - 1].rstrip(" ,.-·") + "…"


def group_name(group):
    if group.lower() in GROUPS:
        return GROUPS[group.lower()]
    if group.islower():
        return group.title()
    return group


def group_words(group):
    if group.lower().endswith("group"):
        return f"{group} claims"
    if "ransom" in group.lower():
        return f"{group} group claims"
    return f"{group} ransomware group claims"


def get_claims():
    headers = {}
    if os.environ.get("RANSOMWARE_LIVE_KEY"):
        headers["X-API-KEY"] = os.environ["RANSOMWARE_LIVE_KEY"]

    claims = []
    for victim in get_json(CLAIMS_URL, headers):
        when = parse_time(victim.get("discovered")) or parse_time(victim.get("attackdate"))
        if when is None:
            continue
        claims.append({
            "time": when,
            "group": group_name((victim.get("group") or "unknown").strip()),
            "victim": (victim.get("victim") or victim.get("post_title") or "").strip(),
            "country": (victim.get("country") or "").strip().upper(),
            "sector": (victim.get("activity") or "").strip(),
        })

    claims.sort(key=lambda claim: claim["time"], reverse=True)
    return claims


def get_kev():
    catalog = get_json(KEV_URL, {})
    flaws = catalog["vulnerabilities"]
    flaws.reverse()
    flaws.sort(key=lambda flaw: flaw["dateAdded"], reverse=True)
    return flaws, parse_time(catalog.get("dateReleased"))


def get_nvd(start, end):
    headers = {}
    if os.environ.get("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]

    cves = []
    index = 0
    while True:
        query = urllib.parse.urlencode({
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "resultsPerPage": 2000,
            "startIndex": index,
        })
        page = get_json(NVD_URL + "?" + query, headers)
        cves += [item["cve"] for item in page.get("vulnerabilities", [])]
        index += page.get("resultsPerPage", 0)
        if index >= page.get("totalResults", 0) or page.get("resultsPerPage", 0) == 0:
            break
        time.sleep(1 if headers else 6)
    return cves


def cvss(cve):
    metrics = cve.get("metrics", {})
    for name in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30"):
        found = metrics.get(name) or []
        found.sort(key=lambda metric: metric.get("type") != "Primary")
        if found:
            data = found[0]["cvssData"]
            return data.get("baseScore", 0.0), data.get("baseSeverity", "")
    return 0.0, ""


def english(cve):
    for line in cve.get("descriptions", []):
        if line.get("lang") == "en":
            return line["value"]
    return ""


def product_name(cve):
    text = english(cve)
    word = r"[A-Z][\w.\-]*"
    patterns = [
        rf"(?:found|identified|discovered|detected|exists|was) in ({word}(?: {word}){{0,3}})",
        rf"^({word}(?: {word}){{0,3}}) (?:before|through|prior|up to|versions?|v?\d|allows|contains|is|has|had)\b",
        rf"\bin ({word}(?: {word}){{0,3}})",
    ]
    for pattern in patterns:
        match = re.search(pattern, text)
        if match and match.group(1) not in ("A", "An", "The", "This", "In"):
            return match.group(1)

    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                parts = match.get("criteria", "").split(":")
                if len(parts) > 4:
                    vendor = parts[3].replace("_", " ").title()
                    product = parts[4].replace("_firmware", "").replace("_", " ").title()
                    return f"{vendor} {product}"
    return cve["id"]


def kev_product(flaw):
    vendor = flaw["vendorProject"].strip()
    product = re.sub(r"\s*\(.*?\)", "", flaw["product"]).strip()
    if product.lower().startswith(vendor.lower()):
        return product
    return f"{vendor} {product}"


def top_two(counter):
    return ", ".join(name.lower() for name, count in counter.most_common(2)) or "unknown"


def build(claims, kev, released, cves):
    end = claims[0]["time"]
    start = end - timedelta(hours=24)
    recent = [claim for claim in claims if claim["time"] >= start]

    groups = Counter(claim["group"] for claim in recent)
    sectors = Counter(claim["sector"] for claim in recent if claim["sector"] and claim["sector"].lower() != "not found")
    countries = Counter(claim["country"] for claim in recent if claim["country"])
    top_group = groups.most_common(1)[0][0] if groups else "none"
    top_country = countries.most_common(1)[0][0] if countries else ""

    first_day = start.strftime("%Y-%m-%d")
    last_day = end.strftime("%Y-%m-%d")
    new_kev = [flaw for flaw in kev if first_day <= flaw["dateAdded"] <= last_day]

    critical = []
    for cve in cves:
        score, severity = cvss(cve)
        if severity.upper() == "CRITICAL":
            critical.append((cve, score))

    stats = {
        "sectors": top_two(sectors),
        "new": f"{len(cves):,}",
        "claims": f"{len(recent):,}",
        "critical": f"{len(critical):,}",
        "group": top_group,
        "exploited": f"{len(new_kev):,}",
        "country": COUNTRIES.get(top_country, top_country or "unknown"),
    }

    entries = []

    seen = set()
    for claim in claims:
        if claim["group"] in seen or not claim["victim"] or "..." in claim["victim"] or "*" in claim["victim"]:
            continue
        seen.add(claim["group"])
        lead = group_words(claim["group"]) + " an attack on "
        victim = short(claim["victim"], MAX_TEXT - len(lead))
        entries.append((eastern(claim["time"]), "CRIME", PINK, [(lead, False), (victim, True)]))
        if len(seen) == PER_SOURCE:
            break

    seen = set()
    for flaw in kev:
        if flaw["dateAdded"] != kev[0]["dateAdded"]:
            break
        product = kev_product(flaw)
        if product in seen:
            continue
        seen.add(product)
        if released and released.strftime("%Y-%m-%d") == flaw["dateAdded"]:
            when = eastern(released)
        else:
            when = None
        phrase = flaw_phrase(flaw["shortDescription"], flaw.get("cwes", []))
        extra = sum(len(text) for text, blue in attack_line(phrase, product)) - MAX_TEXT
        if extra > 0:
            product = short(product, len(product) - extra)
        entries.append((when, "ATTKS", MOSS, attack_line(phrase, product)))
        if len(seen) == PER_SOURCE:
            break

    critical.sort(key=lambda item: item[0]["published"], reverse=True)
    seen = set()
    for cve, score in critical:
        product = product_name(cve)
        if product in seen:
            continue
        seen.add(product)
        device = device_type(english(cve))
        if device and device not in product.lower():
            product += " " + device
        entries.append((eastern(parse_time(cve["published"])), "ALERT", ALERT,
                        [(f"CRIT {score:.1f} · ", False), (short(product, MAX_TEXT - 12), True)]))
        if len(seen) == PER_SOURCE:
            break

    return datetime.now(timezone.utc), stats, entries


def spans(pieces):
    return "".join(f'<tspan fill="{BLUE if blue else TEXT}">{escape(text)}</tspan>' for text, blue in pieces)


def prompt(command=True):
    line = (f'<tspan fill="{LEAF}">baebasaur@lily.pad</tspan>'
            f'<tspan fill="{GRAY}">:~$ </tspan>')
    if command:
        return line + f'<tspan fill="{YELLOW}">tail -fin /var/log/lily.pad</tspan>'
    return line + f'<tspan class="c" fill="{CURSOR}"> ▌</tspan>'


def typed(content, start, speed, slow_color=None):
    out = ""
    clock = start
    slow = False
    for part in re.split(r"(<[^>]+>)", content):
        if part.startswith("<"):
            if slow_color and part.startswith("<tspan"):
                slow = slow_color in part
            out += part
            continue
        for char in unescape(part):
            if char == " ":
                out += " "
            else:
                out += f'<tspan class="t" style="animation-delay:{clock:.3f}s">{escape(char)}</tspan>'
            if slow or not slow_color:
                clock += COMMAND_SPEED if slow else speed
    return out, clock


def window_buttons():
    pixels = []
    pixels.append(f'<rect x="755" y="25" width="12" height="4" fill="{ALERT}"/>')
    pixels.append(f'<rect x="780" y="18" width="10" height="10" fill="none" stroke="{MAX_GREEN}" stroke-width="3"/>')
    for step in range(4):
        for x, y in ((step, step), (3 - step, step)):
            pixels.append(f'<rect x="{803 + x * 3}" y="{17 + y * 3}" width="3" height="3" fill="{CURSOR}"/>')
    return "".join(pixels)


def render(updated, stats, entries):
    rows = []
    rows.append((f'<text x="{LEFT}">{prompt()}</text>', False))
    stamp = eastern(updated)
    rows.append((f'<text x="{LEFT}"><tspan fill="{GRAY}">last updated </tspan>'
                 f'<tspan fill="{BLUE}">{stamp.strftime("%b")} {stamp.day}, {stamp.strftime("%Y %H:%M %Z")}</tspan></text>', False))

    rows.append((f'<text x="{LEFT}" fill="{WHITE}" font-weight="bold">past 24 hours</text>', True))
    grid = [
        ("top sectors", stats["sectors"], None, None),
        ("new flaws", stats["new"], "ransomware claims", stats["claims"]),
        ("critical", stats["critical"], "most active group", stats["group"]),
        ("exploited flaws", stats["exploited"], "top country", stats["country"]),
    ]
    for label, value, label2, value2 in grid:
        row = (f'<text x="41" fill="{BLUE}">{label}</text>'
               f'<text x="200" fill="{VALUE}">{escape(value)}</text>')
        if label2:
            row += (f'<text x="284" fill="{BLUE}">{label2}</text>'
                    f'<text x="443" fill="{VALUE}">{escape(short(value2, 40))}</text>')
        rows.append((row, False))

    first = True
    for when, tag, color, pieces in entries:
        clock = when.strftime("%H:%M:%S") if when else "--:--:--"
        rows.append((f'<text x="{LEFT}" fill="{GRAY}">{clock}</text>'
                     f'<text x="{TAG_X}" fill="{PINK if tag == "CRIME" else TEXT}">[<tspan fill="{color}">{tag}</tspan>]</text>'
                     f'<text x="{TEXT_X}">{spans(pieces)}</text>', first))
        first = False

    rows.append((f'<text x="{LEFT}">{prompt(command=False)}</text>', True))

    body = []
    y = FIRST - ROW
    clock = 0.4
    for number, (content, gap) in enumerate(rows):
        y += ROW + (GAP if gap else 0)
        content = content.replace("<text ", f'<text y="{y}" ')
        if number == 0:
            content, clock = typed(content, clock, 0, YELLOW)
            clock += 0.5
        elif number == len(rows) - 1:
            content = f'<g class="l" style="animation-delay:{clock + 0.2:.3f}s">{content}</g>'
        else:
            content, clock = typed(content, clock, OUTPUT_SPEED)
            clock += 0.04
        body.append(content)
    height = y + 37

    with open(os.path.join(HERE, "assets", "title.svg")) as file:
        title = file.read()
    with open(os.path.join(HERE, "assets", "lilypad.svg")) as file:
        lilypad = file.read()

    return f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height}" width="{WIDTH}" height="{height}" role="img" aria-label="~/tail -fin: threat activity from the past 24 hours">
<style>
.t{{fill-opacity:0;animation:on .01s forwards}}
@keyframes on{{to{{fill-opacity:1}}}}
.l{{opacity:0;animation:in .01s forwards}}
@keyframes in{{to{{opacity:1}}}}
.c{{animation:blink 1.1s steps(1) infinite}}
@keyframes blink{{50%{{fill-opacity:0}}}}
text{{font-family:{FONT};font-size:14px;white-space:pre}}
</style>
<clipPath id="box"><rect width="{WIDTH}" height="{height}" rx="10"/></clipPath>
<g clip-path="url(#box)">
<rect width="{WIDTH}" height="{height}" fill="{BG}"/>
<rect width="{WIDTH}" height="{BAR}" fill="{BAR_BG}"/>
<line x1="0" y1="{BAR - 0.5}" x2="{WIDTH}" y2="{BAR - 0.5}" stroke="{BAR_EDGE}"/>
</g>
<rect x="0.5" y="0.5" width="{WIDTH - 1}" height="{height - 1}" rx="10" fill="none" stroke="{EDGE}"/>
<g shape-rendering="crispEdges" transform="translate(-6 -2)">{title}</g>
<g shape-rendering="crispEdges">{window_buttons()}</g>
{"".join(body)}
<g shape-rendering="crispEdges" transform="translate({WIDTH - 66} {height - 58}) scale(3)">{lilypad}</g>
</svg>
'''


def main():
    try:
        claims = get_claims()
        kev, released = get_kev()
        end = claims[0]["time"]
        cves = get_nvd(end - timedelta(hours=24), end)
    except Exception as error:
        print(f"fetch failed, leaving {OUTPUT} alone: {error}")
        sys.exit(1)

    updated, stats, entries = build(claims, kev, released, cves)
    with open(os.path.join(HERE, OUTPUT), "w", encoding="utf-8") as file:
        file.write(render(updated, stats, entries))
    print(f"wrote {OUTPUT}: {len(entries)} entries")


if __name__ == "__main__":
    main()
