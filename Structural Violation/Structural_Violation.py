"""
VPPA L1 + L2 + L3 detector with "Missed by Filter List" pipeline and Meta Pixel detection
Usage: 
Single Mode: python Structural_Violation.py --target <target_url> --output <results.json>
Batch Mode: python Structural_Violation.py --batch <urls.txt> --output <results_folder/>
"""
from __future__ import annotations
import argparse, asyncio, base64, json, math, re, time
from collections import Counter
from pathlib import Path
from typing import Dict, List, Set, Tuple
from urllib.parse import urlsplit, parse_qs
import tldextract
from playwright.async_api import async_playwright, Browser, BrowserContext, Page, Route, Response
from meta_pixel_detector import MetaPixelDetector

try:
    import dns.resolver
except ImportError:
    dns = None

DOMAIN_RULE_RE = re.compile(r"^\|\|([a-zA-Z0-9.-]+)\^$")

# Storage monitoring JavaScript
STORAGE_JS = """(()=>{const e=[];const r=(t,k,v)=>e.push({time:Date.now(),type:t,key:k,value:v});const c=Object.getOwnPropertyDescriptor(Document.prototype,'cookie')||Object.getOwnPropertyDescriptor(HTMLDocument.prototype,'cookie');Object.defineProperty(document,'cookie',{set(v){r('cookie',undefined,v);return c.set.call(this,v);},get(){return c.get.call(this);}});const s=Storage.prototype.setItem;Storage.prototype.setItem=function(k,v){r(this===localStorage?'localStorage':'sessionStorage',k,v);return s.call(this,k,v);};const o=indexedDB.open;indexedDB.open=function(n,v){r('indexedDB',n,v);return o.apply(this,arguments);};const originalSendBeacon = navigator.sendBeacon;navigator.sendBeacon = function(url, data) {e.push({time: Date.now(), type: 'beacon', url: url, data: data});return originalSendBeacon.apply(this, arguments);};const originalFetch = window.fetch;window.fetch = function(url, options) {e.push({time: Date.now(), type: 'fetch', url: url, options: options});return originalFetch.apply(this, arguments);};window.__earlyStorageEvents=e;})();"""



def regdom(u: str) -> str:
    return tldextract.extract(u).registered_domain

def same_org(a: str, b: str) -> bool:
    return regdom(a) == regdom(b)

def resolves_to_tracker(host: str, tracker_domains: Set[str]) -> Tuple[bool, str]:
    if dns is None:
        return False, ""
    try:
        ans = dns.resolver.resolve(host, "CNAME", lifetime=2)
        target = str(ans[0].target).rstrip(".")
        return regdom(target) in tracker_domains, target
    except Exception:
        return False, ""

def load_tracker_domains(paths: List[Path]) -> Set[str]:
    out: Set[str] = set()
    for p in paths:
        if not p.exists():
            continue
        if p.suffix.lower() == '.json':
            try:
                data = json.loads(p.read_text(errors="ignore"))
                if "entities" in data:
                    for entity in data["entities"].values():
                        if "properties" in entity:
                            out.update(domain.lower() for domain in entity["properties"])
                        if "resources" in entity:
                            out.update(domain.lower() for domain in entity["resources"])
            except Exception as e:
                print(f"Warning: Could not parse JSON file {p}: {e}")
                continue
        else:
            for line in p.read_text(errors="ignore").splitlines():
                line = line.strip()
                if not line or line.startswith("!"):
                    continue
                m = DOMAIN_RULE_RE.match(line)
                if m:
                    out.add(m.group(1).lower())
    return out

def calculate_entropy(text: str) -> float:
    if not text:
        return 0.0
    char_counts = {}
    for char in text:
        char_counts[char] = char_counts.get(char, 0) + 1
    length = len(text)
    entropy = 0.0
    for count in char_counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy

def is_functional_cookie(name: str, value: str = "") -> bool:
    name_lower, value_lower = name.lower(), value.lower()
    functional_patterns = ["phpsessid", "session", "sess", "sid", "auth", "login", "user", "member", "pref", "preference", "setting", "config", "lang", "language", "locale", "region", "theme", "skin", "style", "css", "cart", "basket", "order", "checkout", "csrf", "token", "nonce", "security", "captcha", "recaptcha", "hcaptcha", "consent", "gdpr", "privacy", "cookie", "debug", "test", "dev", "staging"]
    functional_values = ["true", "false", "1", "0", "yes", "no", "en", "us", "gb", "de", "fr", "es", "it", "light", "dark", "auto", "default"]
    return any(pattern in name_lower for pattern in functional_patterns) or value_lower in functional_values

def likely_identifier(name: str, val: str, jar1: Dict[str, Set[str]], jar2: Dict[str, Set[str]]) -> bool:
    if not ((name, val) in jar1 and (name, val) not in jar2) or len(val) <= 10 or is_functional_cookie(name, val):
        return False
    entropy = calculate_entropy(val)
    if entropy < 2.0:
        return False
    static_patterns = [r'^[0-9]+$', r'^[a-zA-Z]+$', r'^[01]+$', r'^[a-f0-9]{8}$', r'^[a-f0-9]{16}$']
    return not any(re.match(pattern, val) for pattern in static_patterns)

def extract_params(req) -> Dict[str, List[str]]:
    qs = parse_qs(urlsplit(req.url).query)
    if req.method == "POST":
        try:
            body = req.post_data or ""
            qs.update(parse_qs(body))
        except Exception:
            pass
    return qs

def likely_identifier_in_body(body: bytes) -> bool:
    try:
        body_str = body.decode('utf-8', errors='ignore')
        patterns = [r'[a-zA-Z0-9]{16,}', r'[a-f0-9]{32}', r'[a-f0-9]{40}', r'[A-Za-z0-9+/]{20,}={0,2}']
        return any(re.search(pattern, body_str) for pattern in patterns)
    except Exception:
        return False

def safe_base64_decode(s: str) -> str:
    try:
        padding = 4 - (len(s) % 4)
        if padding != 4:
            s += "=" * padding
        return base64.b64decode(s).decode('utf-8', errors='ignore')
    except Exception:
        return ""

def detect_uid_pattern_in_value(value: str) -> str | None:
    uid_patterns = [(r'\b[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\b', 'uuid'), (r'\b[a-f0-9]{30,}\b', 'long_hex'), (r'\b[0-9]{15,}\b', 'numeric'), (r'\b[A-Za-z0-9]{20,}\b', 'alphanumeric')]
    for pattern, pattern_type in uid_patterns:
        if re.search(pattern, value):
            return pattern_type
    base64_match = re.search(r'\b[A-Za-z0-9+/]{20,}={0,2}\b', value)
    if base64_match:
        s = base64_match.group()
        if re.search(r'[^a-f0-9]', s, re.I):
            return 'base64'
    return None

def parse_gif_dimensions(body: bytes) -> tuple[int, int] | None:
    try:
        if len(body) >= 10 and (body[:6] in (b"GIF87a", b"GIF89a")):
            width = body[6] | (body[7] << 8)
            height = body[8] | (body[9] << 8)
            return width, height
    except Exception:
        pass
    return None

def parse_png_dimensions(body: bytes) -> tuple[int, int] | None:
    try:
        if len(body) >= 24 and body[:8] == b"\x89PNG\r\n\x1a\n":
            width = int.from_bytes(body[16:20], "big", signed=False)
            height = int.from_bytes(body[20:24], "big", signed=False)
            return width, height
    except Exception:
        pass
    return None

def parse_jpeg_dimensions(body: bytes) -> tuple[int, int] | None:
    try:
        if len(body) < 4 or body[0:2] != b"\xff\xd8":
            return None
        i = 2
        while i + 1 < len(body):
            if body[i] != 0xFF:
                i += 1
                continue
            # Skip fill bytes 0xFF
            while i < len(body) and body[i] == 0xFF:
                i += 1
            if i >= len(body):
                break
            marker = body[i]
            i += 1
            if marker in (0xD8, 0xD9):
                continue
            if i + 1 >= len(body):
                break
            seg_len = (body[i] << 8) + body[i + 1]
            if seg_len < 2:
                break
            if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                if i + 7 < len(body):
                    height = (body[i + 3] << 8) + body[i + 4]
                    width = (body[i + 5] << 8) + body[i + 6]
                    return width, height
                else:
                    return None
            i += seg_len
    except Exception:
        pass
    return None

def get_image_dimensions(content_type: str, body: bytes) -> tuple[int, int] | None:
    ct = (content_type or "").lower()
    dims: tuple[int, int] | None = None
    if "png" in ct:
        dims = parse_png_dimensions(body)
    elif "gif" in ct:
        dims = parse_gif_dimensions(body)
    elif "jpeg" in ct or "jpg" in ct:
        dims = parse_jpeg_dimensions(body)
    else:
        if body[:8] == b"\x89PNG\r\n\x1a\n":
            dims = parse_png_dimensions(body)
        elif len(body) >= 10 and (body[:6] in (b"GIF87a", b"GIF89a")):
            dims = parse_gif_dimensions(body)
        elif body[:2] == b"\xff\xd8":
            dims = parse_jpeg_dimensions(body)
    return dims

def is_invisible_pixel(content_type: str, headers: dict, body: bytes) -> bool:
    try:
        dims = get_image_dimensions(content_type, body)
        if dims is not None:
            width, height = dims
            if width == 1 and height == 1:
                return True
            return False
        cl_raw = headers.get("content-length", "0")
        try:
            cl = int(cl_raw) if isinstance(cl_raw, str) else int(cl_raw or 0)
        except Exception:
            cl = 0
        if cl == 0 or len(body) == 0:
            return True
        return False
    except Exception:
        return False

def derive_google_analytics_id_variants(cookie_value: str) -> list[str]:
    try:
        parts = cookie_value.split(".")
        if len(parts) >= 2:
            z_c = f"{parts[-2]}.{parts[-1]}"
            return [z_c]
    except Exception:
        pass
    return []

def detect_uid_in_query_params(url: str) -> str | None:
    try:
        parsed = urlsplit(url)
        query_params = parse_qs(parsed.query)
        for param_name, param_values in query_params.items():
            for value in param_values:
                uid_pattern = detect_uid_pattern_in_value(value)
                if uid_pattern:
                    return f"{uid_pattern}:{value}"
        return None
    except Exception:
        return None

async def scan(url: str, secs: int, list_paths: List[Path]) -> Dict:
    bl = load_tracker_domains(list_paths)
    origin = regdom(url)
    
    pre_consent_requests, known_contacts, sharing_events, ident_cookies = [], [], [], {}
    uid_events, pixel_cookies, pixel_request_cookies, pixel_identifier_links = [], [], [], []
    meta_pixel_detector = MetaPixelDetector()
    meta_pixel_results = {}

    async with async_playwright() as p:
        browser: Browser = await p.firefox.launch(headless=True)
        ctx1: BrowserContext = await browser.new_context(ignore_https_errors=True)
        await ctx1.add_init_script(STORAGE_JS)
        page1: Page = await ctx1.new_page()
        
        ctx2: BrowserContext = await browser.new_context(ignore_https_errors=True)
        await ctx2.add_init_script(STORAGE_JS)
        page2: Page = await ctx2.new_page()

        # Register handlers BEFORE navigation to capture initial requests/responses
        def add_known(u: str, pixel: bool = False, cname: bool = False, cname_target: str = ""):
            known_contacts.append({"url": u, "pixel": pixel, "cname_cloaked": cname, "cname_target": cname_target})

        def on_req(req, context_name="ctx1"):
            d = regdom(req.url)
            host = (urlsplit(req.url).hostname or "").lower()
            third = not same_org(origin, d)
            # Only treat as tracker if it is third-party OR if later proven CNAME-cloaked (handled in response)
            tracker_match = third and ((d in bl) or (host in bl))
            rec = {"url": req.url, "method": req.method, "third_party": third, "tracker_hit": tracker_match}
            if context_name == "ctx1":
                pre_consent_requests.append(rec)
                if rec["tracker_hit"]:
                    add_known(req.url)
                if req.resource_type != "font":
                    uid_pattern = detect_uid_in_query_params(req.url)
                    if uid_pattern and third:
                        uid_events.append({"url": req.url, "uid_pattern": uid_pattern, "receiver": regdom(req.url)})
                if req.resource_type == "image":
                    cookie_header = req.headers.get("cookie", "")
                    if cookie_header:
                        pixel_request_cookies.append({"pixel_url": req.url, "cookie_header": cookie_header, "domain": regdom(req.url), "timestamp": time.time()})
            if context_name == "ctx1":
                params = extract_params(req)
                sender = regdom(origin)
                for (cookie_name, cookie_val) in ident_cookies.get(sender, {}).items():
                    for k, vlist in params.items():
                        for v in vlist:
                            if (cookie_val in v or v.endswith(cookie_val) or safe_base64_decode(v) == cookie_val):
                                sharing_events.append({"sender": sender, "receiver": regdom(req.url), "ident": cookie_name, "via": k, "url": req.url})


        async def on_resp(resp: Response, context_name="ctx1"):
            try:
                req = resp.request
                d = regdom(req.url)
                if req.resource_type == "image":
                    headers = await resp.all_headers()
                    content_type = headers.get("content-type", "").lower()
                    try:
                        body = await resp.body()
                    except Exception:
                        body = b""
                    is_pixel = is_invisible_pixel(content_type, headers, body)
                    if is_pixel:
                        add_known(req.url, pixel=True)
                        set_cookie = headers.get("set-cookie", "")
                        if set_cookie:
                            pixel_cookies.append({"pixel_url": req.url, "set_cookie": set_cookie, "domain": regdom(req.url), "timestamp": time.time()})
                host = (urlsplit(req.url).hostname or "").lower()
                if host and same_org(origin, host) and host != origin:
                    is_cname, target_domain = resolves_to_tracker(host, bl)
                    if is_cname:
                        add_known(req.url, cname=True, cname_target=target_domain)
            except Exception:
                pass

        async def capture_body(route: Route):
            req = route.request
            try:
                body = await req.post_data_raw()
                if body and likely_identifier_in_body(body):
                    sender = regdom(origin)
                    for (cookie_name, cookie_val) in ident_cookies.get(sender, {}).items():
                        body_str = body.decode('utf-8', errors='ignore')
                        if cookie_val in body_str:
                            sharing_events.append({"sender": sender, "receiver": regdom(req.url), "ident": cookie_name, "via": "POST_BODY", "url": req.url})
            except Exception:
                pass
            await route.continue_()

        ctx1.on("request", lambda req: on_req(req, "ctx1"))
        ctx2.on("request", lambda req: on_req(req, "ctx2"))
        ctx1.on("response", lambda resp: asyncio.create_task(on_resp(resp, "ctx1")))
        ctx2.on("response", lambda resp: asyncio.create_task(on_resp(resp, "ctx2")))
        await ctx1.route("**/*", capture_body)
        await ctx2.route("**/*", capture_body)

        # Meta Pixel detection (after listeners are in place)
        await meta_pixel_detector.setup_network_monitoring(page1)
        await page1.goto(url, wait_until="domcontentloaded")
        await page1.wait_for_timeout(2000)
        results = await asyncio.gather(
            meta_pixel_detector.detect_network_requests(page1),
            meta_pixel_detector.analyze_javascript_context(page1),
            meta_pixel_detector.scan_dom_for_pixels(page1),
            meta_pixel_detector.monitor_user_interactions(page1)
        )
        meta_pixel_results = meta_pixel_detector.compile_results(results)

        def add_known(u: str, pixel: bool = False, cname: bool = False, cname_target: str = ""):
            known_contacts.append({"url": u, "pixel": pixel, "cname_cloaked": cname, "cname_target": cname_target})

        def on_req(req, context_name="ctx1"):
            d = regdom(req.url)
            third = not same_org(origin, d)
            rec = {"url": req.url, "method": req.method, "third_party": third, "tracker_hit": d in bl}
            
            if context_name == "ctx1":
                pre_consent_requests.append(rec)
                if rec["tracker_hit"]:
                    add_known(req.url)
                
                if req.resource_type != "font":
                    uid_pattern = detect_uid_in_query_params(req.url)
                    if uid_pattern and third:
                        uid_events.append({"url": req.url, "uid_pattern": uid_pattern, "receiver": regdom(req.url)})
                
                if req.resource_type == "image":
                    cookie_header = req.headers.get("cookie", "")
                    if cookie_header:
                        pixel_request_cookies.append({"pixel_url": req.url, "cookie_header": cookie_header, "domain": regdom(req.url), "timestamp": time.time()})
            
            if context_name == "ctx1":
                params = extract_params(req)
                sender = regdom(origin)
                for (cookie_name, cookie_val) in ident_cookies.get(sender, {}).items():
                    ga_variants = derive_google_analytics_id_variants(cookie_val)
                    for k, vlist in params.items():
                        for v in vlist:
                            dec = safe_base64_decode(v)
                            match = False
                            if cookie_val and v:
                                if v == cookie_val or cookie_val in v or v.endswith(cookie_val):
                                    match = True
                            if not match and dec:
                                if dec == cookie_val or (cookie_val and cookie_val in dec):
                                    match = True
                            if not match and ga_variants:
                                if any((gv and ((v and (gv == v or gv in v)) or (dec and (gv == dec or gv in dec)))) for gv in ga_variants):
                                    match = True
                            if match:
                                sharing_events.append({"sender": sender, "receiver": regdom(req.url), "ident": cookie_name, "via": k, "url": req.url})
        
        ctx1.on("request", lambda req: on_req(req, "ctx1"))
        ctx2.on("request", lambda req: on_req(req, "ctx2"))

        async def on_resp(resp: Response, context_name="ctx1"):
            try:
                req = resp.request
                d = regdom(req.url)
                if req.resource_type == "image":
                    headers = await resp.all_headers()
                    content_type = headers.get("content-type", "").lower()
                    try:
                        body = await resp.body()
                    except Exception:
                        body = b""
                    is_pixel = is_invisible_pixel(content_type, headers, body)
                    if is_pixel:
                        add_known(req.url, pixel=True)
                        set_cookie = headers.get("set-cookie", "")
                        if set_cookie:
                            pixel_cookies.append({"pixel_url": req.url, "set_cookie": set_cookie, "domain": regdom(req.url), "timestamp": time.time()})
                
                host = (urlsplit(req.url).hostname or "").lower()
                if host and host != origin and same_org(origin, host):
                    is_cname, target_domain = resolves_to_tracker(host, bl)
                    if is_cname:
                        add_known(req.url, cname=True, cname_target=target_domain)
            except Exception:
                pass
        
        ctx1.on("response", lambda resp: asyncio.create_task(on_resp(resp, "ctx1")))
        ctx2.on("response", lambda resp: asyncio.create_task(on_resp(resp, "ctx2")))

        async def capture_body(route: Route):
            req = route.request
            try:
                body = await req.post_data_raw()
                if body and likely_identifier_in_body(body):
                    sender = regdom(origin)
                    for (cookie_name, cookie_val) in ident_cookies.get(sender, {}).items():
                        body_str = body.decode('utf-8', errors='ignore')
                        ga_variants = derive_google_analytics_id_variants(cookie_val)
                        if (cookie_val and cookie_val in body_str) or any((gv and gv in body_str) for gv in ga_variants):
                            sharing_events.append({"sender": sender, "receiver": regdom(req.url), "ident": cookie_name, "via": "POST_BODY", "url": req.url})
            except Exception:
                pass
            await route.continue_()
        
        await ctx1.route("**/*", capture_body)
        await ctx2.route("**/*", capture_body)

        await page2.goto(url, wait_until="domcontentloaded")
        await asyncio.sleep(secs)
        
        await page1.evaluate("window.scrollBy(0,100)")
        await page1.keyboard.press("ArrowDown")
        await page1.evaluate("window.scrollBy(0,-50)")
        await page2.evaluate("window.scrollBy(0,100)")
        await page2.keyboard.press("ArrowDown")
        await page2.evaluate("window.scrollBy(0,-50)")
        await asyncio.sleep(secs)

        storage_events1 = await page1.evaluate("window.__earlyStorageEvents || []")
        storage_events2 = await page2.evaluate("window.__earlyStorageEvents || []")
        
        beacon_events, fetch_events, known_tracker_fetch_events, unknown_tracker_fetch_events = [], [], [], []
        
        for ev in storage_events1:
            if ev["type"] == "beacon":
                beacon_events.append({"url": ev.get("url", ""), "data": ev.get("data", "")})
            elif ev["type"] == "fetch":
                fetch_url = ev.get("url", "")
                if isinstance(fetch_url, str) and fetch_url:
                    fetch_domain = regdom(fetch_url)
                    if fetch_domain and not same_org(origin, fetch_domain):
                        fetch_event = {"url": fetch_url, "options": ev.get("options", {}), "domain": fetch_domain}
                        fetch_events.append(fetch_event)
                        if fetch_domain in bl:
                            known_tracker_fetch_events.append(fetch_event)
                        else:
                            unknown_tracker_fetch_events.append(fetch_event)
        
        jar1, jar2 = {}, {}
        for ev in storage_events1:
            if ev["type"] == "cookie":
                cookie_str = ev["value"] or ""
                if cookie_str and "=" in cookie_str:
                    name = cookie_str.split("=")[0]
                    val = cookie_str.split("=", 1)[1].split(";")[0]
                    jar1.setdefault(name, set()).add(val)
        
        for ev in storage_events2:
            if ev["type"] == "cookie":
                cookie_str = ev["value"] or ""
                if cookie_str and "=" in cookie_str:
                    name = cookie_str.split("=")[0]
                    val = cookie_str.split("=", 1)[1].split(";")[0]
                    jar2.setdefault(name, set()).add(val)
        
        for name, vals in jar1.items():
            for val in vals:
                if likely_identifier(name, val, jar1, jar2):
                    ident_cookies.setdefault(origin, {})[name] = val
        
        await ctx1.close()
        await ctx2.close()
        await browser.close()

    # Post-processing

    def link_pixels_with_identifiers():
        for pixel_cookie in pixel_cookies:
            for cookie_name, cookie_val in ident_cookies.get(origin, {}).items():
                if cookie_val in pixel_cookie["set_cookie"]:
                    pixel_identifier_links.append({"pixel": pixel_cookie["pixel_url"], "identifier": cookie_name, "via": "set_cookie", "evidence": pixel_cookie["set_cookie"], "domain": pixel_cookie["domain"]})
        
        for pixel_req in pixel_request_cookies:
            for cookie_name, cookie_val in ident_cookies.get(origin, {}).items():
                if cookie_val in pixel_req["cookie_header"]:
                    pixel_identifier_links.append({"pixel": pixel_req["pixel_url"], "identifier": cookie_name, "via": "cookie_header", "evidence": pixel_req["cookie_header"], "domain": pixel_req["domain"]})
    
    link_pixels_with_identifiers()

    pre_track = [r for r in pre_consent_requests if r["tracker_hit"]]
    extra_pre = sorted({regdom(r["url"]) for r in pre_consent_requests if r["third_party"] and not r["tracker_hit"]})
    unknown_domains = {regdom(e["receiver"]) for e in sharing_events if regdom(e["receiver"]) not in bl}
    l10_structural = [e for e in sharing_events if regdom(e["receiver"]) not in bl]

    # Cookie analysis
    ANALYTICS_PATTERNS = {"google": ["_ga", "_gid", "_gat", "_gac", "AMP_TOKEN", "NID"], "facebook": ["_fbp", "fr", "datr", "sb", "c_user", "xs"], "twitter": ["auth_token", "ct0", "twid", "guest_id"], "adobe": ["s_cc", "s_sq", "s_vi", "AMCV_", "demdex"], "hotjar": ["_hjid", "_hjSessionUser_", "_hjIncludedInSessionSample"], "mixpanel": ["mp_", "distinct_id"], "segment": ["ajs_", "ajs_user_id", "ajs_group_id"], "general": ["_ga", "_gid", "analytics", "tracking", "pixel", "beacon", "utm_"]}
    
    def categorize_cookie(name: str, value: str = "") -> str:
        name_lower, value_lower = name.lower(), value.lower()
        for category, patterns in ANALYTICS_PATTERNS.items():
            for pattern in patterns:
                if pattern.lower() in name_lower or pattern.lower() in value_lower:
                    return "analytics"
        return "functional" if any(func in name_lower for func in ["session", "auth", "login", "user", "pref", "lang", "theme"]) else "unknown"
    
    def parse_cookie_attributes(cookie_str: str) -> Dict[str, str]:
        attrs = {}
        parts = cookie_str.split("; ")
        if "=" in parts[0]:
            name_value = parts[0].split("=", 1)
            attrs["name"] = name_value[0]
            attrs["value"] = name_value[1] if len(name_value) > 1 else ""
        for part in parts[1:]:
            if "=" in part:
                key, value = part.split("=", 1)
                attrs[key.lower()] = value
            else:
                attrs[part.lower()] = "true"
        return attrs
    
    storage_flags = []
    for ev in storage_events1:
        if ev["type"] == "cookie":
            cookie_str = ev["value"] or ""
            if cookie_str:
                attrs = parse_cookie_attributes(cookie_str)
                name = attrs.get("name", "")
                value = attrs.get("value", "")
                if name:
                    category = categorize_cookie(name, value)
                    storage_flags.append({"name": name, "domain": attrs.get("domain", ""), "expires": attrs.get("expires", ""), "category": category, "requires_consent": category == "analytics", "value_preview": value[:50] + "..." if len(value) > 50 else value})

    # Derive known/unknown beacon event counts (third-party only)
    known_tracker_beacon_events_count = 0
    unknown_tracker_beacon_events_count = 0
    for ev in beacon_events:
        beacon_url = ev.get("url", "")
        if isinstance(beacon_url, str) and beacon_url:
            beacon_domain = regdom(beacon_url)
            if beacon_domain and not same_org(origin, beacon_domain):
                if beacon_domain in bl:
                    known_tracker_beacon_events_count += 1
                else:
                    unknown_tracker_beacon_events_count += 1

    summary = {
        "L1": {
            "total_pre_consent_requests": len(pre_consent_requests),
            "first_party_domains": sorted({regdom(r["url"]) for r in pre_consent_requests if not r["third_party"]}),
            # Count only pre-consent known-tracker requests (ctx1)
            "known_third_party_count": len(pre_track),
            "known_third_party_domains": sorted({regdom(r["url"]) for r in pre_track}),
            "unlisted_third_party_count": len(extra_pre),
            "unlisted_third_party_domains": extra_pre,
        },
        "L2": {
            # L4 reflects pre-consent known-tracker contact only
            "total_known_tracker_requests": len(pre_track),
            "known_tracker_domains": sorted({regdom(r["url"]) for r in pre_track}),
            "known_tracker_domain_counts": dict(Counter(regdom(r["url"]) for r in pre_track)),
        },
        "L3": {
            "invisible_pixels_detected": sum(1 for k in known_contacts if k.get("pixel", False)),
            "invisible_pixels_with_uid": len([e for e in uid_events if any(e["url"] == k.get("url", "") for k in known_contacts if k.get("pixel", False))]),
            "pixel_cookies_count": len(pixel_cookies),
            "pixel_request_cookies_count": len(pixel_request_cookies),
            "pixel_identifier_links_count": len(pixel_identifier_links),
            "identifier_cookie": list(ident_cookies.get(origin, {}).keys()),
            "identifier_cookie_count": len(list(ident_cookies.get(origin, {}).keys())),

            "meta_pixel_detected": meta_pixel_results.get("meta_pixel_detected", False),
            "meta_pixel_confidence": meta_pixel_results.get("confidence_score", 0),
            "meta_pixel_ids": meta_pixel_results.get("pixel_ids", []),

            "beacon_event_counts": {
                "known_tracker_beacon_events_count": known_tracker_beacon_events_count,
                "unknown_tracker_beacon_events_count": unknown_tracker_beacon_events_count
            },
            "fetch_events_counts": {
                "known_tracker_fetch_events_count": len(known_tracker_fetch_events),
                "unknown_tracker_fetch_events_count": len(unknown_tracker_fetch_events)
            }
        },
        "technical_details": {"pixel_trackers": sum(1 for k in known_contacts if k.get("pixel", False)), "cname_cloaked": sum(1 for k in known_contacts if k.get("cname_cloaked", False)), "cname_targets": [k.get("cname_target", "") for k in known_contacts if k.get("cname_cloaked", False) and k.get("cname_target", "")], "structural_violations": len(l10_structural)}
    }

    return {
        "url": url, "pre_consent_tracker_requests": pre_track, "pre_consent_unlisted_third_party_domains": extra_pre, "known_tracker_contacts": known_contacts, "early_storage_events": storage_events1, "summary": summary, "identifier_cookies": ident_cookies, "sharing_events": sharing_events, "structural_events": l10_structural, "unknown_domains": list(unknown_domains), "uid_events": uid_events, "beacon_events": beacon_events, "fetch_events": fetch_events, "known_tracker_fetch_events": known_tracker_fetch_events, "unknown_tracker_fetch_events": unknown_tracker_fetch_events, "pixel_cookies": pixel_cookies, "pixel_request_cookies": pixel_request_cookies, "pixel_identifier_links": pixel_identifier_links,
    }

def print_summary(data: dict, is_batch: bool = False, url: str = None):
    """Print privacy audit summary for single URL or batch results"""
    if is_batch and url:
        print(f"[{url}] PRIVACY AUDIT SUMMARY")
    else:
        print("PRIVACY AUDIT SUMMARY")
    
    print("\n#### L1: Pre-Consent Tracking")
    print(f"- Total pre-consent requests: {data['summary']['L1']['total_pre_consent_requests']}")
    print(f"- First-party domains: {len(data['summary']['L1']['first_party_domains'])}")
    print(f"- Known third-party: {data['summary']['L1']['known_third_party_count']}")
    print(f"- Unlisted third-party domains: {data['summary']['L1']['unlisted_third_party_count']}")
    
    print("\n#### L2: Known Tracker Contact")
    print(f"- Total known third-party tracker requests: {data['summary']['L2']['total_known_tracker_requests']}")
    
    domain_counts = data['summary']['L2']['known_tracker_domain_counts']
    if domain_counts:
        if is_batch:
            # For batch, show top 3 domains only
            top_domains = sorted(domain_counts.items(), key=lambda x: x[1], reverse=True)[:3]
            print(f"- Top domains: {', '.join([f'{d}({c})' for d, c in top_domains])}")
        else:
            # For single URL, show all domains
            print("- Known tracker domains and their request counts:")
            for domain, count in sorted(domain_counts.items(), key=lambda x: x[1], reverse=True):
                print(f"  • {domain}: {count} requests")
    
    print("\n#### L3: Structural Tracking Violations")
    print(f"- Invisible pixels detected: {data['summary']['L3']['invisible_pixels_detected']}")
    print(f"- Invisible pixels with UID in query: {data['summary']['L3']['invisible_pixels_with_uid']}")
    print(f"- Pixel cookies (Set-Cookie from pixels): {data['summary']['L3']['pixel_cookies_count']}")
    print(f"- Pixel request cookies (Cookie sent to pixels): {data['summary']['L3']['pixel_request_cookies_count']}")
    print(f"- Pixel-identifier links: {data['summary']['L3']['pixel_identifier_links_count']}")
    print(f"- Identifier cookie(s): {data['summary']['L3']['identifier_cookie']}")
    print(f"- Identifier cookie count: {data['summary']['L3']['identifier_cookie_count']}")
    print(f"- Beacon events to known trackers: {data['summary']['L3']['beacon_event_counts']['known_tracker_beacon_events_count']}")
    print(f"- Beacon events to unknown third-parties: {data['summary']['L3']['beacon_event_counts']['unknown_tracker_beacon_events_count']}")
    print(f"- Fetch events to known trackers: {data['summary']['L3']['fetch_events_counts']['known_tracker_fetch_events_count']}")
    print(f"- Fetch events to unknown third-parties: {data['summary']['L3']['fetch_events_counts']['unknown_tracker_fetch_events_count']}")
    
    print(f"\n#### Meta Pixel Detection")
    print(f"- Meta Pixel detected: {data['summary']['L3']['meta_pixel_detected']}")
    print(f"- Confidence score: {data['summary']['L3']['meta_pixel_confidence']}%")
    print(f"- Pixel IDs: {data['summary']['L3']['meta_pixel_ids']}")
    
    cname_cloaked_count = data['summary']['technical_details']['cname_cloaked']
    if cname_cloaked_count > 0:
        print(f"\n#### CNAME Cloaking Detected")
        print(f"- CNAME cloaked domains: {cname_cloaked_count}")
        cname_targets = data['summary']['technical_details']['cname_targets']
        if cname_targets:
            print(f"- Target tracker domains: {', '.join(set(cname_targets))}")
    
    if not is_batch:
        print("\n" + "="*60)

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Pre‑consent & known‑tracker & structural violation detector")
    ap.add_argument("--url", help="Single URL to scan")
    ap.add_argument("--batch", help="Text file containing URLs (one per line)")
    ap.add_argument("--out", default="result.json", help="Output file for single URL or prefix for batch")
    ap.add_argument("--output", help="Output folder for batch processing (creates individual files for each URL)")
    ap.add_argument("--seconds", type=int, default=10, help="Seconds to wait before/after interaction (default: 10)")
    a = ap.parse_args()

    if not a.url and not a.batch:
        ap.error("Either --url or --batch must be specified")
    if a.url and a.batch:
        ap.error("Cannot specify both --url and --batch")

    easyprivacy_path = Path("Known_Tracker/easyprivacy.txt")
    easylist_path = Path("Known_Tracker/easylist.txt")
    disconnectme_path = Path("Known_Tracker/Disconnectme.json")
    
    missing_files = []
    if not easyprivacy_path.exists():
        missing_files.append(str(easyprivacy_path))
    if not easylist_path.exists():
        missing_files.append(str(easylist_path))
    if not disconnectme_path.exists():
        missing_files.append(str(disconnectme_path))
    
    if missing_files:
        print(f"Error: Missing tracker list files: {', '.join(missing_files)}")
        print("Please ensure 'easyprivacy.txt', 'easylist.txt', and 'Disconnectme.json' are present in the 'Known_Tracker/' directory.")
        exit(1)
    
    if dns is None:
        print("Warning: dnspython module not installed. CNAME cloak detection will be disabled.")
        print("Install with: pip install dnspython")
    
    list_paths = [easyprivacy_path, easylist_path, disconnectme_path]

    if a.url:
        data = asyncio.run(scan(a.url, a.seconds, list_paths))
        
        # Use --output if provided, otherwise use --out
        output_file = a.output if a.output else a.out
        Path(output_file).write_text(json.dumps(data, indent=2))

        print_summary(data, is_batch=False, url=a.url)
    
    else:
        batch_file = Path(a.batch)
        if not batch_file.exists():
            ap.error(f"Batch file {a.batch} not found")
        
        urls = [line.strip() for line in batch_file.read_text().splitlines() if line.strip() and not line.startswith("#")]
        print(f"Processing {len(urls)} URLs from {a.batch}")
        
        # Handle output directory for batch processing
        output_dir = None
        if a.output:
            output_dir = Path(a.output)
            output_dir.mkdir(exist_ok=True)
            print(f"Individual results will be saved to: {output_dir}")
        
        results = []
        for i, url in enumerate(urls, 1):
            print(f"[{i}/{len(urls)}] Scanning {url}")
            try:
                data = asyncio.run(scan(url, a.seconds, list_paths))
                results.append(data)
                
                # Save individual file if output directory is specified
                if output_dir:
                    # Create a safe filename from the URL
                    def _extract_domain_name(url: str) -> str:
                        """Extract clean domain name from URL for filename"""
                        try:
                            if url.startswith('http://'):
                                url = url[7:]
                            elif url.startswith('https://'):
                                url = url[8:]
                            
                            if url.startswith('www.'):
                                url = url[4:]
                            
                            domain = url.split('/')[0]
                            
                            domain = domain.replace('.', '_')
                            
                            return domain
                        except:
                            return 'unknown_domain'
                    
                    safe_filename = f"{_extract_domain_name(url)}.json"
                    individual_file = output_dir / safe_filename
                    individual_file.write_text(json.dumps(data, indent=2))
                    print(f"  Individual result saved to: {individual_file}")
                
                print_summary(data, is_batch=True, url=url)
                
            except Exception as e:
                print(f"  Error scanning {url}: {e}")
                error_data = {"url": url, "error": str(e)}
                results.append(error_data)
                
                # Save error file if output directory is specified
                if output_dir:
                    def _extract_domain_name(url: str) -> str:
                        """Extract clean domain name from URL for filename"""
                        try:
                            if url.startswith('http://'):
                                url = url[7:]
                            elif url.startswith('https://'):
                                url = url[8:]
                            
                            if url.startswith('www.'):
                                url = url[4:]
                            
                            domain = url.split('/')[0]
                            
                            domain = domain.replace('.', '_')
                            
                            return domain
                        except:
                            return 'unknown_domain'
                    
                    safe_filename = f"{_extract_domain_name(url)}_ERROR.json"
                    error_file = output_dir / safe_filename
                    error_file.write_text(json.dumps(error_data, indent=2))
                    print(f"  Error result saved to: {error_file}")
        
        # Save combined results file
        Path(a.out).write_text(json.dumps(results, indent=2))
        print(f"\nBatch complete. Combined results saved to {a.out}")
        if output_dir:
            print(f"Individual results saved to: {output_dir}")

