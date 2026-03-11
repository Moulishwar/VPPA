#!/usr/bin/env python3
"""
Network Traffic Analyzer for VPPA Violations
Analyzes HAR files and network traffic to detect when video viewing data
is shared with third parties along with PII (personally identifiable information).
"""

import json
import re
import urllib.parse
import base64
import hashlib
import ipaddress
from pathlib import Path
from typing import Dict, List, Any, Set, Tuple
from datetime import datetime
import tldextract

try:
    import dns.resolver
except ImportError:
    dns = None

class VPPANetworkAnalyzer:
 
    
    def __init__(self):
        self.video_domains = set()
        self.third_party_domains = set()
        self.pii_requests = []
        self.video_requests = []
        self.analytics_requests = []
        self.tracking_requests = []
        # CNAME-cloaked requests storage
        self.cname_cloaked_requests = []
        self._cname_cache = {}
        
        # Enhanced fingerprinting analysis
        self.fingerprinting_requests = []
        self.browser_fingerprinting_events = []
        
        # First-party domain tracking
        self.main_domain = None
        self.first_party_domains = set()
        
        # Load comprehensive tracker databases
        self.known_trackers = self._load_tracker_databases()
        
        # PII patterns in URLs and content (focused on actual personal data)
        self.pii_patterns = {
            'ip_address': r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
            'email': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            'phone': r'\b(?:tel:|phone[:\s=]|mobile[:\s=]|cell[:\s=]).*?(?:\\+?1[-.\s]?)?\(?[0-9]{3}\)?[-.\s][0-9]{3}[-.\s][0-9]{4}\b|'r'\b(?:\\+?1[-.\s])?\(?[0-9]{3}\)[-.\s][0-9]{3}[-.\s][0-9]{4}\b',
            # Require a decimal and restrict to explicit lat/lon keys to reduce false positives
            'geolocation': r'(?:lat|latitude|lon|lng|longitude)[=:](-?\d{1,3}\.\d+)',
            'location_data': r'location|address|city|state|country|zip|postal'
        }

        # geolocation degree whitelists (integers). If set, lat/lon must fall within these degree sets.
        self.geo_allowed_lat_degrees = {54, 55, 56}
        self.geo_allowed_lon_degrees = {-3, -2, -1}

        # Optional detection of financial identifiers (kept disabled by default)
        self.detect_financial_pii = False
        if self.detect_financial_pii:
            self.pii_patterns.update({
                # Visa / MC / Amex / Discover (basic patterns; validated via Luhn)
                'credit_card': r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b',
                # US SSN with basic invalid prefixes filtered later if needed
                'ssn': r'\b(?!000|666|9\d{2})(?:[0-8]\d{2})[- ]?(?!00)\d{2}[- ]?(?!0000)\d{4}\b',
            })

        # Secrets detection configuration
        self.secret_header_keys: Set[str] = {
            'authorization', 'x-api-key', 'x-apikey', 'x-authorization', 'x-auth-token',
            'x-api-token', 'api-key', 'api_key', 'x-api-key-id', 'x-goog-api-key'
        }
        self.session_cookie_names: Set[str] = {
            'jsessionid', 'phpsessid', 'sid', 'sessionid', 'session', 'connect.sid',
            '__host-session', '__secure-session', '__host-identity', '__secure-identity', 'csrftoken'
        }

        # Custom user-provided PII strings (exact/substring matches, lower-cased)
        self.known_pii_strings = [
            "<Enter_PII_Strings_Here>"
        ]
        # URL-encoded variants of email
        self.known_pii_strings += [urllib.parse.quote('teltanderson@gmail.com'), urllib.parse.quote_plus('teltanderson@gmail.com')]

        # Role-based email local-parts to ignore as non-PII (publisher/service addresses)
        self.role_email_locals: Set[str] = {
            'help','info','support','press','media','video','newsroom','webmaster',
            'noreply','no-reply','ads','marketing','contact','editor','team','desk',
            'service','subscriptions','feedback','admin','care','legal','privacy'
        }
        
        # Enhanced fingerprinting patterns for network traffic
        self.fingerprinting_patterns = {
            # Canvas fingerprinting data
            'canvas_data_url': r'data:image/png;base64,([A-Za-z0-9+/=]{100,})',
            'canvas_blob': r'canvas.*blob|blob.*canvas',
            'canvas_todataurl': r'toDataURL|getImageData',
            
            # WebGL fingerprinting data
            'webgl_vendor': r'(ANGLE|Intel|NVIDIA|AMD|Mali|Adreno)',
            'webgl_renderer': r'(GeForce|Radeon|Intel.*Graphics|Mali|Adreno)',
            'webgl_version': r'WebGL\s*[\d.]+|OpenGL\s*ES\s*[\d.]+',
            'webgl_extensions': r'(OES_|EXT_|WEBGL_|KHR_)',
            
            # Audio fingerprinting data
            'audio_context': r'AudioContext|audiocontext|sampleRate|createAnalyser',
            'audio_fingerprint': r'createOscillator|createDynamicsCompressor',
            
            # Screen/Device fingerprinting
            'screen_resolution': r'(\d{3,4})[x×](\d{3,4})',
            'color_depth': r'colorDepth[=:](\d+)',
            'pixel_ratio': r'devicePixelRatio[=:]([0-9.]+)',
            
            # Browser characteristics
            'user_agent_components': r'(Chrome|Firefox|Safari|Edge)/[\d.]+',
            'platform_info': r'(Win32|Win64|MacIntel|Linux|iPhone|Android)',
            'hardware_concurrency': r'hardwareConcurrency[=:](\d+)',
            'device_memory': r'deviceMemory[=:]([0-9.]+)',
            
            # Font fingerprinting
            'font_list': r'font-family[=:][\'"]([^\'";]+)[\'"]',
            'font_measurement': r'offsetWidth|offsetHeight|measureText',
            
            # Timezone fingerprinting
            'timezone_offset': r'getTimezoneOffset|timezoneOffset[=:](-?\d+)',
            'timezone_name': r'timeZone[=:][\'"]([^\'";]+)[\'"]',
            
            # Behavioral fingerprinting
            'mouse_movement': r'mouseMove|clientX|clientY|screenX|screenY',
            'keyboard_timing': r'keydown|keyup|timestamp.*key',
            
            # General fingerprinting indicators
            'fingerprint_keywords': r'fingerprint|fp_|browser_id|device_id|client_id'
        }

        # Pre-compile fingerprinting regex patterns for performance
        self._fp_regex = {name: re.compile(pattern, re.IGNORECASE) for name, pattern in self.fingerprinting_patterns.items()}

        # Known fingerprinting vendors/endpoints (substrings for quick checks)
        self._fingerprint_vendor_markers = [
            'fingerprintjs', 'openfpcdn.io', 'fpjs.io', 'botd.fpapi.io',
            'h.online-metrix.net', 'mpsnare.iesnare.com', 'arkoselabs',
            'perimeterx', 'kount', 'iovation', 'threatmetrix', 'shape',
            '/fp/api', '/fingerprint', '/visitorId', '/botd'
        ]
        
        self.video_patterns = {
            # VPPA-COMPLIANT: Only video titles and exact video URLs are violations
            'video_title': r'(title|video_title|movie_title|content_title|media_title)',
            'video_url': r'\.(mp4|webm|ogg|mov|avi|mkv|m4v|flv|m3u8|mpd|dash)(\?|$)',
            'video_page_url': r'/(video|watch|play|media)/[^/\s]+',
            'youtube_exact': r'(youtube\.com/watch\?v=|youtu\.be/|youtube\.com/embed/)',
        }
        
        self.target_video_title = None
        self.target_video_url = None
        self.target_webpage_url = None

        # Dedicated disclosure channel detection config
        self.telemetry_vendors = [
            'sentry.io', 'o.nr-data.net', 'newrelic.com', 'datadoghq.com', 'splunk',
            'fullstory.com', 'logrocket.com', 'bugsnag.com', 'segment.com', 'amplitude.com',
            'mixpanel.com', 'nr-data.net', 'ingest.sentry.io', 'cdn.ravenjs.com'
        ]
        
        # Public IP of the running client (loaded lazily)
        self.client_public_ip: str = ''

        # Stopwords and signals used to reduce false positives in title detection
        self._stopwords: Set[str] = {
            'the','a','an','and','or','but','of','to','in','on','for','with','by','at','from','as','is','are','was','were','be','been','it','this','that','these','those','you','your','i','we','they','he','she','his','her','their','our','us'
        }

    def _referer_discloses_video(self, referer_url: str) -> bool:
        try:
            if not referer_url:
                return False
            referer_lc = referer_url.lower()
            if self.target_video_url and self.target_video_url.lower() in referer_lc:
                return True
            if self.target_webpage_url and self.target_webpage_url.lower() in referer_lc:
                return True
            if self.target_video_title:
                variations = self._generate_video_title_variations(self.target_video_title)
                ref_unquoted = urllib.parse.unquote(referer_lc)
                for v in variations:
                    if len(v) > 8 and v.lower() in ref_unquoted:
                        return True
            return False
        except Exception:
            return False
    
    
    def _load_tracker_databases(self) -> Set[str]:
        """
        Load tracker domains from comprehensive databases:
        - Disconnectme.json (tracker entities)
        - easyprivacy.txt (privacy-focused filter list)  
        - easylist.txt (general ad/tracker blocking list)
        """
        print(" Loading comprehensive tracker databases...")
        trackers = set()
        
        # Load Disconnect.me tracker database
        trackers.update(self._load_disconnectme_trackers())
        
        # Load EasyPrivacy tracker domains
        trackers.update(self._load_easylist_domains('Known_Trackers/easyprivacy.txt'))
        
        # Load EasyList tracker domains  
        trackers.update(self._load_easylist_domains('Known_Trackers/easylist.txt'))
        
        print(f" Loaded {len(trackers)} tracker domains from comprehensive databases")
        return trackers
    
    def _load_disconnectme_trackers(self) -> Set[str]:
        """Load tracker domains from Disconnect.me database"""
        trackers = set()
        try:
            disconnect_path = Path('Known_Trackers/Disconnectme.json')
            if disconnect_path.exists():
                with open(disconnect_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    
                entities = data.get('entities', {})
                for entity_name, entity_data in entities.items():
                    # Extract domains from properties and resources
                    properties = entity_data.get('properties', [])
                    resources = entity_data.get('resources', [])
                    
                    for domain in properties + resources:
                        if isinstance(domain, str) and '.' in domain:
                            trackers.add(domain.lower().strip())
                            
                print(f" Loaded {len(trackers)} domains from Disconnect.me")
            else:
                print(" Disconnectme.json not found")
        except Exception as e:
            print(f" Error loading Disconnect.me: {e}")
        
        return trackers
    
    def _load_easylist_domains(self, file_path: str) -> Set[str]:
        """Load domains from EasyList/EasyPrivacy filter files"""
        domains = set()
        try:
            list_path = Path(file_path)
            if list_path.exists():
                with open(list_path, 'r', encoding='utf-8', errors='ignore') as f:
                    for line_num, line in enumerate(f, 1):
                        # Skip comments and metadata
                        if line.startswith('!') or line.startswith('['):
                            continue
                            
                        line = line.strip()
                        if not line:
                            continue
                        
                        # Extract domains from various filter patterns
                        extracted = self._extract_domains_from_filter(line)
                        domains.update(extracted)
                        
                        # Limit processing for performance (can be removed if needed)
                        if line_num > 50000:  # Process first 50k lines
                            break
                            
                filename = Path(file_path).name
                print(f" Loaded {len(domains)} domains from {filename}")
            else:
                print(f" {file_path} not found")
        except Exception as e:
            print(f" Error loading {file_path}: {e}")
        
        return domains
    
    def _extract_domains_from_filter(self, filter_line: str) -> Set[str]:
        """Extract domain names from adblock filter line"""
        domains = set()
        
        # Remove common filter prefixes/suffixes
        filter_line = filter_line.replace('||', '')
        filter_line = re.sub(r'[\$\^].*$', '', filter_line)  # Remove options
        
        # Match domain patterns
        domain_patterns = [
            r'(?:https?://)?([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})',  # Basic domain match
            r'domain=([a-zA-Z0-9.-]+)',                        # domain= parameter
        ]
        
        for pattern in domain_patterns:
            matches = re.findall(pattern, filter_line)
            for match in matches:
                domain = match.lower().strip()
                if self._is_valid_domain(domain):
                    domains.add(domain)
        
        return domains
    
    def _is_valid_domain(self, domain: str) -> bool:
        """Check if string is a valid domain name"""
        if not domain or len(domain) > 253:
            return False
        
        # Basic domain validation
        domain_pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*$'
        
        return bool(re.match(domain_pattern, domain)) and '.' in domain
    
    def set_target_video_title(self, video_title: str):
        """Set target video title for enhanced detection"""
        self.target_video_title = video_title
        print(f" Target video title set: {video_title}")
    
    def set_target_video_url(self, video_url: str):
        """Set target video URL for VPPA-compliant detection"""
        self.target_video_url = video_url
        print(f" Target video URL set: {video_url}")
    
    def set_target_webpage_url(self, webpage_url: str):
        """Set target webpage URL for VPPA-compliant detection"""
        self.target_webpage_url = webpage_url
        print(f" Target webpage URL set: {webpage_url}")
    
    def _extract_target_video_id(self) -> str:
        """Extract a canonical video ID from the provided target video URL (e.g., YouTube ID).
        Currently supports YouTube formats; returns empty string if not applicable.
        """
        try:
            if not self.target_video_url:
                return ''
            url = self.target_video_url
            ul = url.lower()
            from urllib.parse import urlparse, parse_qs
            parsed = urlparse(url)
            # youtu.be/<id>
            if 'youtu.be' in ul:
                vid = parsed.path.strip('/').split('/')[:1]
                return vid[0] if vid and len(vid[0]) >= 5 else ''
            # youtube.com/watch?v=<id>
            if 'youtube.com' in ul:
                qs = parse_qs(parsed.query)
                if 'v' in qs and qs['v']:
                    return qs['v'][0]
                # /embed/<id>
                parts = [p for p in parsed.path.split('/') if p]
                if len(parts) >= 2 and parts[0] in {'embed','v','shorts'}:
                    return parts[1]
                # docid param sometimes used
                if 'docid' in qs and qs['docid']:
                    return qs['docid'][0]
            return ''
        except Exception:
            return ''
    
    def set_main_domain(self, url: str):
        """Set the main domain for first-party filtering"""
        import tldextract
        
        parsed_url = urllib.parse.urlparse(url)
        domain = parsed_url.netloc.lower()
        
        # Extract the main domain using tldextract for better handling
        extracted = tldextract.extract(url)
        main_domain = f"{extracted.domain}.{extracted.suffix}".lower()
        
        self.main_domain = main_domain
        
        # Add common first-party variations
        self.first_party_domains.add(domain)  # Full subdomain (e.g., www.theguardian.com)
        self.first_party_domains.add(main_domain)  # Main domain (e.g., theguardian.com)
        
        # Add common subdomain variations
        common_subdomains = ['www', 'static', 'assets', 'cdn', 'media', 'images', 'js', 'css']
        for subdomain in common_subdomains:
            self.first_party_domains.add(f"{subdomain}.{main_domain}")
        
        print(f" Main domain set: {main_domain}")
        print(f" First-party domains: {len(self.first_party_domains)} variations registered")
    
    def _is_first_party(self, domain: str) -> bool:
        """Check if domain is first-party relative to main domain"""
        

        """Check if a domain is first-party (should be ignored in violation detection)"""
        if not self.main_domain:
            return False
            
        domain = domain.lower()
        
        # Direct match with first-party domains
        if domain in self.first_party_domains:
            return True
            
        # Check if it's a subdomain of the main domain
        if domain.endswith(f".{self.main_domain}"):
            return True
            
        return False

    def _resolve_cname(self, host: str) -> Tuple[bool, str]:
        """Resolve CNAME and check if it points to a known tracker domain"""
        if dns is None:
            return False, ""
        # Cache to avoid repeated look-ups
        if host in self._cname_cache:
            return self._cname_cache[host]
        try:
            ans = dns.resolver.resolve(host, 'CNAME', lifetime=2)
            target = str(ans[0].target).rstrip('.')
            is_tracker = tldextract.extract(target).registered_domain in self.known_trackers
            self._cname_cache[host] = (is_tracker, target)
            return self._cname_cache[host]
        except Exception:
            self._cname_cache[host] = (False, "")
            return False, ""

    def _shannon_entropy(self, text: str) -> float:
        """Compute Shannon entropy of a string"""
        if not text:
            return 0.0
        import math
        char_counts = {}
        for ch in text:
            char_counts[ch] = char_counts.get(ch, 0) + 1
        entropy = 0.0
        length = len(text)
        for count in char_counts.values():
            p = count / length
            entropy -= p * math.log2(p)
        return entropy

    def _detect_video_title_in_url(self, url: str, post_data: str = None) -> List[str]:
        """
        Enhanced video title detection using comprehensive fragmented analysis
        Handles the 29-line Meta Pixel case and other obfuscation patterns
        Now includes POST body analysis for JSON/XML payloads
        """
        detected_titles = []
        
        # CRITICAL FIX: Exclude certain types of URLs that should not be analyzed for video titles
        # These are internal API calls, AJAX endpoints, and other non-content URLs
        url_lower = url.lower()
        excluded_patterns = [
            'facebook.com/ajax/',  # Facebook internal AJAX calls
            'facebook.com/tr',     # Facebook tracking pixels
            'google.com/log',      # Google internal logging
            'googlesyndication.com',  # Google ad serving
            'fwmrm.net/ad/',       # Ad serving
            'ketchcdn.com/web/v2/log',  # Consent management
            'gstatic.com/csi',     # Google static content
            '/ajax/',              # Any AJAX endpoint
            '/api/',               # Any API endpoint
            '/log',                # Any logging endpoint
            '/analytics',          # Any analytics endpoint
            '/tracking',           # Any tracking endpoint
        ]
        
        for pattern in excluded_patterns:
            if pattern in url_lower:
                return detected_titles  # Return empty list for excluded URLs
        
        # Method 1: Enhanced target title matching with fragmented detection
        if self.target_video_title:
            # Create a mock request data for fragmented detection
            request_data = {'url': url, 'domain': 'unknown'}
            fragmented_titles = self.detect_fragmented_video_title(request_data)
            detected_titles.extend(fragmented_titles)
            
            # Legacy method for simple cases
            title_variations = self._generate_video_title_variations(self.target_video_title)
            for variation in title_variations:
                if variation.lower() in url.lower():
                    detected_titles.append(f"target_title:{variation}")
        
        # NOTE: URL-only generic heuristics (explicit/disguised/path) removed to reduce false positives.
        # We rely on: (1) fragmented/variation matches to the provided target title, (2) POST body analysis,
        # and (3) multi-layer decoding tied to target variations.
        
        # Method 5: ALL parameter scan (catches everything else)
        if self.target_video_title:
            all_params = re.findall(r'[?&]([^=]+)=([^&]+)', url)
            for param_name, param_value in all_params:
                decoded_value = urllib.parse.unquote(param_value)
                # Check if any target title variation appears in this parameter
                title_variations = self._generate_video_title_variations(self.target_video_title)
                for variation in title_variations:
                    if len(variation) > 8 and variation.lower() in decoded_value.lower():
                        detected_titles.append(f"any_param_{param_name}:{decoded_value[:100]}")
                        break  # Avoid duplicates from same parameter
        
        # Method 6: POST Body Analysis (NEW - JSON/XML/Form Data)
        if post_data:
            post_titles = self._analyze_post_body_for_video_titles(post_data)
            detected_titles.extend(post_titles)
        
        # Method 7: Multi-layer Encoding Detection (NEW)
        if self.target_video_title:
            # Apply multi-layer decoding to URL parameters
            all_params = re.findall(r'[?&]([^=]+)=([^&]+)', url)
            for param_name, param_value in all_params:
                decoded_versions = self._decode_multi_layer_encoding(param_value)
                for decoded_version in decoded_versions:
                    # Check if any target title variation appears in decoded version
                    title_variations = self._generate_video_title_variations(self.target_video_title)
                    for variation in title_variations:
                        if len(variation) > 8 and variation.lower() in decoded_version.lower():
                            detected_titles.append(f"multi_layer_{param_name}:{decoded_version[:100]}")
                            break
        
        return detected_titles

    def _extract_deterministic_titles_from_response(self, response: Dict[str, Any], resp_text: str) -> Dict[str, Any]:
        """Extract deterministic titles from HTML meta tags, <title>, and JSON-LD VideoObject.

        Returns a dictionary with keys:
          - titles: ordered list of unique titles (og, twitter, jsonld, html)
          - og_title, twitter_title, html_title, jsonld_video_name (optional)
        """
        results: Dict[str, Any] = { 'titles': [] }

        # Get mime from headers/content
        mime = ''
        try:
            # Prefer explicit header
            headers = {h.get('name', '').lower(): h.get('value', '') for h in response.get('headers', [])}
            mime = headers.get('content-type', '')
        except Exception:
            pass
        if not mime:
            mime = (response.get('content', {}) or {}).get('mimeType', '') or ''
        mime_lower = mime.lower()

        # Only parse HTML for meta/title/JSON-LD; allow JSON if it advertises JSON-LD
        is_html_like = ('html' in mime_lower) or (not mime_lower and '<html' in resp_text[:200].lower())
        is_jsonld_response = ('json' in mime_lower and '@type' in resp_text and 'VideoObject' in resp_text)

        if not (is_html_like or is_jsonld_response):
            return results

        # Safe unescape helper
        try:
            from html import unescape as html_unescape
        except Exception:
            html_unescape = lambda x: x

        def _clean(t: str) -> str:
            if not t:
                return ''
            t = html_unescape(t)
            t = re.sub(r'\s+', ' ', t).strip()
            return t[:300]

        # Extract meta og:title
        try:
            og_match = re.search(r'<meta[^>]+property=["\\\']og:title["\\\'][^>]*content=["\\\'](.*?)["\\\']', resp_text, re.IGNORECASE | re.DOTALL)
            if og_match:
                og_title = _clean(og_match.group(1))
                if og_title:
                    results['og_title'] = og_title
        except Exception:
            pass

        # Extract meta twitter:title
        try:
            tw_match = re.search(r'<meta[^>]+name=["\\\']twitter:title["\\\'][^>]*content=["\\\'](.*?)["\\\']', resp_text, re.IGNORECASE | re.DOTALL)
            if tw_match:
                twitter_title = _clean(tw_match.group(1))
                if twitter_title:
                    results['twitter_title'] = twitter_title
        except Exception:
            pass

        # Extract <title>
        try:
            title_match = re.search(r'<title[^>]*>(.*?)</title>', resp_text, re.IGNORECASE | re.DOTALL)
            if title_match:
                html_title = _clean(title_match.group(1))
                if html_title:
                    results['html_title'] = html_title
        except Exception:
            pass

        # Extract JSON-LD VideoObject.name
        jsonld_titles: List[str] = []
        try:
            # Collect all <script type="application/ld+json"> blocks
            script_blocks = re.findall(r'<script[^>]+type=["\"]application/ld\+json["\"][^>]*>(.*?)</script>', resp_text, re.IGNORECASE | re.DOTALL)
            # If JSON response that contains JSON-LD-like payload
            if not script_blocks and is_jsonld_response:
                script_blocks = [resp_text]

            def _collect_video_names(obj: Any, acc: List[str]):
                try:
                    if isinstance(obj, dict):
                        obj_type = obj.get('@type')
                        # '@type' can be str or list
                        if isinstance(obj_type, str):
                            types = [obj_type]
                        elif isinstance(obj_type, list):
                            types = obj_type
                        else:
                            types = []
                        if any(str(t).lower() == 'videoobject' for t in types):
                            # Prefer 'name'; fallback to 'headline'
                            candidate = obj.get('name') or obj.get('headline') or ''
                            if isinstance(candidate, str) and len(candidate.strip()) > 0:
                                acc.append(candidate)
                        # Recurse into values
                        for v in obj.values():
                            _collect_video_names(v, acc)
                    elif isinstance(obj, list):
                        for it in obj:
                            _collect_video_names(it, acc)
                except Exception:
                    return

            for block in script_blocks:
                try:
                    block_text = block.strip()
                    # Some pages wrap arrays/objects with HTML comments or CDATA; try to sanitize lightly
                    block_text = re.sub(r'<!--.*?-->', '', block_text, flags=re.DOTALL)
                    payload = json.loads(block_text)
                    _collect_video_names(payload, jsonld_titles)
                except Exception:
                    # Try to fix common JSON issues: trailing commas or multiple JSON objects concatenated
                    try:
                        # Attempt to find multiple top-level JSON objects
                        objs = re.findall(r'\{[\s\S]*?\}', block, flags=re.DOTALL)
                        for s in objs:
                            try:
                                payload = json.loads(s)
                                _collect_video_names(payload, jsonld_titles)
                            except Exception:
                                continue
                    except Exception:
                        continue
        except Exception:
            pass

        if jsonld_titles:
            jd = _clean(jsonld_titles[0])
            if jd:
                results['jsonld_video_name'] = jd

        # Build ordered unique list: og -> twitter -> jsonld -> html
        ordered = []
        for key in ['og_title', 'twitter_title', 'jsonld_video_name', 'html_title']:
            val = results.get(key)
            if isinstance(val, str) and val:
                if val not in ordered:
                    ordered.append(val)
        results['titles'] = ordered
        return results
    
    def _looks_like_video_title(self, text: str) -> bool:
        """
        Heuristic to determine if text looks like a video title (stricter)
        """
        if len(text) < 10:
            return False
        
        def _is_probable_json_string(s: str) -> bool:
            s2 = s.strip()
            if not s2:
                return False
            if s2[0] in ['{', '[', '<']:
                return True
            punct = sum(1 for ch in s2 if ch in '{}[]":,')
            return punct >= max(5, len(s2) // 10)

        # Reject hash-only strings like md5:/sha1:/sha256:
        tl = text.strip().lower()
        if re.match(r'^(?:md5|sha1|sha256):[a-f0-9]{16,}$', tl):
            return False
        
        # If we have a target title, require strong overlap or reject outright
        if self.target_video_title:
            if not self._title_matches_target(text):
                return False
        
        # Hard reject ad-tech/telemetry-ish values
        tl = text.strip().lower()
        hard_negatives = [
            'prebid', 'openrtb', 'auction', 'pbadslot', 'adunit', 'gpid', 'schain', 'eids',
            'loader', 'runtime', 'detected', 'sdk_loaded', 'supplyloaded', 'vastprefetch',
            'parsely', 'pingdom', 'new relic', 'nr-data', 'seedtag', 'pageview', 'plogger'
        ]
        if any(h in tl for h in hard_negatives):
            return False
        # Parameter-like strings or no spaces are suspicious
        if any(ch in tl for ch in ['&', '=', '[', ']', '{', '}', '\\']):
            return False
        if 'http://' in tl or 'https://' in tl:
            return False
        # Require at least 3 words when no target provided
        if not self.target_video_title and len(text.split()) < 3:
            return False

        # General video title characteristics
        video_title_indicators = [
            # Length indicators
            lambda t: 20 <= len(t) <= 200,  # Stricter reasonable length
            
            # Content indicators
            lambda t: any(word in t.lower() for word in [
                'episode', 'part', 'chapter', 'season', 'vol', 'volume',
                'trailer', 'teaser', 'preview', 'clip', 'full', 'complete',
                'official', 'hd', '4k', 'exclusive', 'behind', 'scenes'
            ]),
            
            # Structure indicators  
            lambda t: (':' in t or '|' in t or '-' in t) or (' ' in t),  # Common separators or spaces
            lambda t: any(char.isdigit() for char in t),  # Episode numbers, years, etc.
            lambda t: len(t.split()) >= 4,  # More words required
            
            # Avoid false positives
            lambda t: not t.lower().startswith(('http', 'www', 'ftp')),  # Not URLs
            lambda t: not re.match(r'^[a-f0-9]+$', t.lower()),  # Not hex IDs
            lambda t: '=' not in t and '&' not in t and '[' not in t and ']' not in t,  # Not URL parameters
        ]
        
        # Count how many indicators match
        matches = sum(1 for indicator in video_title_indicators if indicator(text))
        
        # Need at least 3 positive indicators
        return matches >= 3

    def _title_matches_target(self, candidate: str) -> bool:
        """Return True if candidate reasonably matches the provided target video title.
        Uses token overlap and substring containment with stopword filtering.
        """
        try:
            if not candidate or not self.target_video_title:
                return False
            import string
            tbl = str.maketrans('', '', string.punctuation)
            def _tokens(s: str) -> List[str]:
                return [w for w in s.lower().translate(tbl).split() if w and w not in self._stopwords and len(w) >= 3]
            tgt_tokens = _tokens(self.target_video_title)
            cand_tokens = _tokens(candidate)
            if not tgt_tokens or not cand_tokens:
                return False
            inter = set(tgt_tokens).intersection(cand_tokens)
            jacc = len(inter) / max(1, len(set(tgt_tokens)))
            # Accept if strong overlap or substring containment
            if len(inter) >= 3 or jacc >= 0.5:
                return True
            # Fallback: normalized substring check
            tgt_norm = ' '.join(tgt_tokens)
            cand_norm = ' '.join(cand_tokens)
            return tgt_norm in cand_norm or cand_norm in tgt_norm
        except Exception:
            return False
    
    def _generate_video_title_variations(self, title: str) -> List[str]:
        """
        Generate comprehensive variations of video title including multi-layer encodings
        Enhanced to handle complex encoding scenarios found in real-world tracking
        """
        variations = [title]  # Original title
        
        # Method 1: Standard URL encodings
        variations.append(urllib.parse.quote(title))                    # Standard URL encoding
        variations.append(urllib.parse.quote_plus(title))               # Plus encoding (spaces as +)
        
        # Method 2: Partial encodings (common in real-world scenarios)
        space_variants = [
            title.replace(' ', '%20'),      # Space as %20
            title.replace(' ', '+'),        # Space as +
            title.replace(' ', '_'),        # Space as underscore
            title.replace(' ', '-'),        # Space as dash
            title.replace(' ', '%2520'),    # Double-encoded space
        ]
        variations.extend(space_variants)
        
        # Method 3: Character-by-character encoding
        char_replacements = {
            '|': '%7C',      # Pipe character
            ':': '%3A',      # Colon
            '&': '%26',      # Ampersand  
            '=': '%3D',      # Equals
            '?': '%3F',      # Question mark
            '#': '%23',      # Hash
            '/': '%2F',      # Forward slash
            '\\': '%5C',     # Backslash
            '<': '%3C',      # Less than
            '>': '%3E',      # Greater than
            '"': '%22',      # Quote
            "'": '%27',      # Apostrophe
            '%': '%25',      # Percent (double encoding)
            '!': '%21',      # Exclamation mark
            '@': '%40',      # At symbol
            '$': '%24',      # Dollar sign
            '(': '%28',      # Left parenthesis
            ')': '%29',      # Right parenthesis
            '*': '%2A',      # Asterisk
            ',': '%2C',      # Comma
            ';': '%3B',      # Semicolon
            '[': '%5B',      # Left bracket
            ']': '%5D',      # Right bracket
        }
        
        # Apply character replacements
        for original, encoded in char_replacements.items():
            if original in title:
                variations.append(title.replace(original, encoded))
        
        # Method 4: Multi-layer encoding combinations
        # First layer: URL encode
        url_encoded = urllib.parse.quote(title)
        variations.append(url_encoded)
        
        # Second layer: Base64 encode the URL-encoded version
        try:
            base64_encoded = base64.b64encode(url_encoded.encode()).decode()
            variations.append(base64_encoded)
        except:
            pass
        
        # Method 5: Hex encoding variations
        hex_variations = []
        for char in title:
            if char.isalnum():
                hex_variations.append(char)
            else:
                hex_variations.append(f"%{ord(char):02x}")
        variations.append(''.join(hex_variations))
        
        # Method 6: L33t speak variations (common obfuscation)
        l33t_replacements = {
            'a': '4', 'e': '3', 'i': '1', 'o': '0', 's': '5', 't': '7'
        }
        l33t_title = title.lower()
        for original, replacement in l33t_replacements.items():
            l33t_title = l33t_title.replace(original, replacement)
        variations.append(l33t_title)
        
        # Method 7: Reverse encoding (rare but seen)
        variations.append(title[::-1])  # Reversed title
        
        # Method 8: Chunked variations (for fragmented detection)
        words = title.split()
        if len(words) > 1:
            # Add significant word chunks
            for i in range(len(words)):
                for j in range(i+2, len(words)+1):  # At least 2 words
                    chunk = ' '.join(words[i:j])
                    if len(chunk) > 8:  # Only meaningful chunks
                        variations.append(chunk)
                        variations.append(urllib.parse.quote(chunk))
                        # Also add Base64 encoded chunks
                        try:
                            chunk_base64 = base64.b64encode(chunk.encode()).decode()
                            variations.append(chunk_base64)
                        except:
                            pass
        
        # Method 9: (Removed) Do not include hash-based variations (md5/sha1/sha256)
        
        # Method 10: Compressed/encoded variations
        try:
            import zlib
            compressed = zlib.compress(title.encode())
            base64_compressed = base64.b64encode(compressed).decode()
            variations.append(f"compressed:{base64_compressed}")
        except:
            pass
        
        # Remove duplicates while preserving order and drop hash-only variations
        seen = set()
        unique_variations = []
        for var in variations:
            if var not in seen:
                seen.add(var)
                vl = var.strip().lower()
                if re.match(r'^(?:md5|sha1|sha256):[a-f0-9]{16,}$', vl):
                    continue
                unique_variations.append(var)
        
        return unique_variations
    
    def _generate_comprehensive_title_variations(self, title: str) -> List[str]:
        """
        Generate comprehensive variations for fragmented title detection
        Handles the 29-line Meta Pixel case where titles are spread across multiple parameters
        """
        variations = []
        
        # Start with basic variations
        variations.extend(self._generate_video_title_variations(title))
        
        # Word separation variations for fragmented detection
        title_words = title.split()
        if len(title_words) > 1:
            variations.extend([
                '-'.join(title_words),
                '_'.join(title_words),
                ''.join(title_words),
                '+'.join(title_words),
                '%20'.join(title_words),
                '|'.join(title_words),
                ','.join(title_words)
            ])
        
        # Partial title matching (for fragmented cases)
        for i in range(len(title_words)):
            for j in range(i+2, len(title_words)+1):  # At least 2 words
                partial = ' '.join(title_words[i:j])
                if len(partial) > 5:  # Only meaningful partial titles
                    variations.append(partial)
                    variations.append(urllib.parse.quote(partial))
        
        # Common obfuscation patterns (addresses 29-line case)
        for word in title_words:
            if len(word) > 3:  # Only meaningful words
                variations.extend([
                    f"%{ord(word[0]):02x}{word[1:]}",  # First character hex-encoded
                    f"{word[0]}%{ord(word[1]):02x}{word[2:]}",  # Second character hex-encoded
                    word.replace('o', '0').replace('l', '1').replace('e', '3'),  # L33t speak
                    word[::-1],  # Reversed word (rare but seen)
                ])
        
        # Remove duplicates and drop overly short/low-signal fragments and hash-only forms
        uniq = []
        seen = set()
        for v in variations:
            if v in seen:
                continue
            seen.add(v)
            # Filter: require at least 2 non-stopword tokens of len>=3 or overall length>=12
            tokens = [t for t in re.split(r"\W+", v.lower()) if t and t not in self._stopwords and len(t) >= 3]
            vl = v.strip().lower()
            if re.match(r'^(?:md5|sha1|sha256):[a-f0-9]{16,}$', vl):
                continue
            if len(tokens) >= 2 or len(v) >= 12:
                uniq.append(v)
        return uniq
    
    def detect_fragmented_video_title(self, request_data: Dict[str, Any]) -> List[str]:
        """
        Detect video titles that are fragmented across multiple parameters or lines
        Specifically addresses the 29-line Meta Pixel case
        """
        detected_titles = []
        url = request_data['url']
        
        if not self.target_video_title:
            return detected_titles
        
        # CRITICAL FIX: Exclude certain types of URLs that should not be analyzed for video titles
        # These are internal API calls, AJAX endpoints, and other non-content URLs
        url_lower = url.lower()
        excluded_patterns = [
            'facebook.com/ajax/',  # Facebook internal AJAX calls
            'facebook.com/tr',     # Facebook tracking pixels
            'google.com/log',      # Google internal logging
            'googlesyndication.com',  # Google ad serving
            'fwmrm.net/ad/',       # Ad serving
            'ketchcdn.com/web/v2/log',  # Consent management
            'gstatic.com/csi',     # Google static content
            '/ajax/',              # Any AJAX endpoint
            '/api/',               # Any API endpoint
            '/log',                # Any logging endpoint
            '/analytics',          # Any analytics endpoint
            '/tracking',           # Any tracking endpoint
        ]
        
        for pattern in excluded_patterns:
            if pattern in url_lower:
                return detected_titles  # Return empty list for excluded URLs
        
        # Generate comprehensive variations
        title_variations = self._generate_comprehensive_title_variations(self.target_video_title)
        
        # Method 1: Fragmented parameter reconstruction
        all_params = re.findall(r'[?&]([^=]+)=([^&]+)', url)
        all_param_values = [urllib.parse.unquote(value) for name, value in all_params]
        
        # Combine all parameter values for analysis
        combined_params = ' '.join(all_param_values)
        
        for variation in title_variations:
            if self._fuzzy_title_match(variation, combined_params):
                detected_titles.append(f"fragmented_title:{variation}")
        
        # Method 2: Sequential parameter analysis (29-line case)
        reconstructed_title = self._reconstruct_sequential_title(all_param_values, title_variations)
        if reconstructed_title:
            detected_titles.append(f"sequential_reconstruction:{reconstructed_title}")
        
        # Method 3: Character distribution analysis
        distributed_title = self._detect_distributed_characters(all_param_values, title_variations)
        if distributed_title:
            detected_titles.append(f"character_distribution:{distributed_title}")
        
        return detected_titles
    
    def _fuzzy_title_match(self, title_variation: str, content: str, threshold: float = 0.8) -> bool:
        """
        Fuzzy matching for fragmented titles
        """
        title_words = set(title_variation.lower().split())
        content_words = set(content.lower().split())
        
        if not title_words:
            return False
        
        # Calculate word overlap ratio
        overlap = len(title_words.intersection(content_words))
        ratio = overlap / len(title_words)
        
        return ratio >= threshold
    
    def _reconstruct_sequential_title(self, param_values: List[str], title_variations: List[str]) -> str:
        """
        Reconstruct title from sequential parameters (handles 29-line case)
        """
        # Method 1: Direct concatenation
        concatenated = ''.join(param_values)
        for variation in title_variations:
            if variation.lower() in concatenated.lower():
                return variation
        
        # Method 2: Space-separated concatenation
        space_concatenated = ' '.join(param_values)
        for variation in title_variations:
            if variation.lower() in space_concatenated.lower():
                return variation
        
        # Method 3: URL-decoded concatenation
        decoded_concatenated = ''.join([urllib.parse.unquote(p) for p in param_values])
        for variation in title_variations:
            if variation.lower() in decoded_concatenated.lower():
                return variation
        
        return None
    
    def _detect_distributed_characters(self, param_values: List[str], title_variations: List[str]) -> str:
        """
        Detect if title characters are distributed across multiple parameters
        Advanced method for highly obfuscated titles
        """
        for variation in title_variations:
            # Skip very short/low-signal variations
            if not self._looks_like_video_title(variation):
                continue
            if self._check_character_distribution(variation, param_values):
                return variation
        return None
    
    def _check_character_distribution(self, title: str, param_values: List[str]) -> bool:
        """
        Check if title characters are distributed across parameters
        """
        title_chars = list(title.lower().replace(' ', ''))
        found_chars = []
        
        for param in param_values:
            param_clean = urllib.parse.unquote(param).lower().replace('%20', '').replace('+', '')
            for char in param_clean:
                if char in title_chars and char not in found_chars:
                    found_chars.append(char)
        
        # Check if we found most of the title characters
        unique_title_chars = set(title_chars)
        unique_found_chars = set(found_chars)
        
        if not unique_title_chars:
            return False
        
        match_ratio = len(unique_found_chars.intersection(unique_title_chars)) / len(unique_title_chars)
        return match_ratio >= 0.7  # 70% character match threshold
    
    def detect_video_disclosure_with_context(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Enhanced detection that considers tracking context (Meta Pixel, etc.)
        Now uses VPPA-compliant detection methods only
        """
        url = request_data['url']
        domain = request_data['domain']
        
        # Check if this is a known tracking domain
        is_tracker = self._is_tracking_request(request_data)
        
        # Enhanced title detection for tracking requests using VPPA-compliant methods
        if is_tracker and self.target_video_title:
            all_detected_titles = []
            detection_methods_used = []
            
            # Method 1: Fragmented title detection (VPPA-compliant)
            fragmented_titles = self.detect_fragmented_video_title(request_data)
            if fragmented_titles:
                all_detected_titles.extend(fragmented_titles)
                detection_methods_used.append('fragmented_title_analysis')
            
            # Method 2: URL title detection (VPPA-compliant)
            post_data = request_data.get('postData', {}).get('text', '') if request_data.get('postData') else ''
            url_titles = self._detect_video_title_in_url(url, post_data)
            if url_titles:
                all_detected_titles.extend(url_titles)
                detection_methods_used.append('url_title_analysis')
            
            # Method 3: POST body analysis (JSON/XML) - VPPA-compliant
            if post_data:
                post_titles = self._analyze_post_body_for_video_titles(post_data)
                if post_titles:
                    all_detected_titles.extend(post_titles)
                    detection_methods_used.append('post_body_analysis')
            
            # Method 4: Multi-layer encoding detection (VPPA-compliant)
            if self.target_video_title:
                all_params = re.findall(r'[?&]([^=]+)=([^&]+)', url)
                for param_name, param_value in all_params:
                    decoded_versions = self._decode_multi_layer_encoding(param_value)
                    for decoded_version in decoded_versions:
                        # Check if any target title variation appears in decoded version
                        title_variations = self._generate_video_title_variations(self.target_video_title)
                        for variation in title_variations:
                            if len(variation) > 8 and variation.lower() in decoded_version.lower():
                                all_detected_titles.append(f"multi_layer_{param_name}:{decoded_version[:100]}")
                                if 'multi_layer_encoding' not in detection_methods_used:
                                    detection_methods_used.append('multi_layer_encoding')
                                break
            
            if all_detected_titles:
                # Post-process for VPPA: flag obfuscated-only evidence and decode base64 fragments
                decoded_obfuscated = []
                human_readable_found = False

                def _is_base64_like(s: str) -> bool:
                    # Accept both standard Base64 and Base64URL characters
                    return bool(re.fullmatch(r'[A-Za-z0-9+/=_\-]{12,}', s))

                def _is_jwt_like(s: str) -> bool:
                    return bool(re.fullmatch(r'[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}', s))

                filtered_titles = []
                for entry in all_detected_titles:
                    try:
                        # Split method:value format
                        if ':' in entry:
                            _, value = entry.split(':', 1)
                        else:
                            value = entry
                        val = value.strip()
                        # Ignore fragments that don't pass stricter title heuristic
                        if not self._looks_like_video_title(val):
                            # retain only if it's a decoded payload we can show
                            if _is_base64_like(val):
                                dec, method = self._try_decode_base64_any(val) if hasattr(self, '_try_decode_base64_any') else (self._try_decode_base64(val), 'base64')
                                if dec and self._looks_like_video_title(dec):
                                    filtered_titles.append(entry)
                                    decoded_obfuscated.append({'type': (method or 'base64'), 'decoded': dec[:200]})
                            elif _is_jwt_like(val):
                                payload = self._decode_jwt_payload(val)
                                if isinstance(payload, dict):
                                    # try common title keys
                                    for k in ['title','video_title','content_title','media_title','name','description']:
                                        tv = payload.get(k)
                                        if isinstance(tv, str) and self._looks_like_video_title(tv):
                                            decoded_obfuscated.append({'type': 'jwt', 'decoded': tv[:200]})
                                            filtered_titles.append(entry)
                                            break
                            continue
                        filtered_titles.append(entry)
                        # If multi-layer tag embeds decoding hint, mark obfuscated
                        lower_val = val.lower()
                        if lower_val.startswith(('base64_', 'url_base64:', 'double_url:', 'hex_decoded:', 'rot13:', 'reversed:', 'l33t_decoded:')):
                            # Extract the payload after the hint for readability
                            payload = val.split(':', 1)[1] if ':' in val else val
                            if payload:
                                decoded_obfuscated.append({'type': 'multi_layer', 'decoded': payload[:200]})
                            continue
                        # If looks like base64 string, try to decode for reporting
                        if _is_base64_like(val):
                            dec, method = self._try_decode_base64_any(val) if hasattr(self, '_try_decode_base64_any') else (self._try_decode_base64(val), 'base64')
                            if dec:
                                decoded_obfuscated.append({'type': (method or 'base64'), 'decoded': dec[:200]})
                            continue
                        # Otherwise, assess human readability
                        if self._looks_like_video_title(val):
                            human_readable_found = True
                    except Exception:
                        continue

                # VPPA policy: only treat as high-severity when human-readable evidence exists
                vppa_severity = 'HIGH' if human_readable_found else 'MEDIUM'
                obfuscated_only = not human_readable_found
                return {
                    'is_video_disclosure': True,
                    'disclosure_type': 'VIDEO_TITLE_TO_TRACKER',
                    'severity': vppa_severity,
                    'detected_titles': filtered_titles,
                    'tracker_domain': domain,
                    'target_title': self.target_video_title,
                    'evidence': {
                        'detection_methods': detection_methods_used,
                        'url_preview': url[:200],  # Truncated for readability
                        'title_variations_found': len(filtered_titles),
                        'obfuscated_only': obfuscated_only,
                        'decoded_obfuscated_titles': decoded_obfuscated
                    }
                }
        
        return {'is_video_disclosure': False}
    
    def analyze_har_file(self, har_path: str) -> Dict[str, Any]:
        """
        Main analysis function - processes HAR file for VPPA violations
        """
        print(f" Analyzing network traffic: {har_path}")
        
        try:
            with open(har_path, 'r', encoding='utf-8') as f:
                har_data = json.load(f)
        except Exception as e:
            print(f" Error reading HAR file: {e}")
            return {"error": str(e), "violations": []}
        
        # Load client public IP lazily if not set
        if not self.client_public_ip:
            try:
                from Pub_ip import get_ip_address
                self.client_public_ip = get_ip_address().strip()
                if self.client_public_ip:
                    print(f" Detected client public IP: {self.client_public_ip}")
            except Exception:
                self.client_public_ip = ''
        
        # Extract requests from HAR
        entries = har_data.get('log', {}).get('entries', [])
        print(f" Processing {len(entries)} network requests...")
        
        # Analyze each request
        for entry in entries:
            self._analyze_request(entry)
        
        # Detect VPPA violations
        violations = self._detect_vppa_violations()
        
        # Generate streamlined analysis report (removed redundant sections)
        fingerprinting_correlations = self._correlate_browser_fingerprinting()
        
        analysis_result = {
            'total_requests': len(entries),
            'video_requests': len(self.video_requests),
            'pii_requests': len(self.pii_requests),
            'tracking_requests': len(self.tracking_requests),
            'fingerprinting_requests': len(self.fingerprinting_requests),
            'browser_fingerprinting_events': len(self.browser_fingerprinting_events),
            'fingerprinting_correlations': len(fingerprinting_correlations),
            'third_party_domains': list(self.third_party_domains),
            'video_domains': list(self.video_domains),
            'vppa_violations': violations
        }
        
        # Debug information (commented out to reduce verbosity)
        # print(f" DEBUG: Analysis breakdown:")
        # print(f"    Total entries: {len(entries)}")
        # print(f"    Video requests found: {len(self.video_requests)}")
        # print(f"    PII requests found: {len(self.pii_requests)}")
        # print(f"    Fingerprinting requests found: {len(self.fingerprinting_requests)}")
        # print(f"    Browser events loaded: {len(self.browser_fingerprinting_events)}")
        # print(f"    Correlations found: {len(fingerprinting_correlations)}")
        # print(f"    VPPA violations: {len(violations)}")
        
        print(f" Enhanced Analysis complete:")
        print(f"    Video requests: {len(self.video_requests)}")
        print(f"    PII requests: {len(self.pii_requests)}")
        print(f"    Fingerprinting requests: {len(self.fingerprinting_requests)}")
        print(f"    Browser correlations: {len(self._correlate_browser_fingerprinting())}")
        print(f"    Tracking requests: {len(self.tracking_requests)}")
        print(f"    VPPA violations: {len(violations)}")
        
        return analysis_result

    def analyze_har_data(self, har_data: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze a parsed HAR JSON object (in-memory) without any file I/O."""
        try:
            # Load client public IP lazily if not set
            if not getattr(self, 'client_public_ip', None):
                try:
                    from Pub_ip import get_ip_address
                    self.client_public_ip = get_ip_address().strip()
                    if self.client_public_ip:
                        print(f" Detected client public IP: {self.client_public_ip}")
                except Exception:
                    self.client_public_ip = ''

            entries = har_data.get('log', {}).get('entries', [])
            print(f" Processing {len(entries)} network requests (in-memory)...")

            # Analyze each request
            for entry in entries:
                self._analyze_request(entry)

            # Detect VPPA violations
            violations = self._detect_vppa_violations()

            # Generate streamlined analysis report (removed redundant sections)
            fingerprinting_correlations = self._correlate_browser_fingerprinting()

            analysis_result = {
                'total_requests': len(entries),
                'video_requests': len(self.video_requests),
                'pii_requests': len(self.pii_requests),
                'tracking_requests': len(self.tracking_requests),
                'fingerprinting_requests': len(self.fingerprinting_requests),
                'browser_fingerprinting_events': len(self.browser_fingerprinting_events),
                'fingerprinting_correlations': len(fingerprinting_correlations),
                'third_party_domains': list(self.third_party_domains),
                'video_domains': list(self.video_domains),
                'vppa_violations': violations
            }

            print(f" Enhanced Analysis complete (in-memory):")
            print(f"    Video requests: {len(self.video_requests)}")
            print(f"    PII requests: {len(self.pii_requests)}")
            print(f"    Fingerprinting requests: {len(self.fingerprinting_requests)}")
            print(f"    Browser correlations: {len(fingerprinting_correlations)}")
            print(f"    Tracking requests: {len(self.tracking_requests)}")
            print(f"    VPPA violations: {len(violations)}")

            return analysis_result
        except Exception as e:
            print(f" In-memory HAR analysis failed: {e}")
            return {"error": str(e), "violations": []}
    
    def _generate_vppa_focused_summary(self, violations: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Generate streamlined VPPA summary with clean severity levels
        """
        enhanced_violations = [v for v in violations if v.get('vppa_violation_detected')]
        
        return {
            'legal_standard': 'Video Privacy Protection Act (VPPA) - Video Material Identity',
            'severity_breakdown': {
                'HIGH': len([v for v in violations if v.get('severity') == 'HIGH']),
                'MEDIUM': len([v for v in violations if v.get('severity') == 'MEDIUM']),
                'LOW': len([v for v in violations if v.get('severity') == 'LOW'])
            },
            'enhanced_detection': {
                'total_with_enhanced': len(enhanced_violations),
                'total_title_variations_found': sum(v.get('title_variations_found', 0) for v in enhanced_violations),
                'fragmented_detection_used': any('fragmented' in str(v.get('detected_titles', [])) for v in enhanced_violations)
            },
            'violations_by_type': {
                'both_video_pii': len([v for v in violations if v.get('type') == 'BOTH_VIDEO_PII_DISCLOSURE']),
                'video_only': len([v for v in violations if v.get('type') == 'VIDEO_ONLY_DISCLOSURE']),
                'pii_only': len([v for v in violations if v.get('type') == 'PII_ONLY_DISCLOSURE'])
            },
            'target_video_analysis': {
                'target_provided': self.target_video_title is not None,
                'target_title': self.target_video_title,
                'domains_with_target_detected': len(set(v.get('domain') for v in enhanced_violations))
            }
        }
    
    def _analyze_request(self, entry: Dict[str, Any]) -> None:
        """Analyze individual network request for PII and video data"""
        request = entry.get('request', {})
        response = entry.get('response', {})
        
        url = request.get('url', '')
        method = request.get('method', '')
        headers = {h.get('name', '').lower(): h.get('value', '') 
                  for h in request.get('headers', [])}
        
        # Parse URL components
        parsed_url = urllib.parse.urlparse(url)
        domain = parsed_url.netloc.lower()
        # Normalize to registered domain (eTLD+1) for cross-subdomain correlation
        try:
            ex = tldextract.extract(domain)
            registered_domain = getattr(ex, 'registered_domain', None) or f"{ex.domain}.{ex.suffix}".lower()
            registered_domain = (registered_domain or domain).lower()
        except Exception:
            registered_domain = domain
        
        # Classify request type
        request_data = {
            'url': url,
            'domain': domain,
            'registered_domain': registered_domain,
            'method': method,
            'headers': headers,
            'timestamp': entry.get('startedDateTime'),
            'size': response.get('bodySize', 0),
            'status': response.get('status', 0),
            'postData': request.get('postData', {})  # Include POST data
        }
        
        # Map disclosure channels: referer leakage
        referer = headers.get('referer', '')
        if referer:
            # If referer contains target title variation or video URL/page URL
            if self._referer_discloses_video(referer):
                request_data.setdefault('channels', set()).add('referer_leakage')

        # Distinguish sendBeacon (HAR marks _requestType in postData sometimes; else heuristic)
        if request.get('_resourceType') == 'beacon' or headers.get('accept') == 'text/plain' and 'Origin' in headers and method == 'POST' and 'keep-alive' in headers.get('connection', '').lower():
            request_data.setdefault('channels', set()).add('send_beacon')

        # Telemetry vendor endpoints
        if any(v in domain for v in self.telemetry_vendors):
            request_data.setdefault('channels', set()).add('telemetry_endpoint')
        
        # Check for video content (URL/headers)
        if self._is_video_request(request_data):
            self.video_requests.append(request_data)
            self.video_domains.add(domain)
        
        # Inspect response bodies for manifest/video evidence and potential titles
        try:
            resp_text = self._extract_response_text(response)
            if resp_text:
                # Detect HLS/DASH manifests in response content
                manifest_flags = self._detect_manifest_in_response(response, resp_text)
                if manifest_flags:
                    ve = request_data.setdefault('video_evidence', {})
                    ve.update(manifest_flags)
                    if 'video_type' not in request_data:
                        request_data['video_type'] = 'video_manifest'
                    if request_data not in self.video_requests:
                        self.video_requests.append(request_data)
                        self.video_domains.add(domain)
                # Deterministic HTML/JSON-LD title extraction
                title_info = self._extract_deterministic_titles_from_response(response, resp_text)
                titles = title_info.get('titles', [])
                if titles:
                    ve = request_data.setdefault('video_evidence', {})
                    # Record individual sources when present for clarity
                    for k in ['og_title', 'twitter_title', 'html_title', 'jsonld_video_name']:
                        if title_info.get(k):
                            ve[k] = title_info[k]
                    # Aggregate as primary field used by rest of pipeline
                    ve['video_title'] = ', '.join(titles[:3])  # limit to 3 for brevity
                    # Mark as VPPA identity (title evidence present)
                    ve['vppa_identity'] = True
                    if 'video_type' not in request_data:
                        request_data['video_type'] = 'html_video_title' if title_info.get('html_title') or title_info.get('og_title') or title_info.get('twitter_title') else 'jsonld_video_title'
                    if request_data not in self.video_requests:
                        self.video_requests.append(request_data)
                    self.video_domains.add(domain)
        except Exception:
            pass
        
        # Check for PII collection
        if self._contains_pii(request_data):
            self.pii_requests.append(request_data)
        
        # Fallback: detect VPPA payload directly in application/x-www-form-urlencoded POSTs
        # where both video identity (title + target URL) and email PII are present.
        try:
            pd = request_data.get('postData') or {}
            post_text = pd.get('text') if isinstance(pd, dict) else ''
            mime = (pd.get('mimeType') or '').lower() if isinstance(pd, dict) else ''
            if post_text and ('application/x-www-form-urlencoded' in mime or '=' in post_text):
                form = urllib.parse.parse_qs(post_text)
                title_vals = form.get('title', [])
                url_vals = form.get('url', []) + form.get('custom_page_url', [])
                custom_vars = form.get('custom_variables', [])

                # Decode first values
                title_val = urllib.parse.unquote(title_vals[0]) if title_vals else ''
                url_val = urllib.parse.unquote(url_vals[0]) if url_vals else ''
                email_val = ''
                if custom_vars:
                    try:
                        cv = urllib.parse.unquote(custom_vars[0])
                        j = json.loads(cv)
                        if isinstance(j, dict) and isinstance(j.get('userEmail'), str):
                            email_val = j['userEmail']
                    except Exception:
                        pass

                identity_ok = False
                # Strong identity if target URL appears in url/custom_page_url (raw or encoded)
                if self.target_webpage_url:
                    twu = self.target_webpage_url
                    if (twu and ((twu.lower() in url_val.lower()) or (urllib.parse.quote(twu) in post_text.lower()) or (urllib.parse.unquote(post_text).lower().find(twu.lower()) >= 0))):
                        identity_ok = True
                # If no explicit target provided, still accept clear page identity
                if not identity_ok and url_val:
                    try:
                        parsed_twu = urllib.parse.urlparse(url_val)
                        # Accept if it is a well-formed absolute URL and not the current 3P domain
                        if parsed_twu.scheme in {'http','https'} and parsed_twu.netloc and parsed_twu.netloc != domain:
                            identity_ok = True
                    except Exception:
                        pass
                # Or plausible title (removed target title fallback to prevent false positives)
                if not identity_ok and title_val:
                    if self._looks_like_video_title(title_val):
                        identity_ok = True

                email_ok = bool(email_val) and re.fullmatch(self.pii_patterns['email'], email_val or '', re.IGNORECASE)

                if identity_ok and email_ok:
                    ve = request_data.setdefault('video_evidence', {})
                    # Record identity signals even if target_webpage_url wasn't explicitly configured
                    if self.target_webpage_url:
                        ve['target_webpage_url'] = self.target_webpage_url
                    elif url_val:
                        # Persist what page URL was disclosed via POST
                        ve['target_webpage_url_inferred'] = url_val
                    if title_val:
                        ve['video_title'] = title_val
                    ve['vppa_identity'] = True
                    request_data.setdefault('channels', set()).add('post_body_form')
                    # Ensure inclusion in video list
                    if request_data not in self.video_requests:
                        self.video_requests.append(request_data)
                        self.video_domains.add(domain)
                    # Add PII email
                    request_data.setdefault('pii_evidence_details', {})
                    lst = request_data['pii_evidence_details'].setdefault('email', [])
                    lst.append({'actual': email_val, 'raw': email_val, 'source': 'post_pair:custom_variables.userEmail', 'obfuscated': False})
                    # Also summarize in simple pii_types
                    request_data.setdefault('pii_types', {})
                    if 'email' not in request_data['pii_types']:
                        request_data['pii_types']['email'] = email_val
                    # Ensure inclusion in PII list
                    if request_data not in self.pii_requests:
                        self.pii_requests.append(request_data)
        except Exception:
            pass

        # Check for tracking/analytics
        if self._is_tracking_request(request_data):
            self.tracking_requests.append(request_data)

        # CNAME cloaking detection on potential first-party sub-domains
        host = domain
        if self._is_first_party(host):
            is_cname, target = self._resolve_cname(host)
            if is_cname:
                request_data['cname_cloaked'] = True
                request_data['cname_target'] = target
                self.cname_cloaked_requests.append(request_data)

        # Invisible pixel detection per PoPETS 2020:
        #  - Invisible pixels are 1×1 images, or images with no content
        #  - Do NOT use small-payload heuristics; rely on dimensions or zero-content
        resp_headers = {}
        try:
            resp_headers = {h.get('name', '').lower(): h.get('value', '') for h in response.get('headers', [])}
            mime = (resp_headers.get('content-type') or '').lower()
            if 'image/' in mime:
                # Obtain response body bytes from HAR
                content = response.get('content', {}) or {}
                body_bytes = b''
                text_data = content.get('text')
                if isinstance(text_data, str) and text_data:
                    encoding = (content.get('encoding') or '').lower()
                    try:
                        if encoding == 'base64':
                            import base64
                            body_bytes = base64.b64decode(text_data, validate=False)
                        else:
                            # Fallback when encoding unspecified; attempt a direct bytes mapping
                            body_bytes = text_data.encode('latin-1', 'ignore')
                    except Exception:
                        body_bytes = b''

                # Check for "no content" images
                cl_header = resp_headers.get('content-length')
                cl_value = None
                try:
                    if cl_header is not None:
                        cl_value = int(cl_header)
                except Exception:
                    cl_value = None

                if (cl_value == 0) or (not body_bytes):
                    request_data['is_pixel'] = True
                else:
                    # Parse PNG/GIF/JPEG dimensions and flag 1×1 images
                    def _parse_png_dims(data: bytes):
                        try:
                            if len(data) >= 24 and data[:8] == b'\x89PNG\r\n\x1a\n' and data[12:16] == b'IHDR':
                                w = int.from_bytes(data[16:20], 'big', signed=False)
                                h = int.from_bytes(data[20:24], 'big', signed=False)
                                return (w, h)
                        except Exception:
                            pass
                        return None

                    def _parse_gif_dims(data: bytes):
                        try:
                            if len(data) >= 10 and data[:6] in (b'GIF87a', b'GIF89a'):
                                w = data[6] + (data[7] << 8)
                                h = data[8] + (data[9] << 8)
                                return (w, h)
                        except Exception:
                            pass
                        return None

                    def _parse_jpeg_dims(data: bytes):
                        try:
                            if len(data) >= 4 and data[0] == 0xFF and data[1] == 0xD8:
                                p = 2
                                sof_markers = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
                                while p < len(data) - 1:
                                    # Find next marker
                                    if data[p] != 0xFF:
                                        p += 1
                                        continue
                                    while p < len(data) and data[p] == 0xFF:
                                        p += 1
                                    if p >= len(data):
                                        break
                                    marker = data[p]
                                    p += 1
                                    # SOI/EOI have no length to parse
                                    if marker in (0xD8, 0xD9):
                                        continue
                                    if p + 2 > len(data):
                                        break
                                    seg_len = (data[p] << 8) + data[p + 1]
                                    p += 2
                                    if marker in sof_markers:
                                        if p + 5 <= len(data):
                                            # layout: precision(1), height(2), width(2), ...
                                            h = (data[p + 1] << 8) + data[p + 2]
                                            w = (data[p + 3] << 8) + data[p + 4]
                                            return (w, h)
                                    p += max(0, seg_len - 2)
                        except Exception:
                            pass
                        return None

                    dims = _parse_png_dims(body_bytes) or _parse_gif_dims(body_bytes) or _parse_jpeg_dims(body_bytes)
                    if dims and dims[0] == 1 and dims[1] == 1:
                        request_data['is_pixel'] = True
        except Exception:
            pass

        # Identifier-cookie extraction from Set-Cookie (session token recognition)
        if 'set-cookie' in resp_headers:
            from urllib.parse import unquote
            cookie_header = resp_headers['set-cookie']
            cookie_parts = cookie_header.split(';')[0]
            if '=' in cookie_parts:
                c_name, c_val = cookie_parts.split('=', 1)
                c_val = unquote(c_val)
                name_l = (c_name or '').strip().lower()
                is_known_session = any(name_l == s or name_l.endswith('.'+s) for s in self.session_cookie_names)
                if (len(c_val) > 10 and self._shannon_entropy(c_val) > 2.0) or is_known_session:
                    setattr(self, 'identifier_cookies', getattr(self, 'identifier_cookies', {}))
                    self.identifier_cookies[c_name] = c_val

        # Sharing event correlation – cookie value leaks in URL or POST body
        if hasattr(self, 'identifier_cookies') and self.identifier_cookies:
            for cname, cval in self.identifier_cookies.items():
                leak_found = False
                if cval in url:
                    leak_found = True
                    via = 'query'
                elif cval in (request.get('postData', {}).get('text', '') if request.get('postData') else ''):
                    leak_found = True
                    via = 'post_body'
                if leak_found:
                    setattr(self, 'sharing_events', getattr(self, 'sharing_events', []))
                    self.sharing_events.append({'cookie': cname, 'value': cval, 'via': via, 'url': url, 'target': domain, 'target_reg': registered_domain})
        
        # Check for fingerprinting data (NEW)
        self._analyze_fingerprinting_in_request(entry)
        
        # Identify third-party domains
        if any(tracker in domain for tracker in self.known_trackers):
            self.third_party_domains.add(domain)

        # Persist channels as list
        if 'channels' in request_data and isinstance(request_data['channels'], set):
            request_data['channels'] = list(request_data['channels'])
    
    def _is_video_request(self, request_data: Dict[str, Any]) -> bool:
        """Enhanced video request detection with VPPA-compliant patterns"""
        url = request_data['url']
        original_url = request_data['url']  # Keep original case for evidence
        url_lower = url.lower()
        headers = request_data['headers']
        video_evidence = {}
        
        # PRIORITY 1: Enhanced context-aware detection for tracking domains
        if self.target_video_title:
            context_result = self.detect_video_disclosure_with_context(request_data)
            if context_result.get('is_video_disclosure'):
                video_evidence.update(context_result.get('evidence', {}))
                video_evidence['vppa_violation_detected'] = True
                request_data['video_type'] = 'vppa_violation'
                request_data['vppa_context'] = context_result
        
        # PRIORITY 2: VPPA-COMPLIANT EXACT URL DETECTION
        # Check for target webpage URL (exact match required)
        if hasattr(self, 'target_webpage_url') and self.target_webpage_url:
            if self.target_webpage_url.lower() in url_lower:
                video_evidence['target_webpage_url'] = self.target_webpage_url
                request_data['video_type'] = 'target_webpage_url'
            else:
                # Also check POST body (raw and decoded) for the target webpage URL
                try:
                    post_text = request_data.get('postData', {}).get('text', '') if request_data.get('postData') else ''
                    if post_text:
                        pt_lc = post_text.lower()
                        if self.target_webpage_url.lower() in pt_lc:
                            video_evidence['target_webpage_url'] = self.target_webpage_url
                            request_data['video_type'] = 'target_webpage_url_in_post'
                        else:
                            # Check percent-encoded versions as well
                            enc_url = urllib.parse.quote(self.target_webpage_url)
                            if enc_url and enc_url.lower() in pt_lc:
                                video_evidence['target_webpage_url'] = self.target_webpage_url
                                request_data['video_type'] = 'target_webpage_url_in_post_encoded'
                            else:
                                # Try decoding the entire POST body and search again
                                decoded_pt = urllib.parse.unquote(post_text)
                                if self.target_webpage_url.lower() in decoded_pt.lower():
                                    video_evidence['target_webpage_url'] = self.target_webpage_url
                                    request_data['video_type'] = 'target_webpage_url_in_post_decoded'
                except Exception:
                    pass
        
        # Check for video URL (exact match required)
        if self.target_video_url:
            # Exact match for video URL
            if self.target_video_url.lower() in url_lower:
                video_evidence['target_video_url'] = self.target_video_url
                request_data['video_type'] = 'target_video_url'
            # Also check for URL-encoded versions
            import urllib.parse
            encoded_url = urllib.parse.quote(self.target_video_url)
            if encoded_url in url_lower:
                video_evidence['target_video_url_encoded'] = encoded_url
                request_data['video_type'] = 'target_video_url_encoded'
            else:
                # Also check POST body (raw and decoded) for the target video URL
                try:
                    post_text = request_data.get('postData', {}).get('text', '') if request_data.get('postData') else ''
                    if post_text:
                        pt_lc = post_text.lower()
                        if self.target_video_url.lower() in pt_lc:
                            video_evidence['target_video_url'] = self.target_video_url
                            request_data['video_type'] = 'target_video_url_in_post'
                        else:
                            enc_v = urllib.parse.quote(self.target_video_url)
                            if enc_v and enc_v.lower() in pt_lc:
                                video_evidence['target_video_url_encoded'] = enc_v
                                request_data['video_type'] = 'target_video_url_in_post_encoded'
                            else:
                                decoded_pt = urllib.parse.unquote(post_text)
                                if self.target_video_url.lower() in decoded_pt.lower():
                                    video_evidence['target_video_url'] = self.target_video_url
                                    request_data['video_type'] = 'target_video_url_in_post_decoded'
                except Exception:
                    pass
        
        # PRIORITY 3: VPPA-COMPLIANT patterns (only titles and URLs)
        for pattern_name, pattern in self.video_patterns.items():
            matches = re.findall(pattern, url_lower, re.IGNORECASE)
            if matches:
                # Store evidence of what was matched
                evidence = str(matches[0])[:100] if matches[0] else "pattern_matched"
                video_evidence[pattern_name] = evidence
                if 'video_type' not in request_data:
                    request_data['video_type'] = pattern_name
                break
        
        # Check content-type headers for video streams
        content_type = headers.get('content-type', '').lower()
        video_content_types = ['video/', 'application/x-mpegurl', 'application/dash+xml']
        for video_type in video_content_types:
            if video_type in content_type:
                video_evidence['video_stream'] = content_type
                if 'video_type' not in request_data:
                    request_data['video_type'] = 'video_stream'
                break
        
        # PRIORITY 4: VPPA-COMPLIANT TITLE DETECTION (restricted sources only)
        post_data = request_data.get('postData', {}).get('text', '') if request_data.get('postData') else ''
        detected_titles = self._detect_video_title_in_url(original_url, post_data)
        if detected_titles:
            video_evidence['video_title'] = ', '.join(detected_titles[:3])  # Limit to 3 titles
            if 'video_type' not in request_data:
                request_data['video_type'] = 'video_title'
        
        # Decide VPPA identity vs content-only
        has_identity = any(k in video_evidence for k in ['target_webpage_url', 'target_video_url', 'target_video_url_encoded'])
        has_title = bool(video_evidence.get('vppa_violation_detected')) or bool(video_evidence.get('video_title'))
        
        # CRITICAL FIX: Only mark as VPPA identity if the video title was actually found in THIS request
        # Not just any video title detected from the main page
        has_actual_video_data = (
            has_identity or 
            video_evidence.get('vppa_violation_detected') or
            # Check if video title was detected from this specific request's data
            any(method in ['url_title_analysis', 'fragmented_title_analysis', 'post_param:title', 'post_json:title'] 
                for method in video_evidence.get('detection_methods', []))
        )
        
        if has_actual_video_data:
            # Counts toward VPPA
            video_evidence['vppa_identity'] = True
            request_data['video_evidence'] = video_evidence
            return True
        # Content-only (e.g., stream/file extension) should NOT count toward VPPA identity
        if any(k in video_evidence for k in ['video_stream', 'video_url', 'youtube_exact']):
            video_evidence['content_only'] = True
            request_data['video_evidence'] = video_evidence
            return False
        
        return False
    
    def _accept_email_candidate(self, email_str: str, req_domain: str) -> bool:
        """Conservatively accept emails that are user-identifying, not role-based or first-party service addresses."""
        try:
            if not isinstance(email_str, str):
                return False
            email_l = email_str.strip().lower()
            if '@' not in email_l:
                return False
            local, _, domain = email_l.partition('@')
            if not local or not domain:
                return False

            # Filter common role-based/local-part service addresses
            default_roles = {
                'info','support','noreply','no-reply','admin','webmaster','newsletter','contact',
                'privacy','help','service','do-not-reply','donotreply','abuse','security','careers','press'
            }
            role_locals = set(getattr(self, 'role_email_locals', set())) or default_roles
            if local in role_locals:
                return False

            # Filter first-party publisher emails unless explicitly whitelisted
            main_dom = getattr(self, 'main_domain', '') or ''
            known_allow = [s.lower() for s in getattr(self, 'known_pii_strings', [])]
            if main_dom and domain.endswith(main_dom) and email_l not in known_allow:
                return False

            return True
        except Exception:
            return False

    def _contains_pii(self, request_data: Dict[str, Any]) -> bool:
        """Detect PII in request data with evidence - Enhanced to reduce false positives"""
        url = request_data['url']
        headers = request_data['headers']
        pii_found = {}  # Changed to dictionary to store evidence
        pii_details: Dict[str, List[Dict[str, Any]]] = {}
        
        def add_detail(pii_type: str, actual: str, source: str, obfuscated: bool, raw: str = None):
            request_data.setdefault('pii_evidence_details', {})
            lst = request_data['pii_evidence_details'].setdefault(pii_type, [])
            entry = {
                'actual': actual[:200] if actual else '',
                'raw': (raw[:200] if raw else actual[:200]) if actual else (raw[:200] if raw else ''),
                'source': source,
                'obfuscated': bool(obfuscated)
            }
            lst.append(entry)
            # Also summarize first occurrence for legacy 'pii_types'
            if pii_type not in pii_found:
                pii_found[pii_type] = actual[:100]

        def _accept_ip_candidate(candidate: str, url_context: str, key_hint: str = None) -> bool:
            try:
                ip_obj = ipaddress.ip_address(candidate)
                if (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or 
                    ip_obj.is_reserved or ip_obj.is_multicast or ip_obj.is_unspecified):
                    return False
                # If we know client public IP, require equality only
                if self.client_public_ip and str(ip_obj) != self.client_public_ip:
                    return False
                return True
            except Exception:
                return False

        def _accept_email_candidate_local(email_str: str, req_domain: str) -> bool:
            return self._accept_email_candidate(email_str, req_domain)

        # Secrets in headers (Authorization, API keys)
        try:
            for hk, hv in headers.items():
                hk_l = hk.lower()
                if hk_l in self.secret_header_keys or hk_l == 'authorization':
                    val = hv or ''
                    if not val:
                        continue
                    # Basic filtering: ignore short values
                    if len(val) < 10:
                        continue
                    # Mask for reporting
                    masked = val[:4] + '...' + val[-4:] if len(val) > 12 else '***'
                    add_detail('auth_token', masked, f'header:{hk}', True, val[:50])
                    # JWT payload parsing when Bearer <jwt>
                    if hk_l == 'authorization' and val.lower().startswith('bearer '):
                        token = val.split(' ', 1)[1].strip()
                        payload = self._decode_jwt_payload(token)
                        if isinstance(payload, dict):
                            if isinstance(payload.get('email'), str) and _accept_email_candidate_local(payload['email'], request_data.get('domain','')):
                                add_detail('email', payload['email'], 'jwt_payload', True, token[:50])
        except Exception:
            pass

        # Cookies in request headers (detect identifiers like c_user and (hashed/plain) emails)
        try:
            cookie_header_value = headers.get('cookie') or headers.get('cookie2')
            if cookie_header_value and isinstance(cookie_header_value, str):
                # Parse semi-colon separated cookie pairs
                cookie_pairs: List[Tuple[str, str]] = []
                for raw_part in cookie_header_value.split(';'):
                    part = raw_part.strip()
                    if not part or '=' not in part:
                        continue
                    name_raw, value_raw = part.split('=', 1)
                    name_lower = (name_raw or '').strip().lower()
                    value_decoded = urllib.parse.unquote((value_raw or '').strip())
                    if not name_lower:
                        continue
                    cookie_pairs.append((name_lower, value_decoded))

                # Helper: conservative hash detector (hex MD5/SHA1/SHA256)
                def _looks_like_hex_hash(text: str) -> bool:
                    if not text:
                        return False
                    t = text.strip()
                    return bool(re.fullmatch(r'[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}', t))

                # Known identifier cookie names to surface
                identifier_cookie_names: Set[str] = {
                    'c_user', 'fbp', 'fbc', '_fbp', '_fbc', 'xs', 'datr', 'sb', 'uid', 'user_id', 'visitor_id', 'session_id'
                }

                # Recognize hashed email cookies conservatively
                hashed_email_cookie_hints: Set[str] = {
                    'email', 'e', 'em', 'email_md5', 'email_sha1', 'email_sha256', 'hashed_email', 'sha1_email', 'sha256_email', 'email_hash', 'em_h'
                }

                for name_lower, value_decoded in cookie_pairs:
                    # Tracking identifiers (e.g., Facebook c_user)
                    if name_lower in identifier_cookie_names:
                        # Record as tracking identifier (source: cookie)
                        masked = (value_decoded[:50]) if isinstance(value_decoded, str) else ''
                        add_detail('tracking_identifier', f'{name_lower}:{masked}', f'cookie_pair:{name_lower}', False, masked)

                    # Plain email in cookie values (strict regex to avoid false positives)
                    if isinstance(value_decoded, str) and re.fullmatch(self.pii_patterns['email'], value_decoded, re.IGNORECASE):
                        if _accept_email_candidate_local(value_decoded, request_data.get('domain','')):
                            add_detail('email', value_decoded, f'cookie_pair:{name_lower}', False, value_decoded)

                    # Hashed email heuristic: only if cookie name hints at email and value looks like a hex hash
                    if (name_lower in hashed_email_cookie_hints or any(h in name_lower for h in ('email','e_mail','sha','hash'))) and _looks_like_hex_hash(value_decoded):
                        add_detail('email', value_decoded, f'cookie_pair:{name_lower}', True, value_decoded)
        except Exception:
            pass
        
        # Check for user-specified known PII substrings (case-insensitive)
        known_found = []
        url_post_combined = (url + ' ' + (request_data.get('postData', {}).get('text', '') if request_data.get('postData') else '')).lower()
        for s in self.known_pii_strings:
            if s and s.lower() in url_post_combined:
                known_found.append(s)
        if known_found:
            # Record structured known PII details (not obfuscated; general source)
            for s in known_found:
                request_data.setdefault('known_pii_details', [])
                request_data['known_pii_details'].append({'evidence': s, 'obfuscated': 'No via url_or_post_text'})

        # Check URL for regex-based PII patterns (this is actual data transmission)
        # Combine URL and decoded query for PII (catch percent-encoded patterns)
        decoded_url = urllib.parse.unquote(url)
        for pii_type, pattern in self.pii_patterns.items():
            matches = re.findall(pattern, url, re.IGNORECASE)
            if matches:
                evidence = str(matches[0]) if matches[0] else "pattern_matched"
                if pii_type == 'email':
                    if not _accept_email_candidate_local(evidence, request_data.get('domain','')):
                        pass
                    else:
                        add_detail(pii_type, evidence, 'url_raw', False, evidence)
                elif pii_type == 'geolocation':
                    # Guard: ignore trivial values and enforce decimal and optional degree whitelist
                    ev = evidence.strip().lower()
                    if ev in {'0','1','true','false'}:
                        pass
                    else:
                        try:
                            val = float(evidence)
                            ok = True
                            # If whitelists are configured, enforce degree sets
                            if self.geo_allowed_lat_degrees or self.geo_allowed_lon_degrees:
                                # Determine whether this came from a lat or lon param by key context
                                # Extract the matched key preceding value
                                key_match = re.search(r'(lat|latitude|lon|lng|longitude)[=:]'+re.escape(evidence), url, re.IGNORECASE)
                                key = (key_match.group(1).lower() if key_match else '')
                                import math
                                deg = int(val) if val >= 0 else int(math.floor(val))
                                if key in ('lat','latitude') and self.geo_allowed_lat_degrees:
                                    ok = (deg in self.geo_allowed_lat_degrees)
                                if key in ('lon','lng','longitude') and self.geo_allowed_lon_degrees:
                                    ok = ok and (deg in self.geo_allowed_lon_degrees)
                            if ok:
                                add_detail(pii_type, evidence, 'url_raw', False, evidence)
                        except Exception:
                            pass
                elif pii_type != 'ip_address' or _accept_ip_candidate(evidence, url):
                    add_detail(pii_type, evidence, 'url_raw', False, evidence)
            # If not found raw, try decoded URL
            decoded_matches = re.findall(pattern, decoded_url, re.IGNORECASE) if not matches else []
            if decoded_matches:
                evidence = str(decoded_matches[0]) if decoded_matches[0] else "pattern_matched"
                if pii_type == 'email':
                    if not _accept_email_candidate_local(evidence, request_data.get('domain','')):
                        pass
                    else:
                        add_detail(pii_type, evidence, 'url_decoded', False, evidence)
                elif pii_type == 'geolocation':
                    ev = evidence.strip().lower()
                    if ev in {'0','1','true','false'}:
                        pass
                    else:
                        try:
                            val = float(evidence)
                            ok = True
                            if self.geo_allowed_lat_degrees or self.geo_allowed_lon_degrees:
                                key_match = re.search(r'(lat|latitude|lon|lng|longitude)[=:]'+re.escape(evidence), decoded_url, re.IGNORECASE)
                                key = (key_match.group(1).lower() if key_match else '')
                                import math
                                deg = int(val) if val >= 0 else int(math.floor(val))
                                if key in ('lat','latitude') and self.geo_allowed_lat_degrees:
                                    ok = (deg in self.geo_allowed_lat_degrees)
                                if key in ('lon','lng','longitude') and self.geo_allowed_lon_degrees:
                                    ok = ok and (deg in self.geo_allowed_lon_degrees)
                            if ok:
                                add_detail(pii_type, evidence, 'url_decoded', False, evidence)
                        except Exception:
                            pass
                elif pii_type != 'ip_address' or _accept_ip_candidate(evidence, decoded_url):
                    add_detail(pii_type, evidence, 'url_decoded', False, evidence)

                # Filter out invalid/reserved/local IPs using ipaddress
                if pii_type == 'ip_address':
                    if not _accept_ip_candidate(evidence, url):
                        continue
                elif pii_type == 'ipv6_address':
                    try:
                        ip6 = ipaddress.ip_address(evidence)
                        if (ip6.is_private or ip6.is_loopback or ip6.is_link_local or 
                            ip6.is_reserved or ip6.is_multicast or ip6.is_unspecified):
                            continue
                    except ValueError:
                        continue
        
        # Priority 1: Specific important identifiers (Facebook, Google, etc.)
        specific_tracking_patterns = [
            (r'[?&]fid=([a-zA-Z0-9-_]{10,})', 'fid'),           # Facebook ID
            (r'[?&]FBCLID=([a-zA-Z0-9-_]{10,})', 'FBCLID'),     # Facebook Click ID
            (r'[?&]c_user=([a-zA-Z0-9-_]{10,})', 'c_user'),     # Facebook User ID
            (r'[?&]fbp=([a-zA-Z0-9-_]{10,})', 'fbp'),           # Facebook Browser ID
            (r'[?&]ga=([a-zA-Z0-9-_]{10,})', 'ga'),             # Google Analytics
            (r'[?&]gid=([a-zA-Z0-9-_]{10,})', 'gid'),           # Google ID
            (r'[?&]uid=([a-zA-Z0-9-_]{10,})', 'uid'),           # User ID
            (r'[?&]puid=([a-zA-Z0-9-_]{10,})', 'puid'),         # Publisher User ID  
            (r'[?&]user_id=([a-zA-Z0-9-_]{10,})', 'user_id'),   # User ID variant
            (r'[?&]client_id=([a-zA-Z0-9-_]{10,})', 'client_id'), # Client ID
            (r'[?&]visitor_id=([a-zA-Z0-9-_]{10,})', 'visitor_id'), # Visitor ID
            (r'[?&]session_id=([a-zA-Z0-9-_]{10,})', 'session_id'), # Session ID
            (r'[?&]3pid=([a-zA-Z0-9-_]{10,})', '3pid'),         # Third-party ID
            (r'[?&]3rdpcid=([a-zA-Z0-9-_]{10,})', '3rdpcid'),   # Third-party Client ID
            (r'[?&]ruxId=([a-zA-Z0-9-_]{10,})', 'ruxId'),       # LinkedIn User ID
            (r'[?&]advUuid=([a-zA-Z0-9-_]{10,})', 'advUuid'),   # Advertiser UUID
            # Exclusion: YouTube docid/video id should not be counted as PII/tracking_identifier
        ]
        
        # Priority 2: Generic pattern for any parameter ending with 'id' or 'Id' (case-insensitive)
        # This catches new identifiers without manual addition
        generic_id_pattern = (r'[?&]([a-zA-Z_]*[iI]d)=([a-zA-Z0-9-_]{10,})', 'generic_id')
        
        tracking_id_patterns = specific_tracking_patterns + [generic_id_pattern]
        
        # Check specific patterns first (higher priority) in raw and decoded URL
        for pattern, param_type in specific_tracking_patterns:
            matches = re.findall(pattern, url, re.IGNORECASE)
            if matches:
                identifier = str(matches[0])[:50]
                add_detail('tracking_identifier', identifier, 'url_raw', False, identifier)
                break  # Only need one tracking ID
            decoded_matches = re.findall(pattern, decoded_url, re.IGNORECASE)
            if decoded_matches:
                identifier = str(decoded_matches[0])[:50]
                add_detail('tracking_identifier', identifier, 'url_decoded', False, identifier)
                break
        
        # If no specific pattern found, check generic pattern
        if 'tracking_identifier' not in request_data.get('pii_evidence_details', {}):
            generic_pattern, _ = generic_id_pattern
            matches = re.findall(generic_pattern, url, re.IGNORECASE)
            if matches:
                param_name, param_value = matches[0]
                # Skip known video identity parameters (e.g., YouTube docid)
                if not (('docid' in param_name.lower() and 'youtube.com' in url.lower())):
                    identifier = str(param_value)[:50]
                    add_detail('tracking_identifier', f"{param_name}:{identifier}", 'url_raw', False, identifier)
            else:
                decoded_matches = re.findall(generic_pattern, decoded_url, re.IGNORECASE)
                if decoded_matches:
                    param_name, param_value = decoded_matches[0]
                    if not (('docid' in param_name.lower() and 'youtube.com' in decoded_url.lower())):
                        identifier = str(param_value)[:50]
                        add_detail('tracking_identifier', f"{param_name}:{identifier}", 'url_decoded', False, identifier)
        
        # Check for fingerprinting APIs in URL parameters (active transmission only)
        parsed = urllib.parse.urlparse(url)
        query_params = urllib.parse.parse_qs(parsed.query)
        # Also parse decoded query in case of percent encoding in keys
        decoded_query_params = urllib.parse.parse_qs(urllib.parse.urlparse(decoded_url).query)
        
        # Only flag if these are being actively transmitted in URL parameters
        fingerprint_indicators = [
            'screen_width', 'screen_height', 'timezone', 'language', 
            'plugins', 'canvas', 'webgl', 'audio', 'resolution',
            'browser_version', 'os_version', 'hardware_info'
        ]
        
        fingerprint_params = []
        for param in set(list(query_params.keys()) + list(decoded_query_params.keys())):
            if any(indicator in param.lower() for indicator in fingerprint_indicators):
                fingerprint_params.append(param)
        
        if fingerprint_params:
            # Store the parameter names as evidence
            pii_found['fingerprint_parameter'] = ', '.join(fingerprint_params[:5])  # Limit to first 5
        
        # Structured POST/form/JSON/base64 scanning for PII
        post_text = request_data.get('postData', {}).get('text', '') if request_data.get('postData') else ''
        if post_text:
            # Run email regex on URL-decoded body to catch encoded emails
            try:
                decoded_post_text = urllib.parse.unquote(post_text)
                for m in re.findall(self.pii_patterns['email'], decoded_post_text, re.IGNORECASE):
                    if _accept_email_candidate_local(m, request_data.get('domain','')):
                        add_detail('email', m, 'post_decoded', True, m)
            except Exception:
                pass
            # 0) Known PII scan first (structured-aware)
            for s in self.known_pii_strings:
                if s and s.lower() in post_text.lower():
                    request_data.setdefault('known_pii_details', [])
                    if not any(d.get('evidence') == s for d in request_data['known_pii_details']):
                        request_data['known_pii_details'].append({'evidence': s, 'obfuscated': 'No via post_raw'})
            # 1) Raw form text
            for pii_type, pattern in self.pii_patterns.items():
                for m in re.findall(pattern, post_text, re.IGNORECASE):
                    val = str(m)
                    if pii_type == 'ip_address' and not _accept_ip_candidate(val, url):
                        continue
                    if pii_type == 'email' and not _accept_email_candidate_local(val, request_data.get('domain','')):
                        continue
                    add_detail(pii_type, val, 'post_raw', False, val)
            # 2) Structured pairs (form + JSON + base64->JSON)
            for key, value in self._collect_structured_post_pairs(post_text):
                key_l = key.lower()
                val_l = value.lower()
                # Known PII again with structured values
                for s in self.known_pii_strings:
                    if s and s.lower() in val_l:
                        request_data.setdefault('known_pii_details', [])
                        obf_tag = 'Yes' if key.endswith(':b64') else f"No via post_pair:{key}"
                        if not any(d.get('evidence') == s for d in request_data['known_pii_details']):
                            request_data['known_pii_details'].append({'evidence': s, 'obfuscated': obf_tag})
                # Trusted-keys pass: extract PII by key
                try:
                    # Email by key
                    if any(k in key_l for k in ['email','user_email','loginemail','contact.email','contact_email']):
                        if re.fullmatch(self.pii_patterns['email'], value, re.IGNORECASE) and _accept_email_candidate_local(value, request_data.get('domain','')):
                            obf = key.endswith(':b64')
                            add_detail('email', value, f'post_pair:{key}', obf, value)
                    # IP by key
                    if any(k in key_l for k in ['ip','user_ip','client_ip','x_forwarded_for']):
                        if _accept_ip_candidate(value, url, key_hint=key):
                            obf = key.endswith(':b64')
                            add_detail('ip_address', value, f'post_pair:{key}', obf, value)
                    # Geolocation by key
                    if key_l.endswith(('.lat','.latitude')) or key_l in ['lat','latitude']:
                        if re.fullmatch(r'-?\d{1,3}(?:\.\d+)?', value):
                            obf = key.endswith(':b64')
                            add_detail('geolocation', value, f'post_pair:{key}', obf, value)
                    if key_l.endswith(('.lon','.lng','.longitude')) or key_l in ['lon','lng','longitude']:
                        if re.fullmatch(r'-?\d{1,3}(?:\.\d+)?', value):
                            obf = key.endswith(':b64')
                            add_detail('geolocation', value, f'post_pair:{key}', obf, value)
                    # Location_data by key (address fields)
                    if any(k in key_l for k in ['address','city','state','country','postal','postcode','postal_code','zip']):
                        obf = key.endswith(':b64')
                        add_detail('location_data', value, f'post_pair:{key}', obf, value)
                    # Phone by key (validate plausible number to avoid false positives like '0'/'missing')
                    if any(k in key_l for k in ['phone','tel','mobile','phone_number']):
                        def _accept_phone_value(v: str) -> bool:
                            if not v:
                                return False
                            v_l = v.strip().lower()
                            if v_l in {'0','00','000','n/a','na','none','null','missing','false'}:
                                return False
                            digits = re.sub(r'\D', '', v)
                            if len(digits) < 7 or len(digits) > 15:
                                return False
                            # avoid all-same-digit dummy values
                            return len(set(digits)) > 1
                        if _accept_phone_value(value):
                            obf = key.endswith(':b64')
                            add_detail('phone', value, f'post_pair:{key}', obf, value)
                    # Tracking ID by key
                    if any(k in key_l for k in ['user_id','uid','client_id','visitor_id','ga','gid','fbp','c_user','aid','sid','session_id']):
                        obf = key.endswith(':b64')
                        add_detail('tracking_identifier', f'{key}:{value}', f'post_pair:{key}', obf, value)
                except Exception:
                    pass
                for pii_type, pattern in self.pii_patterns.items():
                    for m in re.findall(pattern, value, re.IGNORECASE):
                        val = str(m)
                        obf = key.endswith(':b64')
                        if pii_type == 'ip_address' and not _accept_ip_candidate(val, url, key_hint=key.split(':',1)[0]):
                            continue
                        if pii_type == 'email' and not _accept_email_candidate_local(val, request_data.get('domain','')):
                            continue
                        add_detail(pii_type, val, f'post_pair:{key}', obf, val)
            # 3) JWT base64url payloads (in POST bodies)
            for token in re.findall(r'([A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})', post_text):
                payload = self._decode_jwt_payload(token)
                if isinstance(payload, dict):
                    # common keys
                    if 'email' in payload and isinstance(payload['email'], str):
                        if _accept_email_candidate_local(payload['email'], request_data.get('domain','')):
                            add_detail('email', payload['email'], 'jwt_payload', True, token[:50])
                        # If email matches known list, add to known details too
                        if any(s.lower() == payload['email'].lower() for s in self.known_pii_strings):
                            request_data.setdefault('known_pii_details', [])
                            request_data['known_pii_details'].append({'evidence': payload['email'], 'obfuscated': 'Yes'})
                    for name_key in ['firstName', 'lastName', 'name', 'given_name', 'family_name']:
                        v = payload.get(name_key)
                        if isinstance(v, str) and any(k.lower() == v.lower() for k in self.known_pii_strings):
                            request_data.setdefault('known_pii_details', [])
                            request_data['known_pii_details'].append({'evidence': v, 'obfuscated': 'Yes'})

            # 4) Secrets/tokens in POST by common keys
            try:
                for key, value in self._collect_structured_post_pairs(post_text):
                    k = key.lower()
                    if any(tk in k for tk in ['access_token','id_token','auth','authorization','api_key','apikey','x-api-key','token']):
                        if value and len(value) >= 10:
                            masked = value[:4] + '...' + value[-4:] if len(value) > 12 else '***'
                            add_detail('auth_token', masked, f'post_pair:{key}', True, value[:50])
            except Exception:
                pass
        
        # NOTE: Standard HTTP headers (User-Agent, Accept-Language, etc.) are NOT considered PII
        # They are automatically sent by browsers and are not actively extracted/transmitted
        
        if request_data.get('pii_evidence_details'):
            request_data['pii_types'] = {k: v[0]['actual'] for k, v in request_data['pii_evidence_details'].items()}
        
        # known_pii_types will be produced from known_pii_details during aggregation
        
        return bool(request_data.get('pii_evidence_details') or known_found)
    
    def _is_tracking_request(self, request_data: Dict[str, Any]) -> bool:
        """Detect tracking/analytics requests"""
        url = request_data['url'].lower()
        domain = request_data['domain']
        
        # Check known trackers
        if any(tracker in domain for tracker in self.known_trackers):
            request_data['tracker_type'] = 'known_tracker'
            return True
        
        # Check URL patterns for analytics
        analytics_patterns = [
            r'/analytics?', r'/track', r'/pixel', r'/beacon', r'/collect',
            r'/events?', r'/telemetry', r'/metrics', r'/stats'
        ]
        
        for pattern in analytics_patterns:
            if re.search(pattern, url):
                request_data['tracker_type'] = 'analytics_pattern'
                return True
        
        return False
    
    def _detect_vppa_violations(self) -> List[Dict[str, Any]]:
        """
        Streamlined VPPA violation detection with clean severity levels:
        HIGH: Both video and PII, MEDIUM: Video only, LOW: PII only
        Maintains enhanced detection features without duplication
        """
        violations = []
        
        # Get all domains (normalized to registered domain) that receive VPPA-identity video or PII data
        get_reg = lambda r: (r.get('registered_domain') or r.get('domain', '')).lower()
        video_domains = {get_reg(req) for req in self.video_requests if req.get('video_evidence', {}).get('vppa_identity')}
        pii_domains = {get_reg(req) for req in self.pii_requests}
        all_data_domains = video_domains.union(pii_domains)
        
        # Filter out first-party domains
        third_party_data_domains = {domain for domain in all_data_domains 
                                   if not self._is_first_party(domain)}
        
        if self.main_domain:
            filtered_count = len(all_data_domains) - len(third_party_data_domains)
            if filtered_count > 0:
                print(f" Filtered out {filtered_count} first-party domains from violation analysis")
        
        for domain in third_party_data_domains:
            # Aggregate requests by registered domain to correlate across subdomains
            video_reqs_all = [r for r in self.video_requests if get_reg(r) == domain]
            # Only treat requests with VPPA identity as video evidence
            video_reqs = [r for r in video_reqs_all if (r.get('video_evidence', {}) or {}).get('vppa_identity')]
            pii_reqs = [r for r in self.pii_requests if get_reg(r) == domain]
            
            # Derive disclosure channels and cloak info
            channels = set()
            for req in video_reqs + pii_reqs:
                if req.get('is_pixel'):
                    channels.add('pixel_query')
                if req.get('cname_cloaked'):
                    channels.add('cname_cloaked')
                url_lc = req['url'].lower()
                if 'facebook.com/tr' in url_lc:
                    channels.add('meta_pixel_network')
                # New channels from request-level annotations
                for ch in req.get('channels', []):
                    channels.add(ch)
            # Check sharing events for this domain (support registered-domain matching)
            for ev in getattr(self, 'sharing_events', []):
                if ev.get('target') == domain or ev.get('target_reg') == domain:
                    via = ev.get('via')
                    if via == 'query':
                        channels.add('query_param')
                    elif via == 'post_body':
                        channels.add('post_body_form')
            channels = list(channels)
            
            
            has_video = len(video_reqs) > 0
            # Guard: if we have no video identity requests, skip domain entirely
            if not has_video and len(pii_reqs) > 0:
                # PII without video identity → treat as PII_ONLY or skip entirely based on policy
                # Keep existing LOW path below by allowing loop to proceed
                pass
            has_pii = len(pii_reqs) > 0
            
            # Check for enhanced VPPA detection features
            vppa_enhanced_reqs = [r for r in video_reqs if r.get('vppa_context', {}).get('is_video_disclosure')]
            has_vppa_violation = len(vppa_enhanced_reqs) > 0
            
            # Compute aggregated video evidence once and enforce strong identity presence
            agg_video_ev = self._extract_video_evidence(video_reqs)
            identity_signals_list = agg_video_ev.get('identity_signals') or []
            has_identity_signals = any(isinstance(s, list) and len(s) > 0 for s in identity_signals_list)
            has_title_agg = bool(agg_video_ev.get('video_title'))
            
            # CRITICAL FIX: Only consider it a strong video identity if the video title was actually found in THIS domain's requests
            # Not just any video title detected from the main page
            has_actual_video_data_in_domain = False
            for req in video_reqs:
                ve = req.get('video_evidence', {})
                # Check if this request actually contains video title data
                if (ve.get('target_webpage_url') or 
                    ve.get('target_video_url') or 
                    ve.get('target_video_url_encoded') or
                    ve.get('vppa_violation_detected') or
                    any(method in ['url_title_analysis', 'fragmented_title_analysis', 'post_param:title', 'post_json:title'] 
                        for method in ve.get('detection_methods', []))):
                    has_actual_video_data_in_domain = True
                    break
            
            has_strong_video_identity = has_video and has_actual_video_data_in_domain

            if has_strong_video_identity and has_pii:
                # HIGH: Both video and PII disclosure
                violation = {
                    'type': 'BOTH_VIDEO_PII_DISCLOSURE',
                    'severity': 'HIGH',
                    'domain': domain,
                    'description': f'Domain {domain} receives both video data and PII',
                    'disclosure_type': 'BOTH',
                    'channels': channels,
                    'cname_cloaked': any(r.get('cname_cloaked') for r in video_reqs + pii_reqs),
                    'cname_target': next((r.get('cname_target') for r in video_reqs + pii_reqs if r.get('cname_cloaked')), ''),
                    'video_requests': len(video_reqs),
                    'pii_requests': len(pii_reqs),
                    'vppa_violation_detected': has_vppa_violation,
                    'evidence': {
                        'video_urls': [r['url'][:100] for r in video_reqs[:3]],
                        'video_evidence': agg_video_ev,
                        'pii_types': self._extract_pii_evidence(pii_reqs),
                        'known_pii_types': self._extract_known_pii_evidence(pii_reqs),
                        'disclosure_channels': channels,
                        'cname_cloaked': any(r.get('cname_cloaked') for r in video_reqs + pii_reqs),
                        'cname_target': next((r.get('cname_target') for r in video_reqs + pii_reqs if r.get('cname_cloaked')), '')
                    }
                }
                
                # Add enhanced detection details if present
                if has_vppa_violation:
                    vppa_context = vppa_enhanced_reqs[0]['vppa_context']
                    violation['target_title'] = vppa_context.get('target_title')
                    violation['detected_titles'] = vppa_context.get('detected_titles', [])
                    violation['title_variations_found'] = len(vppa_context.get('detected_titles', []))
                    
                    # Normalize to a single detection_methods field (array)
                    methods = vppa_context.get('evidence', {}).get('detection_methods')
                    if isinstance(methods, list):
                        violation['detection_methods'] = methods
                    elif methods is not None:
                        violation['detection_methods'] = [methods]
                
                # Compute a simple confidence score based on evidence richness
                violation['confidence_score'] = self._compute_violation_confidence(video_reqs, pii_reqs, channels)
                violations.append(violation)
                
            elif has_strong_video_identity and not has_pii:
                # MEDIUM: Video disclosure only
                violation = {
                    'type': 'VIDEO_ONLY_DISCLOSURE',
                    'severity': 'MEDIUM',
                    'domain': domain,
                    'description': f'Domain {domain} receives video data without explicit PII',
                    'disclosure_type': 'VIDEO_ONLY',
                    'channels': channels,
                    'cname_cloaked': any(r.get('cname_cloaked') for r in video_reqs),
                    'cname_target': next((r.get('cname_target') for r in video_reqs if r.get('cname_cloaked')), ''),
                    'video_requests': len(video_reqs),
                    'pii_requests': 0,
                    'vppa_violation_detected': has_vppa_violation,
                    'evidence': {
                        'video_urls': [r['url'][:100] for r in video_reqs[:3]],
                        'video_evidence': agg_video_ev,
                        'disclosure_channels': channels,
                        'known_pii_types': self._extract_known_pii_evidence(video_reqs),
                        'cname_cloaked': any(r.get('cname_cloaked') for r in video_reqs),
                        'cname_target': next((r.get('cname_target') for r in video_reqs if r.get('cname_cloaked')), ''),
                        'note': 'Video viewing behavior shared without explicit PII'
                    }
                }
                
                # Add enhanced detection details if present
                if has_vppa_violation:
                    vppa_context = vppa_enhanced_reqs[0]['vppa_context']
                    violation['target_title'] = vppa_context.get('target_title')
                    violation['detected_titles'] = vppa_context.get('detected_titles', [])
                    violation['title_variations_found'] = len(vppa_context.get('detected_titles', []))
                    
                    # Normalize to a single detection_methods field (array)
                    methods = vppa_context.get('evidence', {}).get('detection_methods')
                    if isinstance(methods, list):
                        violation['detection_methods'] = methods
                    elif methods is not None:
                        violation['detection_methods'] = [methods]
                
                violation['confidence_score'] = self._compute_violation_confidence(video_reqs, pii_reqs, channels)
                violations.append(violation)
                
            elif has_pii and not has_video:
                # LOW: PII disclosure only
                low_v = {
                    'type': 'PII_ONLY_DISCLOSURE',
                    'severity': 'LOW',
                    'domain': domain,
                    'description': f'Domain {domain} receives PII without video data',
                    'disclosure_type': 'PII_ONLY',
                    'channels': channels,
                    'cname_cloaked': any(r.get('cname_cloaked') for r in pii_reqs),
                    'cname_target': next((r.get('cname_target') for r in pii_reqs if r.get('cname_cloaked')), ''),
                    'video_requests': 0,
                    'pii_requests': len(pii_reqs),
                    'vppa_violation_detected': False,  # PII only doesn't trigger enhanced detection
                    'evidence': {
                        'pii_types': self._extract_pii_evidence(pii_reqs),
                        'disclosure_channels': channels,
                        'known_pii_types': self._extract_known_pii_evidence(pii_reqs),
                        'cname_cloaked': any(r.get('cname_cloaked') for r in pii_reqs),
                        'cname_target': next((r.get('cname_target') for r in pii_reqs if r.get('cname_cloaked')), ''),
                        'note': 'PII shared but not correlated with video viewing'
                    }
                }
                low_v['confidence_score'] = self._compute_violation_confidence([], pii_reqs, channels)
                violations.append(low_v)
        
        return violations
    
    def _compute_violation_confidence(self, video_reqs: List[Dict[str, Any]], pii_reqs: List[Dict[str, Any]], channels: List[str]) -> int:
        """Compute a simple confidence score based on supporting evidence"""
        score = 0
        # Channels that are strong indicators
        strong_channels = {'meta_pixel_network', 'pixel_query', 'post_body_form', 'send_beacon'}
        score += sum(1 for ch in channels if ch in strong_channels)
        # Video evidence richness
        for r in video_reqs:
            ve = r.get('video_evidence', {})
            if ve.get('target_video_url') or ve.get('video_stream'):
                score += 1
            if any(k in ve for k in ['hls_manifest', 'dash_mpd', 'video_title']):
                score += 1
            if ve.get('og_title') or ve.get('twitter_title') or ve.get('jsonld_video_name'):
                score += 1
        # Fingerprinting correlation presence
        corr_count = getattr(self, 'fingerprinting_requests', None)
        if corr_count:
            score += 1
        # Cap and normalize roughly to 0-5
        return min(score, 5)
    
    def _extract_known_pii_evidence(self, pii_requests: List[Dict[str, Any]]) -> Dict[str, str]:
        """Aggregate known PII as a mapping: evidence -> obfuscated/not_obfuscated"""
        result: Dict[str, str] = {}
        for req in pii_requests:
            for d in req.get('known_pii_details', []) or []:
                ev = d.get('evidence', '')
                if not ev:
                    continue
                obf_str = d.get('obfuscated', '')
                is_obf = isinstance(obf_str, str) and obf_str.strip().lower().startswith('yes')
                status = 'obfuscated' if is_obf else 'not_obfuscated'
                # If already present, prefer 'obfuscated'
                if ev in result:
                    # Prefer not_obfuscated over obfuscated if both seen
                    if result[ev] != 'not_obfuscated' and status == 'not_obfuscated':
                        result[ev] = status
                else:
                    result[ev] = status
                if len(result) >= 50:
                    return result
        return result

    def _extract_pii_evidence(self, pii_requests: List[Dict[str, Any]]) -> Dict[str, List[str]]:
        """Extract PII types with their evidence from requests (include obfuscation/source)"""
        pii_evidence: Dict[str, List[str]] = {}
        for req in pii_requests:
            details = req.get('pii_evidence_details', {})
            simple = req.get('pii_types', {})
            # Prefer detailed entries when available
            if details:
                for pii_type, entries in details.items():
                    for ent in entries[:3]:
                        formatted = f"{ent.get('actual','')}{' (obfuscated)' if ent.get('obfuscated') else ''} via {ent.get('source','')}"
                        pii_evidence.setdefault(pii_type, [])
                        if formatted not in pii_evidence[pii_type] and len(pii_evidence[pii_type]) < 3:
                            pii_evidence[pii_type].append(formatted)
            else:
                # Fallback to simple map when detailed entries are absent
                for pii_type, evidence in simple.items():
                    if not pii_type:
                        continue
                    pii_evidence.setdefault(pii_type, [])
                    if evidence not in pii_evidence[pii_type] and len(pii_evidence[pii_type]) < 3:
                        pii_evidence[pii_type].append(evidence)
        return pii_evidence
    
    def _extract_fingerprint_evidence(self, fingerprint_requests: List[Dict[str, Any]]) -> Dict[str, List[str]]:
        """Extract fingerprinting types with their evidence from requests"""
        fingerprint_evidence = {}
        
        for req in fingerprint_requests:
            pii_types_dict = req.get('pii_types', {})
            for pii_type, evidence in pii_types_dict.items():
                if 'fingerprint' in pii_type:
                    if pii_type not in fingerprint_evidence:
                        fingerprint_evidence[pii_type] = []
                    # Add evidence, avoid duplicates and limit length
                    if evidence not in fingerprint_evidence[pii_type] and len(fingerprint_evidence[pii_type]) < 3:
                        fingerprint_evidence[pii_type].append(evidence)
        
        return fingerprint_evidence
    
    def _extract_video_evidence(self, video_requests: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Return standardized video_evidence structure for reporting.

        Default structure (arrays of values):
          - detection_methods: [[str, ...]]
          - url_preview: [str]
          - title_variations_found: [int]
          - obfuscated_only: [bool]
          - decoded_obfuscated_titles: [[] or [str, ...]]
          - vppa_violation_detected: [bool]
          - video_title: [str]
          - vppa_identity: [bool]
        """
        result: Dict[str, Any] = {}

        # Prefer a request that has VPPA contextual detection for richer evidence
        vctx: Dict[str, Any] = {}
        ctx_req: Dict[str, Any] = {}
        for r in video_requests:
            vc = r.get('vppa_context') or {}
            if isinstance(vc, dict) and vc.get('is_video_disclosure'):
                vctx = vc
                ctx_req = r
                break
        if not vctx and video_requests:
            ctx_req = video_requests[0]

        # detection_methods
        methods = []
        if vctx:
            ev = vctx.get('evidence', {}) or {}
            dm = ev.get('detection_methods')
            if isinstance(dm, list):
                methods = dm
        if methods:
            # ensure nested list form
            result['detection_methods'] = [methods]

        # url_preview
        url_prev = ''
        if vctx:
            ev = vctx.get('evidence', {}) or {}
            url_prev = ev.get('url_preview') or ''
        if not url_prev and ctx_req:
            url_prev = (ctx_req.get('url') or '')[:200]
        result['url_preview'] = [str(url_prev)[:200]] if url_prev else []

        # title_variations_found
        tvf = 0
        if vctx:
            dt = vctx.get('detected_titles')
            if isinstance(dt, list):
                tvf = len(dt)
        result['title_variations_found'] = [int(tvf)]

        # obfuscated_only
        obf_only = False
        if vctx:
            ev = vctx.get('evidence', {}) or {}
            obf_only = bool(ev.get('obfuscated_only', False))
        result['obfuscated_only'] = [bool(obf_only)]

        # decoded_obfuscated_titles
        decoded_titles: List[Any] = []
        if vctx:
            ev = vctx.get('evidence', {}) or {}
            dot = ev.get('decoded_obfuscated_titles')
            if isinstance(dot, list):
                decoded_titles = dot
        result['decoded_obfuscated_titles'] = [decoded_titles]

        # identity_signals: summarize why identity was attributed (URLs, posts, manifests, referer leakage)
        identity_signals_set: Set[str] = set()
        identity_keys = {
            'target_webpage_url', 'target_webpage_url_encoded', 'target_webpage_url_in_post',
            'target_webpage_url_in_post_encoded', 'target_webpage_url_in_post_decoded',
            'target_video_url', 'target_video_url_encoded', 'target_video_url_in_post',
            'target_video_url_in_post_encoded', 'target_video_url_in_post_decoded',
            'video_stream', 'hls_manifest', 'dash_mpd'
        }
        for req in video_requests:
            ve = (req.get('video_evidence') or {})
            for k in identity_keys:
                if k in ve:
                    identity_signals_set.add(k)
            # Referer leakage channel
            for ch in req.get('channels', []) or []:
                if ch == 'referer_leakage':
                    identity_signals_set.add('referer_leakage')
            # Also derive identity directly from POST params (robust reporting even if request-level flags were missed)
            try:
                post_text_local = ''
                pd = req.get('postData') or {}
                if isinstance(pd, dict):
                    post_text_local = pd.get('text') or ''
                if post_text_local:
                    # Page URL in POST
                    if self.target_webpage_url:
                        pt_lc = post_text_local.lower()
                        twu_lc = self.target_webpage_url.lower()
                        if twu_lc in pt_lc:
                            identity_signals_set.add('target_webpage_url_in_post')
                        else:
                            enc_url_local = urllib.parse.quote(self.target_webpage_url, safe='')
                            if enc_url_local and enc_url_local.lower() in pt_lc:
                                identity_signals_set.add('target_webpage_url_in_post_encoded')
                            else:
                                decoded_pt_local = urllib.parse.unquote(post_text_local)
                                if twu_lc in decoded_pt_local.lower():
                                    identity_signals_set.add('target_webpage_url_in_post_decoded')
                    # Try JSON parsing for URL/title signals
                    try:
                        import json as _json_for_ident
                        data_local = _json_for_ident.loads(post_text_local)
                        # Walk JSON for URL and title-ish keys
                        stack = [data_local]
                        added_json_url = False
                        added_json_title = False
                        while stack:
                            obj = stack.pop()
                            if isinstance(obj, dict):
                                for k, v in obj.items():
                                    if isinstance(v, (dict, list)):
                                        stack.append(v)
                                    elif isinstance(v, str):
                                        val = v.strip()
                                        if self.target_webpage_url and self.target_webpage_url in val and not added_json_url:
                                            identity_signals_set.add('target_webpage_url_in_post_json')
                                            added_json_url = True
                                        if k and k.lower() in {'title','video_title','name','headline','pagetitle','page_title'} and not added_json_title:
                                            # Only mark a JSON title signal; actual title selection happens below
                                            if self._looks_like_video_title(val):
                                                identity_signals_set.add('post_json:title')
                                                added_json_title = True
                            elif isinstance(obj, list):
                                for item in obj:
                                    stack.append(item)
                    except Exception:
                        pass
                    # Title in POST (capture for reporting)
                    try:
                        form_pairs = urllib.parse.parse_qs(post_text_local)
                        allowed_title_keys = {'title','video_title','name','headline','pagetitle','page_title'}
                        for key_local, values_local in form_pairs.items():
                            if key_local.lower() in allowed_title_keys:
                                for val_local in values_local:
                                    val_norm = (val_local or '').strip()
                                    if not val_norm:
                                        continue
                                    # Only accept actual video titles found in network traffic
                                    accept_local = False
                                    if self._looks_like_video_title(val_norm):
                                        accept_local = True
                                    if accept_local:
                                        identity_signals_set.add('post_param:title')
                    except Exception:
                        pass
            except Exception:
                pass
        result['identity_signals'] = [sorted(identity_signals_set)]

        # video_title: prefer deterministic meta titles across all video requests; fallback to contextual and URL params; finally, per-request video_evidence.video_title
        def _is_generic_title_str(s: str) -> bool:
            s2 = (s or '').strip().lower()
            return (
                s2 in {'title', 'video', 'untitled', 'none', 'n/a', 'na', 'null', 'undefined', 'youtube', 'pixels'}
                or len(s2) < 6
            )

        best_title = ''
        # PRIORITY 1: Check for URL-encoded video titles first (most relevant for VPPA)
        for req in video_requests:
            ve = (req.get('video_evidence') or {})
            ve_title = ve.get('video_title')
            if isinstance(ve_title, str) and ve_title and not _is_generic_title_str(ve_title):
                # Handle formatted titles from _detect_video_title_in_url (e.g., "fragmented_title:actual_title")
                if ':' in ve_title:
                    # Extract the actual title from formatted strings
                    parts = ve_title.split(':', 1)
                    if len(parts) == 2:
                        actual_title = parts[1].strip()
                        if actual_title and not _is_generic_title_str(actual_title):
                            best_title = actual_title
                            break
                else:
                    # Direct title assignment
                    best_title = ve_title
                    break
        
        # PRIORITY 2: Search deterministic HTML titles across requests (fallback)
        if not best_title:
            for req in video_requests:
                ve = (req.get('video_evidence') or {})
                for key in ['og_title', 'twitter_title', 'jsonld_video_name', 'html_title']:
                    val = ve.get(key)
                    if isinstance(val, str) and val and not _is_generic_title_str(val):
                        best_title = val
                        break
                if best_title:
                    break

        # CRITICAL FIX: Removed contextual detected titles fallback to prevent false positives
        # The system was incorrectly using titles detected from the main page as fallbacks for unrelated requests
        # This caused false positives where third-party requests (like Facebook AJAX) were incorrectly
        # associated with video titles from the main page content
        pass

        # Last resort: scan URL params of video URLs for title-related keys (e.g., pmd[title])
        if not best_title:
            for req in video_requests:
                url_here = req.get('url', '')
                for patt in [
                    r'[?&][^=\[\]]*\[title\]=([^&]+)',
                    r'[?&][^=]*\.title=([^&]+)',
                    r'[?&]pmd\[title\]=([^&]+)',
                    r'[?&]\btitle\b=([^&]+)'
                ]:
                    m = re.search(patt, url_here, re.IGNORECASE)
                    if m:
                        cand = urllib.parse.unquote(m.group(1))
                        if cand and not _is_generic_title_str(cand) and self._looks_like_video_title(cand):
                            best_title = cand
                            break
                if best_title:
                    break



        # Additional fallback: scan POST form params for a clear title
        if not best_title:
            for req in video_requests:
                try:
                    pd = req.get('postData') or {}
                    post_text_local = pd.get('text') if isinstance(pd, dict) else ''
                    if not post_text_local:
                        continue
                    form_pairs = urllib.parse.parse_qs(post_text_local)
                    allowed_title_keys = {'title','video_title','name','headline'}
                    for key_local, values_local in form_pairs.items():
                        if key_local.lower() in allowed_title_keys:
                            for val_local in values_local:
                                cand = urllib.parse.unquote((val_local or '').strip())
                                if not cand or _is_generic_title_str(cand):
                                    continue
                                # CRITICAL FIX: Only accept titles that are actually found in network traffic
                                # Remove target_video_title fallback to prevent false positives
                                if self._looks_like_video_title(cand):
                                    best_title = cand
                                    break
                        if best_title:
                            break
                except Exception:
                    continue
                if best_title:
                    break

        # Additional fallback: scan POST JSON body for a clear title
        if not best_title:
            for req in video_requests:
                try:
                    pd = req.get('postData') or {}
                    post_text_local = pd.get('text') if isinstance(pd, dict) else ''
                    if not post_text_local:
                        continue
                    import json as _json_for_title
                    data_local = _json_for_title.loads(post_text_local)
                    stack = [data_local]
                    while stack:
                        obj = stack.pop()
                        if isinstance(obj, dict):
                            for k, v in obj.items():
                                if isinstance(v, (dict, list)):
                                    stack.append(v)
                                elif isinstance(v, str) and k and k.lower() in {'title','video_title','name','headline'}:
                                    cand = urllib.parse.unquote(v.strip())
                                    if not cand or _is_generic_title_str(cand):
                                        continue
                                    # CRITICAL FIX: Only accept titles that are actually found in network traffic
                                    # Remove target_video_title fallback to prevent false positives
                                    if self._looks_like_video_title(cand):
                                        best_title = cand
                                        break
                            if best_title:
                                break
                        elif isinstance(obj, list):
                            for item in obj:
                                stack.append(item)
                except Exception:
                    continue
                if best_title:
                    break

        if best_title and not _is_generic_title_str(best_title):
            result['video_title'] = [best_title[:300]]
        else:
            # Ensure the field exists even when no acceptable title was found
            result['video_title'] = []

        return result
    
    def _generate_disclosure_breakdown(self, violations: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate breakdown of disclosure types with domain frequency counts"""
        both_count = len([v for v in violations if v.get('disclosure_type') == 'BOTH'])
        video_only_count = len([v for v in violations if v.get('disclosure_type') == 'VIDEO_ONLY'])
        pii_only_count = len([v for v in violations if v.get('disclosure_type') == 'PII_ONLY'])
        
        # Get domain frequency counts for each type
        both_domains_freq = self._count_domain_frequency([v['domain'] for v in violations if v.get('disclosure_type') == 'BOTH'])
        video_only_domains_freq = self._count_domain_frequency([v['domain'] for v in violations if v.get('disclosure_type') == 'VIDEO_ONLY'])
        pii_only_domains_freq = self._count_domain_frequency([v['domain'] for v in violations if v.get('disclosure_type') == 'PII_ONLY'])
        
        # Also get overall domain frequency across all request types
        all_domains_freq = self._get_overall_domain_frequency()
        
        return {
            'both_count': both_count,
            'video_only_count': video_only_count,
            'pii_only_count': pii_only_count,
            'total_disclosure_violations': both_count + video_only_count + pii_only_count,
            'both_domains': both_domains_freq,
            'video_only_domains': video_only_domains_freq,
            'pii_only_domains': pii_only_domains_freq,
            'all_domains_frequency': all_domains_freq,
            'summary': {
                'highest_risk': both_count,  # Both video + PII
                'medium_risk': video_only_count,  # Video only
                'lower_risk': pii_only_count  # PII only
            }
        }
    
    def _count_domain_frequency(self, domains: List[str]) -> Dict[str, int]:
        """Count frequency of each domain in a list"""
        frequency = {}
        for domain in domains:
            frequency[domain] = frequency.get(domain, 0) + 1
        return frequency
    
    def _get_overall_domain_frequency(self) -> Dict[str, int]:
        """Get frequency count of all domains across all request types"""
        all_domains = []
        
        # Collect domains from all request types
        for req in self.video_requests:
            all_domains.append(req['domain'])
        for req in self.pii_requests:
            all_domains.append(req['domain'])
        for req in self.tracking_requests:
            all_domains.append(req['domain'])
        for req in self.fingerprinting_requests:
            all_domains.append(req['domain'])
        
        return self._count_domain_frequency(all_domains)
    
    def _assess_risk(self, violations: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Assess overall VPPA risk level"""
        if not violations:
            return {'level': 'MINIMAL', 'score': 0}
        
        high_severity = len([v for v in violations if v['severity'] == 'HIGH'])
        medium_severity = len([v for v in violations if v['severity'] == 'MEDIUM'])
        
        score = high_severity * 3 + medium_severity * 1
        
        if score >= 6:
            level = 'CRITICAL'
        elif score >= 3:
            level = 'HIGH'
        elif score >= 1:
            level = 'MEDIUM'
        else:
            level = 'LOW'
        
        return {
            'level': level,
            'score': score,
            'high_violations': high_severity,
            'medium_violations': medium_severity
        }
    
    def _generate_detailed_findings(self) -> Dict[str, Any]:
        """Generate detailed analysis findings"""
        return {
            'video_analysis': {
                'total_video_requests': len(self.video_requests),
                'video_domains': list(self.video_domains),
                'video_types': list(set(req.get('video_type', 'unknown') 
                                       for req in self.video_requests)),
                'video_evidence': self._extract_video_evidence(self.video_requests)
            },
            'pii_analysis': {
                'total_pii_requests': len(self.pii_requests),
                'pii_types_with_evidence': self._extract_pii_evidence(self.pii_requests),
                'pii_domains': list(set(req['domain'] for req in self.pii_requests))
            },
            'tracking_analysis': {
                'total_tracking_requests': len(self.tracking_requests),
                'third_party_trackers': list(self.third_party_domains),
                'tracker_types': list(set(req.get('tracker_type', 'unknown') 
                                         for req in self.tracking_requests))
            }
        }
    
    # Deprecated: file writing is disabled per requirements
    def save_analysis_report(self, analysis_result: Dict[str, Any], 
                           output_path: str) -> None:
        """No-op: file writes disabled."""
        return
    
    def set_browser_fingerprinting_events(self, events: List[Dict]) -> None:
        """Set browser-side fingerprinting events for correlation"""
        self.browser_fingerprinting_events = events
        print(f" Loaded {len(events)} browser fingerprinting events for correlation")
    
    def _analyze_fingerprinting_in_request(self, entry: Dict[str, Any]) -> None:
        """Analyze request for fingerprinting data - Enhanced with false positive reduction"""
        request = entry.get('request', {})
        response = entry.get('response', {})
        
        url = request.get('url', '')
        method = request.get('method', '')
        headers = {h.get('name', '').lower(): h.get('value', '') 
                  for h in request.get('headers', [])}
        
        # Check POST data for fingerprinting (bounded)
        post_data = request.get('postData', {})
        post_text = post_data.get('text', '') if post_data else ''
        if post_text and len(post_text) > 200_000:
            post_text = post_text[:200_000]
        
        # Parse URL components
        parsed_url = urllib.parse.urlparse(url)
        domain = parsed_url.netloc.lower()
        query_params = urllib.parse.parse_qs(parsed_url.query)
        
        fingerprinting_indicators = []
        
        # Standard HTTP headers that should NOT be considered fingerprinting
        standard_headers = {
            'user-agent', 'accept', 'accept-language', 'accept-encoding', 
            'connection', 'cache-control', 'pragma', 'referer', 'host',
            'sec-fetch-dest', 'sec-fetch-mode', 'sec-fetch-site', 'origin',
            'content-type', 'content-length', 'authorization'
        }
        
        # Patterns that should ONLY be flagged when actively transmitted, not in standard headers
        header_excluded_patterns = {
            'user_agent_components', 'platform_info'
        }
        
        # Check URL for fingerprinting data (actual transmission)
        for pattern_name, cregex in self._fp_regex.items():
            if cregex.search(url):
                fingerprinting_indicators.append({
                    'type': 'url',
                    'pattern': pattern_name,
                    'location': 'url'
                })
            
            # Check in POST data (actual transmission)
            if post_text and cregex.search(post_text):
                fingerprinting_indicators.append({
                    'type': 'post_data',
                    'pattern': pattern_name,
                    'location': 'post_body'
                })
            
            # Check in headers - BUT exclude standard HTTP headers
            if pattern_name not in header_excluded_patterns:
                for header_name, header_value in headers.items():
                    if header_name not in standard_headers:
                        if cregex.search(f"{header_name}:{header_value}"):
                            fingerprinting_indicators.append({
                                'type': 'header',
                                'pattern': pattern_name,
                                'location': f'header_{header_name}'
                            })
        
        # Special case: Only flag User-Agent/Platform fingerprinting if actively transmitted in URL/POST
        user_agent_in_data = False
        platform_in_data = False
        
        # Check if User-Agent components are being actively transmitted (not just standard headers)
        if self._fp_regex['user_agent_components'].search(url + post_text):
            user_agent_in_data = True
            fingerprinting_indicators.append({
                'type': 'active_transmission',
                'pattern': 'user_agent_components',
                'location': 'url_or_post_data'
            })
            
        if self._fp_regex['platform_info'].search(url + post_text):
            platform_in_data = True
            fingerprinting_indicators.append({
                'type': 'active_transmission', 
                'pattern': 'platform_info',
                'location': 'url_or_post_data'
            })
        
        # Check for canvas data URLs (base64 encoded images) - strong fingerprinting indicator
        canvas_data_matches = self._fp_regex['canvas_data_url'].findall(url + post_text)
        if canvas_data_matches:
            for match in canvas_data_matches[:3]:  # Limit to first 3
                fingerprinting_indicators.append({
                    'type': 'canvas_data',
                    'pattern': 'canvas_base64_data',
                    'location': 'data_url',
                    'data_hash': hashlib.md5(match[:200].encode()).hexdigest()[:8]
                })

        # Structured POST analysis: parse JSON and form data, including base64-decoded fields
        structured_pairs = self._collect_structured_post_pairs(post_text)
        for key, value in structured_pairs:
            joined = f"{key}={value}"
            for pattern_name, cregex in self._fp_regex.items():
                if cregex.search(joined):
                    fingerprinting_indicators.append({
                        'type': 'structured_post',
                        'pattern': pattern_name,
                        'location': f'post_{key[:30]}'
                    })

        # Check response echoes for small responses
        resp_text = self._extract_response_text(response)
        response_fp_hit = False
        if resp_text and len(resp_text) <= 100_000:
            for pattern_name, cregex in self._fp_regex.items():
                if cregex.search(resp_text):
                    response_fp_hit = True
                    break
        
        # Enhanced filtering: Require multiple indicators or strong single indicators
        strong_indicators = ['canvas_data_url', 'canvas_blob', 'canvas_todataurl', 
                           'webgl_vendor', 'webgl_renderer', 'audio_fingerprint',
                           'fingerprint_keywords']
        
        has_strong_indicator = any(ind['pattern'] in strong_indicators for ind in fingerprinting_indicators)
        has_multiple_indicators = len(fingerprinting_indicators) >= 2
        has_active_transmission = user_agent_in_data or platform_in_data
        vendor_boost = self._is_known_fingerprint_vendor(domain, url)
        
        # Debug: Log fingerprinting detection (commented out to reduce verbosity)
        # if fingerprinting_indicators:
        #     print(f" DEBUG: Found fingerprinting indicators: {len(fingerprinting_indicators)}")
        #     print(f"    Strong indicators: {has_strong_indicator}")
        #     print(f"    Multiple indicators: {has_multiple_indicators}")
        #     print(f"    Active transmission: {has_active_transmission}")
        
        # Only flag as fingerprinting if we have strong/multiple/active evidence (vendor/echo alone not enough)
        if has_strong_indicator or has_multiple_indicators or has_active_transmission:
            fingerprinting_request = {
                'url': url,
                'domain': domain,
                'method': method,
                'timestamp': entry.get('startedDateTime'),
                'indicators': fingerprinting_indicators,
                'third_party': any(tracker in domain for tracker in self.known_trackers),
                'post_data_size': len(post_text) if post_text else 0,
                'headers': dict(headers),
                'correlation_hashes': self._extract_correlation_hashes(url, post_text, headers),
                'confidence': 'high' if (has_strong_indicator or (vendor_boost and has_multiple_indicators)) else 'medium' if (has_multiple_indicators or has_active_transmission) else 'low',
                'confidence_score': self._compute_fp_confidence(has_strong_indicator, has_multiple_indicators, has_active_transmission, vendor_boost, response_fp_hit, len(fingerprinting_indicators))
            }
            
            self.fingerprinting_requests.append(fingerprinting_request)
            
            # Also add to PII requests since fingerprinting is PII (only if we have non-empty indicators)
            if fingerprinting_indicators:
                self.pii_requests.append({
                **fingerprinting_request,
                'pii_types': {'browser_fingerprinting': fingerprinting_indicators}
            })

    def _compute_fp_confidence(self, strong: bool, multiple: bool, active: bool, vendor: bool, echoed: bool, count: int) -> int:
        """Compute unified numeric confidence score (0-10) for fingerprinting"""
        score = 0
        if strong:
            score += 3
        if multiple:
            score += 2
        if active:
            score += 2
        if vendor:
            score += 2
        if echoed:
            score += 1
        score += min(count // 3, 2)
        return min(score, 10)

    def _is_known_fingerprint_vendor(self, domain: str, url: str) -> bool:
        """Heuristic check for known fingerprint vendors/endpoints"""
        d = domain.lower()
        u = url.lower()
        return any(marker in d or marker in u for marker in self._fingerprint_vendor_markers)

    def _collect_structured_post_pairs(self, post_text: str) -> List[Tuple[str, str]]:
        """Extract key-value pairs from JSON/form; try base64 decode on suspicious fields"""
        pairs: List[Tuple[str, str]] = []
        if not post_text:
            return pairs
        # Try form data
        try:
            form = urllib.parse.parse_qs(post_text)
            for k, vals in form.items():
                for v in vals:
                    pairs.extend(self._expand_value(k, v))
        except Exception:
            pass
        # Try JSON
        try:
            data = json.loads(post_text)
            pairs.extend(self._flatten_json_pairs(data))
        except Exception:
            # Try base64 -> JSON
            decoded = self._try_decode_base64(post_text)
            if decoded:
                try:
                    data = json.loads(decoded)
                    pairs.extend(self._flatten_json_pairs(data))
                except Exception:
                    pass
        # De-duplicate and bound
        seen = set()
        uniq = []
        for k, v in pairs:
            key = (k[:100], v[:300])
            if key not in seen:
                seen.add(key)
                uniq.append((k[:100], v[:300]))
                if len(uniq) >= 2000:
                    break
        return uniq

    def _flatten_json_pairs(self, obj: Any, path: str = '') -> List[Tuple[str, str]]:
        pairs: List[Tuple[str, str]] = []
        try:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    p = f"{path}.{k}" if path else k
                    pairs.extend(self._flatten_json_pairs(v, p))
            elif isinstance(obj, list):
                for i, item in enumerate(obj):
                    p = f"{path}[{i}]"
                    pairs.extend(self._flatten_json_pairs(item, p))
            else:
                s = str(obj)
                pairs.append((path, s))
                # Try base64 decode on values
                decoded = self._try_decode_base64(s)
                if decoded and decoded != s:
                    pairs.append((path + ':b64', decoded))
        except Exception:
            pass
        return pairs

    def _expand_value(self, key: str, value: str) -> List[Tuple[str, str]]:
        """Expand a single form key/value into multiple structured pairs.

        - Always include the original (key, value)
        - Include URL-decoded variant if different
        - If JSON, flatten into (key.json_path, leaf_value)
        - If base64 decodes to JSON, flatten similarly
        """
        results: List[Tuple[str, str]] = []
        try:
            val = value if isinstance(value, str) else str(value)
            results.append((key, val))

            # URL-decode once
            try:
                dec = urllib.parse.unquote(val)
                if dec != val:
                    results.append((key, dec))
                    val = dec
            except Exception:
                pass

            # JSON flatten
            try:
                data = json.loads(val)
                # Prefix nested paths with the form key
                for p_key, p_val in self._flatten_json_pairs(data):
                    path = f"{key}.{p_key}" if p_key else key
                    results.append((path, p_val))
            except Exception:
                # Try base64 -> JSON
                try:
                    decoded = self._try_decode_base64(val)
                    if decoded and decoded != val:
                        data = json.loads(decoded)
                        for p_key, p_val in self._flatten_json_pairs(data):
                            path = f"{key}.{p_key}" if p_key else key
                            results.append((path, p_val))
                except Exception:
                    pass
        except Exception:
            # Fall back to original
            results.append((key, str(value)))
        return results

    def _try_decode_base64(self, text: str) -> str:
        if not text or len(text) < 16:
            return ''
        # Heuristic base64 detection
        if not re.fullmatch(r'[A-Za-z0-9+/=\-_]+', text[:200]):
            return ''
        try:
            # URL-safe too
            for pad in ('', '=', '=='):
                try:
                    decoded = base64.b64decode(text + pad)
                    return decoded.decode('utf-8', errors='ignore')
                except Exception:
                    # Try base64url variant
                    try:
                        decoded = base64.urlsafe_b64decode((text + pad).encode('utf-8'))
                        return decoded.decode('utf-8', errors='ignore')
                    except Exception:
                        continue
        except Exception:
            return ''
        return ''

    def _try_decode_base64_any(self, text: str) -> tuple:
        """Attempt both Base64 and Base64URL. Returns (decoded_text, method)."""
        if not text or len(text) < 16:
            return ('', '')
        if not re.fullmatch(r'[A-Za-z0-9+/=\-_]+', text[:200]):
            return ('', '')
        for pad in ('', '=', '=='):
            try:
                decoded = base64.b64decode(text + pad)
                return (decoded.decode('utf-8', errors='ignore'), 'base64')
            except Exception:
                pass
            try:
                decoded = base64.b64decode((text + pad).encode('utf-8'), altchars=b'-_')
                return (decoded.decode('utf-8', errors='ignore'), 'base64url')
            except Exception:
                pass
            try:
                decoded = base64.urlsafe_b64decode((text + pad).encode('utf-8'))
                return (decoded.decode('utf-8', errors='ignore'), 'base64url')
            except Exception:
                pass
        return ('', '')

    def _decode_jwt_payload(self, token: str) -> Any:
        """Decode JWT payload (base64url) safely and return JSON object if possible"""
        try:
            parts = token.split('.')
            if len(parts) < 2:
                return None
            payload_b64 = parts[1]
            # base64url -> base64
            payload_b64 = payload_b64.replace('-', '+').replace('_', '/')
            # pad
            padding = '=' * (-len(payload_b64) % 4)
            decoded = base64.b64decode(payload_b64 + padding)
            text = decoded.decode('utf-8', errors='ignore')
            return json.loads(text)
        except Exception:
            return None

    def _extract_response_text(self, response: Dict[str, Any]) -> str:
        """Extract decoded response text from HAR response content if present"""
        try:
            content = response.get('content', {})
            text = content.get('text')
            if not text:
                return ''
            encoding = content.get('encoding', '')
            if encoding == 'base64':
                try:
                    decoded = base64.b64decode(text)
                    return decoded.decode('utf-8', errors='ignore')
                except Exception:
                    return ''
            return text
        except Exception:
            return ''

    def _detect_manifest_in_response(self, response: Dict[str, Any], body_text: str) -> Dict[str, Any]:
        """Detect HLS/DASH manifests via content-type and body markers"""
        flags: Dict[str, Any] = {}
        try:
            headers = {h.get('name', '').lower(): h.get('value', '') for h in response.get('headers', [])}
        except Exception:
            headers = {}
        mime = headers.get('content-type', '').lower()
        text_head = body_text[:5000]

        # HLS
        if ('application/vnd.apple.mpegurl' in mime or 'application/x-mpegurl' in mime or '.m3u8' in mime or
            '#EXTM3U' in text_head or '#EXTINF' in text_head):
            flags['hls_manifest'] = True
        # DASH
        if ('application/dash+xml' in mime or '<MPD' in text_head or '<mpd' in text_head):
            flags['dash_mpd'] = True
        return flags
    
    def _extract_correlation_hashes(self, url: str, post_data: str, headers: Dict) -> List[str]:
        """Extract potential correlation hashes from request data"""
        hashes = []
        
        # Look for hash-like patterns (hexadecimal strings)
        combined_data = url + post_data + str(headers)
        hash_patterns = [
            r'\b[a-f0-9]{8,16}\b',  # 8-16 char hex hashes
            r'\b[A-Za-z0-9]{20,40}\b'  # Longer alphanumeric IDs
        ]
        
        for pattern in hash_patterns:
            matches = re.findall(pattern, combined_data)
            hashes.extend(matches[:10])  # Limit to first 10 matches
        
        return list(set(hashes))  # Remove duplicates
    
    def _correlate_browser_fingerprinting(self) -> List[Dict[str, Any]]:
        """Correlate browser-side fingerprinting events with network requests"""
        correlations = []
        
        if not self.browser_fingerprinting_events:
            return correlations
        
        # Time window for correlation (5 seconds)
        correlation_window_ms = 5000
        
        for fp_event in self.browser_fingerprinting_events:
            event_timestamp = fp_event.get('timestamp', 0)
            event_hash = fp_event.get('dataHash', '')
            
            # Find network requests within time window
            correlated_requests = []
            
            for net_req in self.fingerprinting_requests:
                # Convert request timestamp to milliseconds
                req_time = self._parse_timestamp_to_ms(net_req.get('timestamp', ''))
                
                if abs(req_time - event_timestamp) <= correlation_window_ms:
                    # Check if hash appears in request
                    if event_hash in net_req.get('correlation_hashes', []):
                        correlated_requests.append({
                            'request': net_req,
                            'time_diff_ms': req_time - event_timestamp,
                            'hash_match': True
                        })
                    else:
                        # Even without hash match, temporal correlation is significant
                        correlated_requests.append({
                            'request': net_req,
                            'time_diff_ms': req_time - event_timestamp,
                            'hash_match': False
                        })
            
            if correlated_requests:
                correlations.append({
                    'browser_event': fp_event,
                    'network_requests': correlated_requests,
                    'correlation_strength': len([r for r in correlated_requests if r['hash_match']])
                })
        
        return correlations
    
    def _parse_timestamp_to_ms(self, timestamp_str: str) -> int:
        """Parse HAR timestamp to milliseconds"""
        try:
            # HAR timestamps are in ISO format
            dt = datetime.fromisoformat(timestamp_str.replace('Z', '+00:00'))
            return int(dt.timestamp() * 1000)
        except:
            return 0

    def _analyze_post_body_for_video_titles(self, post_data: str) -> List[str]:
        """
        Analyze JSON/XML POST bodies for video titles
        Enhanced method to detect video titles in structured data payloads
        """
        detected_titles = []
        
        if not post_data or len(post_data.strip()) == 0:
            return detected_titles
        
        # Method 1: JSON Analysis
        json_titles = self._extract_titles_from_json(post_data)
        detected_titles.extend(json_titles)
        
        # Method 2: XML Analysis
        xml_titles = self._extract_titles_from_xml(post_data)
        detected_titles.extend(xml_titles)
        
        # Method 3: URL-encoded form data analysis
        form_titles = self._extract_titles_from_form_data(post_data)
        detected_titles.extend(form_titles)
        
        # Method 4: Base64 encoded JSON/XML
        base64_titles = self._extract_titles_from_base64_payload(post_data)
        detected_titles.extend(base64_titles)

        # Method 5: GraphQL variables parsing (JSON or form-encoded)
        graphql_titles = self._extract_titles_from_graphql(post_data)
        detected_titles.extend(graphql_titles)
        
        return detected_titles
    
    def _extract_titles_from_json(self, post_data: str) -> List[str]:
        """Extract video titles from JSON payloads"""
        detected_titles = []
        
        try:
            # Try to parse as JSON
            json_data = json.loads(post_data)
            detected_titles.extend(self._search_json_for_titles(json_data))
        except json.JSONDecodeError:
            # Try to find JSON-like structures in the text
            json_patterns = [
                r'\{[^{}]*"title"[^{}]*\}',  # Simple title objects
                r'\{[^{}]*"video"[^{}]*\}',  # Video objects
                r'\{[^{}]*"content"[^{}]*\}',  # Content objects
                r'\{[^{}]*"media"[^{}]*\}',  # Media objects
            ]
            
            for pattern in json_patterns:
                matches = re.findall(pattern, post_data, re.IGNORECASE)
                for match in matches:
                    try:
                        partial_json = json.loads(match)
                        detected_titles.extend(self._search_json_for_titles(partial_json))
                    except:
                        continue
        except Exception as e:
            # Silently continue if JSON parsing fails
            pass
        
        return detected_titles
    
    def _search_json_for_titles(self, json_obj: Any, path: str = "") -> List[str]:
        """Recursively search JSON object for video titles"""
        detected_titles = []
        
        if isinstance(json_obj, dict):
            for key, value in json_obj.items():
                current_path = f"{path}.{key}" if path else key
                # Skip known ad-tech/telemetry contexts
                if self._path_is_adtech_or_telemetry(current_path):
                    continue
                
                # Check if this key suggests video content
                if self._is_video_related_key(key):
                    if isinstance(value, str) and self._looks_like_video_title(value):
                        detected_titles.append(f"json_{current_path}:{value}")
                    elif isinstance(value, dict):
                        detected_titles.extend(self._search_json_for_titles(value, current_path))
                
                # Recursively search nested objects
                if isinstance(value, (dict, list)):
                    detected_titles.extend(self._search_json_for_titles(value, current_path))
                    
        elif isinstance(json_obj, list):
            for i, item in enumerate(json_obj):
                current_path = f"{path}[{i}]"
                detected_titles.extend(self._search_json_for_titles(item, current_path))
        
        return detected_titles
    
    def _is_video_related_key(self, key: str) -> bool:
        """Conservative: only consider true title/video keys; avoid generic 'name'/'content'."""
        key_lower = (key or '').lower()
        # Exact or suffix matches for title-ish fields
        title_like = (
            key_lower == 'title' or
            key_lower.endswith('_title') or
            key_lower == 'video_title' or
            key_lower == 'pagetitle' or key_lower == 'page_title' or
            key_lower == 'headline'
        )
        # Video structural keys (used only when paired with a nearby title key via recursion)
        video_struct = any(token in key_lower for token in ['video', 'media', 'clip', 'episode', 'series'])
        return title_like or video_struct

    def _path_is_adtech_or_telemetry(self, path: str) -> bool:
        """Return True if a JSON path clearly belongs to ad-tech/telemetry/monitoring payloads."""
        p = (path or '').lower()
        bad_markers = [
            'imp[', 'openrtb', 'prebid', 'auction', 'pbadslot', 'adunit', 'dfp', 'gpid', 'schain', 'eids',
            'device.ua', 'ext.data', 'ortb2', 'ortb2imp', 'supply.', 'demand', 'eventname', '.events',
            '.sm[', '.params.name', 'pingdom', 'nr-data', 'newrelic', 'parsely', 'seedtag'
        ]
        return any(marker in p for marker in bad_markers)
    
    def _extract_titles_from_xml(self, post_data: str) -> List[str]:
        """Extract video titles from XML payloads"""
        detected_titles = []
        
        # XML patterns for video content
        xml_patterns = [
            r'<title[^>]*>([^<]+)</title>',
            r'<video[^>]*>.*?<title[^>]*>([^<]+)</title>',
            r'<media[^>]*>.*?<title[^>]*>([^<]+)</title>',
            r'<content[^>]*>.*?<title[^>]*>([^<]+)</title>',
            r'<name[^>]*>([^<]+)</name>',
            r'<description[^>]*>([^<]+)</description>',
            r'<video[^>]*title="([^"]+)"',
            r'<media[^>]*title="([^"]+)"',
            r'<content[^>]*title="([^"]+)"',
        ]
        
        for pattern in xml_patterns:
            matches = re.findall(pattern, post_data, re.IGNORECASE | re.DOTALL)
            for match in matches:
                decoded_match = urllib.parse.unquote(match)
                if self._looks_like_video_title(decoded_match):
                    detected_titles.append(f"xml_title:{decoded_match}")
        
        return detected_titles
    
    def _extract_titles_from_form_data(self, post_data: str) -> List[str]:
        """Extract video titles from form data with strict guards to avoid multipart blobs."""
        detected_titles = []
        
        def _looks_like_multipart_blob(text: str) -> bool:
            tl = (text or '')
            if any(marker in tl for marker in [
                'Content-Disposition:', 'Content-Type:', 'application/octet-stream',
                'filename="', '-----------------------------'
            ]):
                return True
            if len(tl) > 2000:
                return True
            ctrl = sum(1 for ch in tl if ord(ch) < 9 or (13 < ord(ch) < 32))
            if ctrl > 50:
                return True
            return False

        allowed_exact_params = {
            'title', 'video_title', 'content_title', 'media_title', 'headline', 'pagetitle', 'page_title'
        }

        try:
            # Prefer robust multipart parsing when markers are present
            if re.search(r'Content-Disposition:\s*form-data;', post_data, re.IGNORECASE):
                part_regex = re.compile(
                    r'Content-Disposition:\s*form-data;[^\n]*name="([^"]+)"[^\n]*\r?\n(?:Content-Type:[^\n]+\r?\n)?\r?\n([\s\S]*?)(?=\r?\n-+\w+|\Z)',
                    re.IGNORECASE
                )
                for name, body in part_regex.findall(post_data):
                    name_l = name.strip().lower()
                    if name_l not in allowed_exact_params:
                        continue
                    val = urllib.parse.unquote((body or '').strip())
                    if not val or _looks_like_multipart_blob(val):
                        continue
                    if self._looks_like_video_title(val):
                        detected_titles.append(f"form_{name_l}:{val}")
            else:
                # Fallback: URL-encoded form data
                form_data = urllib.parse.parse_qs(post_data)
            for param, values in form_data.items():
                    param_l = param.lower()
                    if param_l not in allowed_exact_params:
                        continue
                    for value in values:
                        decoded_value = urllib.parse.unquote(value)
                        if not decoded_value or _looks_like_multipart_blob(decoded_value):
                            continue
                        if self._looks_like_video_title(decoded_value):
                            detected_titles.append(f"form_{param_l}:{decoded_value}")
        except Exception:
            # If parsing fails, try regex approach but restrict to allowed keys only
            form_patterns = [
                r'([^=&]+)=([^&]+)',
                r'title=([^&]+)',
                r'video[_-]?title=([^&]+)',
                r'content[_-]?title=([^&]+)',
            ]
            for pattern in form_patterns:
                matches = re.findall(pattern, post_data, re.IGNORECASE)
                for match in matches:
                    if isinstance(match, tuple):
                        param, value = match
                        if param.lower() not in allowed_exact_params:
                            continue
                    else:
                        value = match
                    decoded_value = urllib.parse.unquote(value)
                    if not decoded_value or _looks_like_multipart_blob(decoded_value):
                        continue
                    if self._looks_like_video_title(decoded_value):
                        detected_titles.append(f"form_regex:{decoded_value}")
        
        return detected_titles
    
    def _extract_titles_from_base64_payload(self, post_data: str) -> List[str]:
        """Extract video titles from Base64 encoded payloads"""
        detected_titles = []
        
        # Find Base64 encoded strings
        base64_patterns = [
            r'[A-Za-z0-9+/]{20,}={0,2}',  # Standard Base64
            r'[A-Za-z0-9+/]{20,}',       # Base64 without padding
            r'[A-Za-z0-9\-_]{20,}={0,2}',  # Base64URL (dash/underscore)
            r'[A-Za-z0-9\-_]{20,}',       # Base64URL without padding
        ]
        
        for pattern in base64_patterns:
            matches = re.findall(pattern, post_data)
            for match in matches:
                try:
                    # Try to decode Base64 or Base64URL
                    decoded_text, method = self._try_decode_base64_any(match) if hasattr(self, '_try_decode_base64_any') else (self._try_decode_base64(match), 'base64')
                    if not decoded_text:
                        continue
                    dt = decoded_text.strip()
                    if dt.startswith('{') or dt.startswith('[') or dt.startswith('<'):
                        json_titles = self._extract_titles_from_json(decoded_text)
                        xml_titles = self._extract_titles_from_xml(decoded_text)
                        detected_titles.extend(json_titles)
                        detected_titles.extend(xml_titles)
                    else:
                        if self._looks_like_video_title(decoded_text):
                            # Tag with method to help obfuscation reporting
                            tag = 'base64url_decoded' if (method == 'base64url') else 'base64_decoded'
                            detected_titles.append(f"{tag}:{decoded_text}")
                        # Try to parse as JSON/XML after decoding (in case of lightly structured text)
                    json_titles = self._extract_titles_from_json(decoded_text)
                    xml_titles = self._extract_titles_from_xml(decoded_text)
                    detected_titles.extend(json_titles)
                    detected_titles.extend(xml_titles)
                    
                except Exception:
                    # Try with different padding
                    try:
                        decoded_text, method = self._try_decode_base64_any(match) if hasattr(self, '_try_decode_base64_any') else (self._try_decode_base64(match), 'base64')
                        dt = decoded_text.strip()
                        if not (dt.startswith('{') or dt.startswith('[') or dt.startswith('<')):
                            if self._looks_like_video_title(decoded_text):
                                tag = 'base64url_decoded' if (method == 'base64url') else 'base64_decoded'
                                detected_titles.append(f"{tag}:{decoded_text}")
                    except Exception:
                        continue
        
        return detected_titles
    
    def _decode_multi_layer_encoding(self, text: str) -> List[str]:
        """
        Handle multiple layers of encoding (Base64, URL, compression, etc.)
        Enhanced method to decode complex encoding scenarios
        """
        decoded_versions = []
        
        # Method 1: Base64 -> URL decode
        try:
            base64_decoded = base64.b64decode(text + '==').decode('utf-8')
            url_decoded = urllib.parse.unquote(base64_decoded)
            if self._looks_like_video_title(url_decoded):
                decoded_versions.append(f"base64_url:{url_decoded}")
        except:
            pass
        
        # Method 2: URL decode -> Base64
        try:
            url_decoded = urllib.parse.unquote(text)
            base64_decoded = base64.b64decode(url_decoded + '==').decode('utf-8')
            if self._looks_like_video_title(base64_decoded):
                decoded_versions.append(f"url_base64:{base64_decoded}")
        except:
            pass
        
        # Method 3: Double URL decode
        try:
            first_decode = urllib.parse.unquote(text)
            second_decode = urllib.parse.unquote(first_decode)
            if self._looks_like_video_title(second_decode):
                decoded_versions.append(f"double_url:{second_decode}")
        except:
            pass
        
        # Method 4: Base64 -> Gzip decompress
        try:
            import zlib
            base64_decoded = base64.b64decode(text + '==')
            decompressed = zlib.decompress(base64_decoded).decode('utf-8')
            if self._looks_like_video_title(decompressed):
                decoded_versions.append(f"base64_gzip:{decompressed}")
        except:
            pass
        
        # Method 5: Hex decode
        try:
            if all(c in '0123456789abcdefABCDEF' for c in text):
                hex_decoded = bytes.fromhex(text).decode('utf-8')
                if self._looks_like_video_title(hex_decoded):
                    decoded_versions.append(f"hex_decoded:{hex_decoded}")
        except:
            pass
        
        # Method 6: ROT13 decode (simple substitution)
        try:
            import codecs
            rot13_decoded = codecs.decode(text, 'rot13')
            if self._looks_like_video_title(rot13_decoded):
                decoded_versions.append(f"rot13:{rot13_decoded}")
        except:
            pass
        
        # Method 7: Reverse string
        reversed_text = text[::-1]
        if self._looks_like_video_title(reversed_text):
            decoded_versions.append(f"reversed:{reversed_text}")
        
        # Method 8: L33t speak decode
        l33t_replacements = {
            '4': 'a', '3': 'e', '1': 'i', '0': 'o', '5': 's', '7': 't'
        }
        l33t_decoded = text.lower()
        for encoded, decoded in l33t_replacements.items():
            l33t_decoded = l33t_decoded.replace(encoded, decoded)
        if self._looks_like_video_title(l33t_decoded):
            decoded_versions.append(f"l33t_decoded:{l33t_decoded}")
        
        return decoded_versions

    def _extract_titles_from_graphql(self, post_data: str) -> List[str]:
        """Extract video titles from GraphQL payloads (JSON or form-encoded variables)."""
        detected: List[str] = []
        if not post_data:
            return detected
        # Case A: JSON body with operationName/variables
        try:
            body = json.loads(post_data)
            if isinstance(body, dict) and ('operationName' in body or 'query' in body or 'variables' in body):
                vars_obj = body.get('variables')
                if isinstance(vars_obj, str):
                    # variables might be stringified JSON or base64/base64url
                    try:
                        vars_obj = json.loads(vars_obj)
                    except Exception:
                        dec, _m = (self._try_decode_base64_any(vars_obj) if hasattr(self, '_try_decode_base64_any') else (self._try_decode_base64(vars_obj), 'base64'))
                        if dec:
                            try:
                                vars_obj = json.loads(dec)
                            except Exception:
                                vars_obj = None
                if isinstance(vars_obj, (dict, list)):
                    detected.extend(self._search_graphql_for_titles(vars_obj))
        except Exception:
            pass
        # Case B: Form-encoded with variables=<json or base64>
        try:
            form = urllib.parse.parse_qs(post_data)
            var_vals = form.get('variables') or []
            for vv in var_vals:
                obj = None
                try:
                    obj = json.loads(vv)
                except Exception:
                    dec, _m = (self._try_decode_base64_any(vv) if hasattr(self, '_try_decode_base64_any') else (self._try_decode_base64(vv), 'base64'))
                    if dec:
                        try:
                            obj = json.loads(dec)
                        except Exception:
                            obj = None
                if isinstance(obj, (dict, list)):
                    detected.extend(self._search_graphql_for_titles(obj))
        except Exception:
            pass
        return detected

    def _search_graphql_for_titles(self, obj: Any, path: str = "") -> List[str]:
        """Recursively search GraphQL variables for title-like fields and return method-tagged entries."""
        results: List[str] = []
        if isinstance(obj, dict):
            for k, v in obj.items():
                current = f"{path}.{k}" if path else k
                if isinstance(v, str):
                    if self._is_video_related_key(k) and self._looks_like_video_title(v):
                        results.append(f"graphql_var:{current}:{v}")
                elif isinstance(v, (dict, list)):
                    results.extend(self._search_graphql_for_titles(v, current))
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                current = f"{path}[{idx}]"
                results.extend(self._search_graphql_for_titles(item, current))
        return results

def test_analyzer():
    """Test function for the network analyzer"""
    analyzer = VPPANetworkAnalyzer()
    
    # Test with a sample HAR file if available
    har_files = list(Path('runs').glob('*.har'))
    if har_files:
        latest_har = max(har_files, key=lambda p: p.stat().st_mtime)
        result = analyzer.analyze_har_file(str(latest_har))
        
        # Save test report
        report_path = f"runs/network_analysis_test_{int(datetime.now().timestamp())}.json"
        analyzer.save_analysis_report(result, report_path)
        return result
    else:
        print("No HAR files found for testing")
        return None

if __name__ == "__main__":
    test_analyzer()