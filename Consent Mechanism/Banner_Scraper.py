"""
Consent Banner Scraper

This scraper identifies consent banners, extracts their content, and scrapes privacy policies.

Usage: 
Single Mode: python Banner_Scraper.py --url <target_url> --output <results.json>
Batch Mode: python Banner_Scraper.py --batch <urls.txt> --output <results_folder/>
"""

import asyncio
import json
import re
import time
import logging
from typing import Dict, List, Optional, Any, TYPE_CHECKING, Union
from urllib.parse import urljoin, urlparse
from pathlib import Path
import sys
import argparse

# Playwright for browser automation
try:
    from playwright.async_api import async_playwright, Page, ElementHandle, Browser
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False
    if TYPE_CHECKING:
        from playwright.async_api import Page, Browser

# Configure logging
logging.basicConfig(level=logging.WARNING, format='%(asctime)s - %(levelname)s - %(message)s')

class SmartWaitHandler:
    
    def __init__(self):
        # Consent script patterns for detection
        self.consent_script_patterns = [
            'cookielaw.org', 'consent.cookiebot.com', 'sdk.privacy-center.org',
            'consent.trustarc.com', 'quantcast.mgr.consensu.org', 'ketch',
            'onetrust', 'didomi', 'usercentrics', 'sourcepoint', 'tarteaucitron',
            'iubenda', 'osano', 'klaro', 'truendo', 'evidon', 'quantcast'
        ]
        
        # Common consent banner selectors for stability detection
        self.banner_selectors = [
            '#onetrust-banner-sdk', '.cc-banner', '.cookie-consent', '.cookie-banner',
            '.tarteaucitron', '.iubenda', '.osano', '.wp-notification',
            '[id*="cookie"]', '[id*="consent"]', '[class*="cookie"]', '[class*="consent"]',
            '[class*="gdpr"]', '[class*="privacy"]', '[class*="cmp"]', '[class*="cm"]',
            '#ketch-consent-banner', '#ketch-banner', '[id*="ketch-consent"]',
            '[id*="ketch-banner"]', '[class*="ketch-consent"]', '[class*="ketch-banner"]'
        ]
    
    async def wait_for_consent_banner(self, page, max_wait: int = 30) -> bool:
        """
        Multi-strategy waiting approach from research
        Returns True if any strategy successfully detects banner loading
        """
        strategies = [
            self._wait_for_consent_scripts,
            self._wait_for_network_idle,
            self._wait_for_dom_stability,
            self._wait_for_banner_elements
        ]
        
        for strategy in strategies:
            try:
                if await strategy(page, max_wait):
                    return True
            except Exception as e:
                continue
        
        return False
    
    async def _wait_for_consent_scripts(self, page, max_wait: int) -> bool:
        """Wait for consent management scripts to load"""
        logging.debug("Waiting for consent scripts to load...")
        
        for attempt in range(max_wait):
            try:
                scripts = await page.query_selector_all('script[src]')
                for script in scripts:
                    src = await script.get_attribute('src') or ''
                    if any(pattern in src.lower() for pattern in self.consent_script_patterns):
                        logging.debug(f"Found consent script: {src}")
                        await asyncio.sleep(2)  # Allow script execution
                        return True
                
                # Also check for inline scripts with consent keywords
                inline_scripts = await page.query_selector_all('script:not([src])')
                for script in inline_scripts:
                    try:
                        content = await script.inner_text()
                        if any(keyword in content.lower() for keyword in 
                               ['cookie', 'consent', 'gdpr', 'privacy', 'ketch', 'onetrust']):
                            logging.debug("Found inline consent script")
                            await asyncio.sleep(2)
                            return True
                    except:
                        continue
                
                await asyncio.sleep(1)
                
            except Exception as e:
                logging.debug(f"Error checking scripts: {e}")
                await asyncio.sleep(1)
        
        return False
    
    async def _wait_for_network_idle(self, page, max_wait: int) -> bool:
        """Wait for network to become idle (no pending requests)"""
        logging.debug("Waiting for network idle...")
        
        try:
            # Wait for network to be idle for 2 seconds
            await page.wait_for_load_state('networkidle', timeout=max_wait * 1000)
            logging.debug("Network became idle")
            return True
        except Exception as e:
            logging.debug(f"Network idle timeout: {e}")
            return False
    
    async def _wait_for_dom_stability(self, page, max_wait: int) -> bool:
        """Wait for DOM to become stable (no more changes)"""
        logging.debug("Waiting for DOM stability...")
        
        try:
            # Wait for DOM content to be loaded
            await page.wait_for_load_state('domcontentloaded', timeout=max_wait * 1000)
            
            # Additional wait for any dynamic content
            await asyncio.sleep(3)
            
            logging.debug("DOM became stable")
            return True
        except Exception as e:
            logging.debug(f"DOM stability timeout: {e}")
            return False
    
    async def _wait_for_banner_elements(self, page, max_wait: int) -> bool:
        """Wait for specific banner elements to appear"""
        logging.debug("Waiting for banner elements...")
        
        for attempt in range(max_wait):
            try:
                for selector in self.banner_selectors:
                    elements = await page.query_selector_all(selector)
                    if elements:
                        visible_elements = []
                        for element in elements:
                            if await element.is_visible():
                                visible_elements.append(element)
                        
                        if visible_elements:
                            logging.debug(f"Found visible banner element: {selector}")
                            return True
                
                await asyncio.sleep(1)
                
            except Exception as e:
                logging.debug(f"Error checking banner elements: {e}")
                await asyncio.sleep(1)
        
        return False
    
    async def wait_for_specific_banner(self, page, selectors: List[str], max_wait: int = 15) -> bool:
        """Wait for specific banner selectors to appear"""
        logging.debug(f"Waiting for specific banner selectors: {selectors}")
        
        for attempt in range(max_wait):
            try:
                for selector in selectors:
                    element = await page.query_selector(selector)
                    if element and await element.is_visible():
                        logging.debug(f"Found specific banner: {selector}")
                        return True
                
                await asyncio.sleep(1)
                
            except Exception as e:
                logging.debug(f"Error checking specific banner: {e}")
                await asyncio.sleep(1)
        
        return False
    
    async def wait_for_consent_scripts_in_frame(self, frame, max_wait: int = 10) -> bool:
        """Wait for consent scripts to load in iframe context"""
        logging.debug("Waiting for consent scripts in iframe...")
        
        for attempt in range(max_wait):
            try:
                scripts = await frame.query_selector_all('script[src]')
                for script in scripts:
                    src = await script.get_attribute('src') or ''
                    if any(pattern in src.lower() for pattern in 
                           ['sourcepoint', 'sp_message', 'consent', 'cookie']):
                        logging.debug(f"Found consent script in iframe: {src}")
                        await asyncio.sleep(2)
                        return True
                
                await asyncio.sleep(1)
                
            except Exception as e:
                logging.debug(f"Error checking iframe scripts: {e}")
                await asyncio.sleep(1)
        
        return False

class ConsentOMaticRuleLoader:
    """Loads and manages Consent-O-Matic rules from local directory"""
    
    def __init__(self, rules_dir: str = "rules"):
        self.rules_dir = Path(rules_dir)
        self.rules = {}
        if not self.rules_dir.exists():
            self.rules_dir.mkdir(exist_ok=True)
            logging.warning(f"Created rules directory: {self.rules_dir}")

    def load_rules(self, max_rules: int = None) -> Dict[str, Any]:
        """Enhanced rule loading for full Consent-O-Matic compatibility"""
        self.rules = {}
        
        if not self.rules_dir.exists():
            logging.warning(f"Rules directory not found: {self.rules_dir}")
            return self.rules
        
        rule_files = list(self.rules_dir.glob("*.json"))
        
        if max_rules:
            rule_files = rule_files[:max_rules]
        
        for rule_file in rule_files:
            try:
                with open(rule_file, 'r', encoding='utf-8') as f:
                    rule_data = json.load(f)
                
                # Handle Consent-O-Matic schema format
                if isinstance(rule_data, dict):
                    # Skip schema definition
                    for key, value in rule_data.items():
                        if key == '$schema':
                            continue
                        
                        # Validate rule structure
                        if self._is_valid_cmp_rule(value):
                            # Handle name conflicts
                            final_name = self._get_unique_rule_name(key, rule_file.stem)
                            self.rules[final_name] = value
                            logging.debug(f"Loaded CMP rule: {final_name}")
                    else:
                            logging.debug(f"Invalid rule structure in {rule_file}: {key}")
                
            except Exception as e:
                logging.error(f"Error loading rule file {rule_file}: {e}")
        
        logging.debug(f"Loaded {len(self.rules)} consent rules from {len(rule_files)} files")
        
        # Log some statistics
        self._log_rule_statistics()
        
        return self.rules
    
    def _is_valid_cmp_rule(self, rule: Dict) -> bool:
        """Validate Consent-O-Matic rule structure"""
        if not isinstance(rule, dict):
            return False
        
        # Must have detectors and methods
        if 'detectors' not in rule or 'methods' not in rule:
            return False
        
        detectors = rule['detectors']
        methods = rule['methods']
        
        # Validate detectors structure
        if not isinstance(detectors, list) or len(detectors) == 0:
            return False
        
        # Validate methods structure
        if not isinstance(methods, list) or len(methods) == 0:
            return False
        
        # Check if at least one detector has required fields
        for detector in detectors:
            if isinstance(detector, dict) and 'presentMatcher' in detector:
                return True
        
        return False
    
    def _get_unique_rule_name(self, rule_name: str, file_stem: str) -> str:
        """Generate unique rule name to handle conflicts"""
        if rule_name not in self.rules:
            return rule_name
        
        # Try with file prefix
        prefixed_name = f"{file_stem}_{rule_name}"
        if prefixed_name not in self.rules:
            return prefixed_name
        
        # Add counter if still conflicts
        counter = 1
        while f"{prefixed_name}_{counter}" in self.rules:
            counter += 1
        
        return f"{prefixed_name}_{counter}"
    
    def _log_rule_statistics(self):
        """Log statistics about loaded rules"""
        if not self.rules:
            return
        
        # Count rules by CMP type
        cmp_types = {}
        total_detectors = 0
        total_methods = 0
        
        for rule_name, rule_data in self.rules.items():
            cmp_type = rule_name.split('_')[0].lower()
            cmp_types[cmp_type] = cmp_types.get(cmp_type, 0) + 1
            
            total_detectors += len(rule_data.get('detectors', []))
            total_methods += len(rule_data.get('methods', []))
        
        logging.debug(f"Rule statistics: {len(self.rules)} rules, {total_detectors} detectors, {total_methods} methods")
        logging.debug(f"CMP types: {', '.join(f'{k}({v})' for k, v in sorted(cmp_types.items()))}")
    
    def get_rules(self) -> Dict[str, Any]:
        """Get the loaded rules"""
        return self.rules

class HybridConsentDetector:
    """
    Hybrid detection system combining the proven methods from Single_consent_scraper.py
    with improved structure and error handling
    """
    
    def __init__(self, rule_loader: ConsentOMaticRuleLoader, config: Dict = None):
        self.rule_loader = rule_loader
        self.rules = rule_loader.get_rules()
        self.wait_handler = SmartWaitHandler()
        self.config = config or {}
        
        # Known banner selectors from successful detection patterns
        self.known_selectors = [
            '#onetrust-banner-sdk', '.cc-banner', '.cookie-consent', '.cookie-banner',
            '.tarteaucitron', '.iubenda', '.osano', '.wp-notification',
            '[id*="cookie"]', '[id*="consent"]', '[class*="cookie"]', '[class*="consent"]',
            '[class*="gdpr"]', '[class*="privacy"]', '[class*="cmp"]', '[class*="cm"]',
        ]
    
    def calculate_detection_confidence(self, detection_data: Dict) -> float:
        """
        Calculate sophisticated detection confidence based on multiple factors
        Returns a score between 0.0 and 1.0
        """
        score = 0.0
        
        # Method-specific base scores (40% of total)
        detection_method = detection_data.get('detection_method', '')
        if detection_method == 'ketch_specific':
            score += 0.4  # Highest confidence - proven method
        elif detection_method == 'iframe_detection':
            score += 0.35  # High confidence - specific iframe detection
        elif detection_method == 'rule_based':
            score += 0.3   # Medium-high confidence - structured rules
        elif detection_method == 'heuristic':
            score += 0.2   # Lower confidence - pattern matching
        
        # Content quality validation (30% of total)
        banner_text = detection_data.get('banner_text', '')
        if banner_text:
            text_length = len(banner_text.strip())
            if text_length > 500:
                score += 0.3  # Excellent content
            elif text_length > 200:
                score += 0.2  # Good content
            elif text_length > 100:
                score += 0.1  # Adequate content
            elif text_length > 50:
                score += 0.05 # Minimal content
        
        # Privacy links validation (20% of total)
        privacy_links = detection_data.get('privacy_links', [])
        if privacy_links:
            # Score based on number and quality of privacy links
            link_score = min(len(privacy_links) * 0.05, 0.2)
            score += link_score
            
            # Bonus for high-quality privacy links
            quality_links = sum(1 for link in privacy_links 
                              if any(keyword in link.get('text', '').lower() 
                                    for keyword in ['privacy', 'cookie', 'policy', 'terms']))
            if quality_links > 0:
                score += min(quality_links * 0.02, 0.1)
        
        # Platform-specific bonuses (10% of total)
        platform = detection_data.get('platform', '').lower()
        if any(known_platform in platform for known_platform in 
               ['ketch', 'onetrust', 'cookiebot', 'usercentrics', 'didomi']):
            score += 0.1  # Known reliable CMP
        
        # Validation checks
        if detection_data.get('banner_html') and len(detection_data['banner_html']) < 100:
            score -= 0.1  # Penalty for very short HTML
        
        # Ensure score is within bounds
        return max(0.0, min(score, 1.0))
    
    def get_confidence_category(self, score: float) -> str:
        """Convert numerical score to categorical confidence"""
        if score >= 0.8:
            return 'high'
        elif score >= 0.5:
            return 'medium'
        elif score >= 0.3:
            return 'low'
        else:
            return 'very_low'
    
    def _create_standardized_output(self, detection_method: Optional[str] = None, banner_text: str = "", 
                                  privacy_links: List[Dict] = None, confidence_score: float = 0.0,
                                  extra_data: Dict = None) -> Dict[str, Any]:
        """Create standardized output structure for all detection methods"""
        if privacy_links is None:
            privacy_links = []
        if extra_data is None:
            extra_data = {}
        
        return {
            'banner_text': banner_text,
            'privacy_links': privacy_links,
            'confidence_score': confidence_score,
            'confidence': self.get_confidence_category(confidence_score),
            **extra_data  # Include any additional data specific to the detection method
        }
    
    async def detect_consent_banner(self, page) -> Optional[Dict[str, Any]]:
        """
        Main detection method with intelligent waiting strategy
        Uses smart waiting to optimize banner detection timing
        """
        try:            
            # Use intelligent waiting strategy to optimize timing (if enabled)
            if hasattr(self, 'config') and self.config.get('smart_waiting', True):
                max_wait = self.config.get('max_wait_time', 25)
                banner_ready = await self.wait_handler.wait_for_consent_banner(page, max_wait=max_wait)
                if banner_ready:
                    logging.debug("Smart waiting detected banner loading, proceeding with detection...")
                else:
                    logging.debug("Smart waiting didn't detect banner, proceeding with detection anyway...")
            else:
                logging.debug("Smart waiting disabled, using traditional detection...")
            
            # Step 1: Check for iframes that might contain consent banners (Sourcepoint, etc.)
            iframe_result = await self._detect_iframe_consent_banner(page)
            if iframe_result:
                logging.debug("Successfully detected banner in iframe")
                return iframe_result
            
            # Step 2: Ketch-specific detection with smart waiting
            ketch_result = await self._detect_ketch_banner_carefully(page)
            if ketch_result:
                logging.debug("Successfully detected Ketch banner")
                return ketch_result
            
            # Step 3: Try rule-based detection
            rule_result = await self._detect_with_rules(page)
            if rule_result:
                logging.debug("Successfully detected banner using rules")
                return rule_result
            
            # Step 4: Enhanced heuristic detection
            heuristic_result = await self._enhanced_heuristic_detection(page)
            if heuristic_result:
                logging.debug("Successfully detected banner using heuristics")
                return heuristic_result
            
            logging.debug("No consent banner detected by any method")
            return None
            
        except Exception as e:
            logging.error(f"Error in consent banner detection: {e}")
            return None
    
    async def _detect_iframe_consent_banner(self, page) -> Optional[Dict[str, Any]]:
        """Detect consent banners inside iframes (for Sourcepoint, etc.)"""
        try:
            logging.debug("Checking for iframes with consent banners...")
            iframes = await page.query_selector_all('iframe')
            
            for iframe in iframes:
                try:
                    if await iframe.is_visible():
                        src = await iframe.get_attribute('src') or ''
                        title = await iframe.get_attribute('title') or ''
                        id_attr = await iframe.get_attribute('id') or ''
                        
                        # Check if it's likely a consent banner iframe
                        if self._is_consent_iframe(src, title, id_attr):
                            logging.debug(f"Found potential consent iframe: {src}")
                            
                            # Use smart waiting for iframe content
                            frame = await iframe.content_frame()
                            if frame:
                                # Wait for iframe content with intelligent strategy
                                try:
                                    # Wait for iframe to load with smart timing
                                    await frame.wait_for_load_state('domcontentloaded', timeout=15000)
                                    
                                    # Use smart waiting for banner elements inside iframe
                                    sourcepoint_selectors = [
                                        '#notice.message.type-bottom',
                                        '#notice.message.type-modal',
                                        '#notice',
                                        '.message-container',
                                        '.message-component'
                                    ]
                                    
                                    # Wait for consent scripts in iframe first
                                    scripts_ready = await self.wait_handler.wait_for_consent_scripts_in_frame(frame, max_wait=8)
                                    if scripts_ready:
                                        logging.debug("Consent scripts detected in iframe")
                                    
                                    # Wait for banner elements to appear in iframe
                                    banner_ready = await self.wait_handler.wait_for_specific_banner(frame, sourcepoint_selectors, max_wait=10)
                                    if banner_ready:
                                        logging.debug("Banner elements detected in iframe")
                                    else:
                                        # Fallback: additional wait
                                        await page.wait_for_timeout(3000)
                                    
                                    # Look for consent banner inside iframe
                                    banner_element = await self._find_banner_in_frame(frame)
                                    if banner_element:
                                        banner_text = await banner_element.inner_text()
                                        banner_html = await banner_element.inner_html()
                                        
                                        # Extract privacy links from banner
                                        privacy_links = await self._extract_privacy_links_from_element(banner_element)
                                        
                                        # Calculate confidence score
                                        confidence_score = self.calculate_detection_confidence({
                                            'detection_method': 'iframe_detection',
                                            'banner_text': banner_text,
                                            'privacy_links': privacy_links
                                        })
                                        
                                        # Create standardized output
                                        return self._create_standardized_output(
                                            # detection_method='iframe_detection',
                                            banner_text=banner_text,
                                            privacy_links=privacy_links,
                                            confidence_score=confidence_score,
                                            extra_data={
                                                'platform': 'sourcepoint_iframe',
                                                'container': 'iframe_detected'
                                            }
                                        )
                                except Exception as e:
                                    logging.debug(f"Timeout waiting for iframe content: {e}")
                                    continue
                except Exception as e:
                    logging.debug(f"Error processing iframe: {e}")
                    continue
            
            return None
            
        except Exception as e:
            logging.debug(f"Error in iframe detection: {e}")
            return None
    
    async def _detect_ketch_banner_carefully(self, page) -> Optional[Dict[str, Any]]:
        """
        Enhanced Ketch detection with intelligent waiting strategy
        Based on proven method from Single_consent_scraper.py with smart waiting
        """
        try:
            logging.debug("Trying Ketch-specific detection with smart waiting...")
            
            # First check if Ketch scripts are present
            ketch_scripts = await page.query_selector_all('script[src*="ketch"]')
            if ketch_scripts:
                logging.debug(f"Found {len(ketch_scripts)} Ketch scripts on page")
            
            # Use intelligent waiting strategy instead of fixed 10-second wait
            ketch_selectors = [
                '#ketch-consent-banner', '#ketch-banner',
                '[id*="ketch-consent"]', '[id*="ketch-banner"]',
                '[class*="ketch-consent"]', '[class*="ketch-banner"]'
            ]
            
            # Try smart waiting for Ketch banner
            banner_ready = await self.wait_handler.wait_for_specific_banner(page, ketch_selectors, max_wait=20)
            if banner_ready:
                logging.debug("Ketch banner detected by smart waiting")
            else:
                logging.debug("Smart waiting didn't detect Ketch banner, continuing with detection...")
            
            # Fallback: Try to wait for specific Ketch banner element
            try:
                await page.wait_for_selector('#ketch-consent-banner', timeout=5000)
                logging.debug("Found ketch-consent-banner element")
            except:
                logging.debug("ketch-consent-banner element not found, continuing with selectors...")
            
            ketch_selectors = [
                '#ketch-consent-banner',  # Main Ketch banner container
                '#ketch-banner',  # Alternative Ketch banner container
                '[id*="ketch-consent"]',
                '[id*="ketch-banner"]',
                '[class*="ketch-consent"]',
                '[class*="ketch-banner"]'
            ]
            
            for selector in ketch_selectors:
                elements = await page.query_selector_all(selector)
                logging.debug(f"Found {len(elements)} elements with Ketch selector: {selector}")
                
                for element in elements:
                    if await element.is_visible():
                        text = await element.inner_text()
                        buttons = await element.query_selector_all('button')
                        
                        logging.debug(f"Ketch element text length: {len(text)}, buttons: {len(buttons)}")
                        
                        # EXACT validation from Single_consent_scraper.py (line 448):
                        if len(text.strip()) > 200 and len(buttons) > 0:
                            logging.debug(f"Found complete Ketch banner with selector: {selector}")
                            
                            # Extract banner HTML
                            banner_html = await element.inner_html()
                            
                            # Extract privacy links from the banner
                            privacy_links = await self._extract_privacy_links_from_element(element)
                            
                            # Calculate confidence score
                            confidence_score = self.calculate_detection_confidence({
                                'detection_method': 'ketch_specific',
                                'banner_text': text,
                                'privacy_links': privacy_links
                            })
                            
                            # Create standardized output
                            return self._create_standardized_output(
                                banner_text=text,
                                privacy_links=privacy_links,
                                confidence_score=confidence_score,
                                extra_data={
                                    'platform': 'ketch',
                                    'container': selector
                                }
                            )
            
            return None
            
        except Exception as e:
            logging.error(f"Error with Ketch detection: {e}")
            return None
    
    async def _detect_with_rules(self, page) -> Optional[Dict[str, Any]]:
        """Use Consent-O-Matic rules for detection"""
        try:
            logging.debug(f"Testing {len(self.rules)} rules for banner detection...")
            
            # Get current page URL to check for specific domains
            current_url = page.url.lower()
            is_dailymail_or_metro = any(domain in current_url for domain in ['dailymail', 'metro'])
            
            for cmp_name, cmp_rule in self.rules.items():
                if not isinstance(cmp_rule, dict):
                    continue
                
                logging.debug(f"Testing rule: {cmp_name}")
                result = await self._test_cmp_rule(page, cmp_name, cmp_rule)
                if result:
                    logging.debug(f"Rule {cmp_name} matched successfully")
                    
                    # For Daily Mail and Metro, enhance privacy link extraction
                    if is_dailymail_or_metro and result.get('platform') in ['dailymail', 'metro']:
                        logging.debug("Enhancing privacy link extraction for Daily Mail/Metro")
                        # Find the banner element for enhanced privacy link extraction
                        banner_element = await self._find_banner_element(page, result.get('matched_detector', {}))
                        if banner_element:
                            enhanced_privacy_links = await self._extract_dailymail_privacy_links(page, banner_element)
                            if enhanced_privacy_links:
                                result['privacy_links'] = enhanced_privacy_links
                                logging.debug(f"Enhanced privacy links found: {len(enhanced_privacy_links)}")
                    
                    return result
                else:
                    logging.debug(f"Rule {cmp_name} did not match")
            
            # Fallback: Try Daily Mail specific detection
            logging.debug("No rules matched, trying Daily Mail specific detection...")
            dailymail_result = await self._detect_dailymail_specific(page)
            if dailymail_result:
                logging.debug("Daily Mail specific detection succeeded")
                return dailymail_result
            
            return None
            
        except Exception as e:
            logging.debug(f"Error in rule-based detection: {e}")
            return None
    
    async def _detect_dailymail_specific(self, page) -> Optional[Dict[str, Any]]:
        """Daily Mail specific detection using the same method as Dup.py with enhanced privacy link handling"""
        try:
            # Use the exact selector that works in Dup.py
            selector = '.overlay_QGo9N.fullHeight_Of_IL'
            elements = await page.query_selector_all(selector)
            
            for element in elements:
                if await element.is_visible():
                    text = await element.inner_text()
                    if len(text.strip()) > 50:  # Must have substantial text
                        logging.debug(f"Found Daily Mail banner with selector: {selector}")
                        
                        # Extract banner HTML
                        banner_html = await element.inner_html()
                        
                        # Enhanced privacy link extraction for Daily Mail/Metro
                        privacy_links = await self._extract_dailymail_privacy_links(page, element)
                        
                        # Calculate confidence score
                        confidence_score = self.calculate_detection_confidence({
                            'detection_method': 'dailymail_specific',
                            'banner_text': text,
                            'privacy_links': privacy_links
                        })
                        
                        # Create standardized output (remove content_html)
                        return self._create_standardized_output(
                            # detection_method='dailymail_specific',
                            banner_text=text,
                            privacy_links=privacy_links,
                            confidence_score=confidence_score,
                            extra_data={
                                'platform': 'dailymail_specific',
                                'container': selector
                            }
                        )
            
            return None
            
        except Exception as e:
            logging.debug(f"Error in Daily Mail specific detection: {e}")
            return None
    
    async def _extract_dailymail_privacy_links(self, page, banner_element) -> List[Dict[str, str]]:
        """Extract privacy links from Daily Mail/Metro banners with JavaScript link handling"""
        privacy_links = []
        
        try:
            # Find all privacy-related links in the banner
            privacy_selectors = [
                'a[href*="javascript:void(0)"]',  # JavaScript privacy links
                'a[href*="privacy"]',             # Direct privacy links
                'a[href*="policy"]',              # Policy links
                'a[href*="terms"]'                # Terms links
            ]
            
            for selector in privacy_selectors:
                links = await banner_element.query_selector_all(selector)
                
                for link in links:
                    try:
                        link_text = await link.inner_text()
                        href = await link.get_attribute('href') or ''
                        
                        # Check if this is a privacy-related link
                        if self._is_privacy_related_link(link_text, href):
                            # For JavaScript links, we need to click them to get the actual URL
                            if href.startswith('javascript:'):
                                actual_url = await self._get_actual_url_from_javascript_link(page, link)
                                if actual_url:
                                    privacy_links.append({
                                        'text': link_text.strip(),
                                        'url': actual_url,
                                        'type': 'privacy_policy',
                                        'source': 'javascript_click'
                                    })
                            else:
                                # Regular link
                                privacy_links.append({
                                    'text': link_text.strip(),
                                    'url': href,
                                    'type': 'privacy_policy',
                                    'source': 'direct_link'
                                })
                    except Exception as e:
                        logging.debug(f"Error processing link: {e}")
                        continue
            
            # Prioritize and limit to top 3 links
            privacy_links = ConsentUtils.prioritize_privacy_links(privacy_links)
            
         
            final_links = []
            seen_types = set()
            
            for link in privacy_links:
                link_text_lower = link.get('text', '').lower()
                
                # Categorize the link type
                if 'privacy policy' in link_text_lower:
                    link_type = 'privacy_policy'
                elif 'privacy settings' in link_text_lower:
                    link_type = 'privacy_settings'
                elif 'terms' in link_text_lower:
                    link_type = 'terms'
                else:
                    link_type = 'other'
                
                # Only add if we haven't seen this type before
                if link_type not in seen_types:
                    final_links.append(link)
                    seen_types.add(link_type)
                
                # Limit to 3 links
                if len(final_links) >= 3:
                    break
            
            return final_links
            
        except Exception as e:
            logging.debug(f"Error extracting Daily Mail privacy links: {e}")
            return []
    
    async def _get_actual_url_from_javascript_link(self, page, link_element) -> Optional[str]:
        """Click a JavaScript link and get the actual URL that opens"""
        try:
            # Get the current page count and URL
            pages_before = len(page.context.pages)
            current_url_before = page.url
            
            # Try to get the onclick attribute to understand what the JavaScript does
            onclick = await link_element.get_attribute('onclick') or ''
            href = await link_element.get_attribute('href') or ''
            
            logging.debug(f"JavaScript link - onclick: {onclick}, href: {href}")
            
            # Click the link (this should open a new page or navigate)
            await link_element.click()
            
            # Wait a bit for any navigation or new page to open
            await asyncio.sleep(3)
            
            # Check if a new page was opened
            pages_after = len(page.context.pages)
            current_url_after = page.url
            
            if pages_after > pages_before:
                # Get the newly opened page
                new_page = page.context.pages[-1]
                actual_url = new_page.url
                
                # Close the new page
                await new_page.close()
                
                logging.debug(f"JavaScript link opened new page: {actual_url}")
                return actual_url
            elif current_url_after != current_url_before:
                # Page navigated to a different URL
                logging.debug(f"JavaScript link navigated to: {current_url_after}")
                return current_url_after
            else:
                # No navigation, try to extract URL from JavaScript
                # For Daily Mail/Metro, the JavaScript might contain the actual URL
                if 'privacy' in onclick.lower() or 'privacy' in href.lower():
                    # Try to extract URL from JavaScript
                    if 'dailymail.co.uk/privacy' in onclick or 'dailymail.co.uk/privacy' in href:
                        return 'https://www.dailymail.co.uk/privacy'
                    elif 'metro.co.uk/privacy' in onclick or 'metro.co.uk/privacy' in href:
                        return 'https://www.metro.co.uk/privacy'
                    elif 'dailymail.co.uk/terms' in onclick or 'dailymail.co.uk/terms' in href:
                        return 'https://www.dailymail.co.uk/terms'
                    elif 'metro.co.uk/terms' in onclick or 'metro.co.uk/terms' in href:
                        return 'https://www.metro.co.uk/terms'
                
                # For Daily Mail/Metro, we know the common privacy URLs
                current_domain = page.url.lower()
                if 'dailymail' in current_domain:
                    return 'https://www.dailymail.co.uk/privacy'
                elif 'metro' in current_domain:
                    return 'https://www.metro.co.uk/privacy'
                
                logging.debug(f"No navigation detected, using current URL: {current_url_after}")
                return current_url_after
                
        except Exception as e:
            logging.debug(f"Error getting actual URL from JavaScript link: {e}")
            return None
    
    async def _test_cmp_rule(self, page, cmp_name: str, cmp_rule: Dict) -> Optional[Dict]:
        """Test a specific CMP rule"""
        try:
            detectors = cmp_rule.get('detectors', [])
            if not isinstance(detectors, list):
                return None
            
            for detector in detectors:
                if not isinstance(detector, dict):
                    continue
                
                # Test if this detector matches
                if await self._test_detector(page, detector):
                    # Extract banner text
                    banner_text = await self._extract_banner_text(page, detector)
                    
                    # Validate content
                    if not banner_text or len(banner_text.strip()) < 20:
                        continue
                    
                    # Additional validation for consent keywords
                    text_lower = banner_text.lower()
                    consent_indicators = ['cookie', 'consent', 'privacy', 'gdpr', 'tracking', 'accept', 'reject']
                    if not any(indicator in text_lower for indicator in consent_indicators):
                        continue
                    
                    # Find the banner element for privacy link extraction
                    banner_element = await self._find_banner_element(page, detector)
                    privacy_links = []
                    if banner_element:
                        privacy_links = await self._extract_privacy_links_from_element(banner_element)
                    
                    # Enhanced confidence calculation for known CMPs
                    confidence_category = self._calculate_rule_confidence(cmp_name, banner_text, privacy_links)
                    
                    # Calculate confidence score
                    confidence_score = self.calculate_detection_confidence({
                        'detection_method': 'rule_based',
                        'banner_text': banner_text,
                        'privacy_links': privacy_links
                    })
                    
                    # Create standardized output (remove CMP-specific fields)
                    return self._create_standardized_output(
                        # detection_method='rule_based',
                        banner_text=banner_text,
                        privacy_links=privacy_links,
                        confidence_score=confidence_score,
                        extra_data={
                            'platform': cmp_name,
                            'container': 'rule_based'
                        }
                    )
            
            return None
            
        except Exception as e:
            logging.debug(f"Error testing CMP rule {cmp_name}: {e}")
            return None
    
    async def _enhanced_heuristic_detection(self, page) -> Optional[Dict[str, Any]]:
        """Enhanced heuristic detection as final fallback"""
        try:
            logging.debug("Trying enhanced heuristic detection...")
            
            # Try specific known selectors first
            for selector in self.known_selectors:
                elements = await page.query_selector_all(selector)
                for element in elements:
                    if await element.is_visible():
                        text = await element.inner_text()
                        if len(text.strip()) > 50 and self._is_likely_consent_banner(text):
                            privacy_links = await self._extract_privacy_links_from_element(element)
                            
                            # Calculate confidence score
                            confidence_score = self.calculate_detection_confidence({
                                'detection_method': 'heuristic',
                                'banner_text': text,
                                'privacy_links': privacy_links
                            })
                            
                            # Create standardized output
                            return self._create_standardized_output(
                                # detection_method='heuristic',
                                banner_text=text,
                                privacy_links=privacy_links,
                                confidence_score=confidence_score,
                                extra_data={
                                    'platform': 'heuristic_detection',
                                    'container': selector
                                }
                            )
            
            return None
            
        except Exception as e:
            logging.debug(f"Error in heuristic detection: {e}")
            return None
    
    # Helper methods
    def _is_consent_iframe(self, src: str, title: str, id_attr: str) -> bool:
        """Check if an iframe is likely to contain a consent banner"""
        src_lower = src.lower()
        title_lower = title.lower()
        id_lower = id_attr.lower()
        
        consent_keywords = [
            'consent', 'cookie', 'privacy', 'gdpr', 'sourcepoint', 'tcf', 'cmp',
            'sp_message', 'message', 'banner', 'notice'
        ]
        
        for keyword in consent_keywords:
            if keyword in src_lower or keyword in title_lower or keyword in id_lower:
                return True
        
        return False
    
    async def _find_banner_in_frame(self, frame) -> Optional[Any]:
        """Find consent banner inside an iframe"""
        try:
            # Try Sourcepoint-specific selectors first
            sourcepoint_selectors = [
                '#notice.message.type-bottom',
                '#notice.message.type-modal',
                '#notice',
                '.message-container',
                '.message-component'
            ]
            
            for selector in sourcepoint_selectors:
                elements = await frame.query_selector_all(selector)
                for element in elements:
                    if await element.is_visible():
                        text = await element.inner_text()
                        buttons = await element.query_selector_all('button')
                        
                        if len(text.strip()) > 100 and len(buttons) >= 1:
                            return element
            
            return None
            
        except Exception as e:
            logging.debug(f"Error searching iframe: {e}")
            return None
    
    def _is_likely_consent_banner(self, text: str) -> bool:
        """Check if text content suggests this is a consent banner"""
        text_lower = text.lower()
        
        # Must have consent-related keywords
        consent_keywords = ['cookie', 'consent', 'gdpr', 'privacy', 'tracking', 'preferences']
        has_consent_keywords = any(keyword in text_lower for keyword in consent_keywords)
        
        if not has_consent_keywords:
            return False
        
        # Must have action buttons
        button_keywords = ['accept', 'reject', 'allow', 'deny', 'manage', 'customize']
        has_buttons = any(keyword in text_lower for keyword in button_keywords)
        
        # Must not be navigation
        nav_keywords = ['navigation', 'menu', 'search', 'login', 'sign in', 'support', 'subscribe']
        is_navigation = any(keyword in text_lower for keyword in nav_keywords)
        
        return has_buttons and not is_navigation
    
    async def _extract_privacy_links_from_element(self, element) -> List[Dict[str, str]]:
        """Extract privacy-related links from a banner element with enhanced filtering"""
        privacy_links = []
        
        try:
            # Find all links within the banner element
            link_elements = await element.query_selector_all('a[href]')
            
            for link in link_elements:
                href = await link.get_attribute('href') or ''
                link_text = await link.inner_text()
                
                # Skip non-functional URLs
                if ConsentUtils.is_non_functional_url(href):
                    continue
                
                if ConsentUtils.is_privacy_related_link(link_text, href):
                    privacy_links.append({
                        'text': link_text.strip(),
                        'url': href,
                        'type': 'privacy_policy'
                    })
            
            # Prioritize and limit to top 3 links based on text content
            privacy_links = self._prioritize_privacy_links(privacy_links)
        
        except Exception as e:
            logging.debug(f"Error extracting privacy links: {e}")
        
        return privacy_links
    
    def _is_non_functional_url(self, href: str) -> bool:
        """Check if URL is non-functional (JavaScript, void, etc.)"""
        if not href:
            return True
        
        href_lower = href.lower().strip()
        
        # JavaScript URLs
        if href_lower.startswith('javascript:'):
            return True
        
        # Void URLs
        if href_lower in ['javascript:void(0)', 'javascript:void(0);', '#', 'void(0)']:
            return True
        
        # Empty or very short URLs
        if len(href_lower) < 3:
            return True
        
        # Data URLs (usually not privacy policies)
        if href_lower.startswith('data:'):
            return True
        
        # Mailto links
        if href_lower.startswith('mailto:'):
            return True
        
        # Tel links
        if href_lower.startswith('tel:'):
            return True
        
        return False
    

    
    # Simplified implementations of required helper methods
    async def _test_detector(self, page, detector: Dict) -> bool:
        """Simplified detector testing"""
        try:
            # Test presentMatcher
            present_matchers = detector.get('presentMatcher', [])
            if not present_matchers:
                return False
            
            if not isinstance(present_matchers, list):
                present_matchers = [present_matchers]
            
            # Check if any presentMatcher matches
            for matcher in present_matchers:
                if await self._test_matcher(page, matcher):
                    break
            else:
                return False
            
            # Test showingMatcher if specified
            showing_matchers = detector.get('showingMatcher', [])
            if not showing_matchers:
                return True

            if not isinstance(showing_matchers, list):
                showing_matchers = [showing_matchers]
            
            # Check if any showingMatcher matches
            for matcher in showing_matchers:
                if await self._test_matcher(page, matcher):
                    return True
            
            return False
            
        except Exception as e:
            logging.debug(f"Error testing detector: {e}")
            return False
    
    async def _test_matcher(self, page, matcher: Dict) -> bool:
        """Enhanced matcher testing supporting all Consent-O-Matic features"""
        try:
            matcher_type = matcher.get('type', 'css')
            target = matcher.get('target', {})
            
            if matcher_type == 'css':
                return await self._test_css_matcher_full(page, target)
            elif matcher_type == 'checkbox':
                return await self._test_checkbox_matcher(page, target)
            elif matcher_type == 'list':
                # Handle list of matchers (OR logic)
                matchers = target.get('matchers', [])
                for sub_matcher in matchers:
                    if await self._test_matcher(page, sub_matcher):
                        return True
                return False
            
            return False
        except Exception as e:
            logging.debug(f"Error testing matcher: {e}")
            return False
    
    async def _test_css_matcher_full(self, page, target: Dict) -> bool:
        """Simplified CSS matcher testing"""
        try:
            selector = target.get('selector', '')
            if not selector:
                return False
            
            # Handle parent selector
            parent_config = target.get('parent')
            if parent_config:
                return await self._test_css_matcher_with_parent(page, target, parent_config)
            
            # Find elements
            elements = await page.query_selector_all(selector)
            if not elements:
                return False
            
            # Check each element against filters
            for element in elements:
                if await self._apply_element_filters(element, target):
                    return True
            
            return False
            
        except Exception as e:
            logging.debug(f"Error testing CSS matcher: {e}")
            return False
    
    async def _test_checkbox_matcher(self, page, target: Dict) -> bool:
        """Test checkbox matcher"""
        try:
            selector = target.get('selector', '')
            if not selector:
                return False

            element = await page.query_selector(selector)
            if not element:
                return False
            
            return await element.is_checked()
            
        except Exception as e:
            logging.debug(f"Error testing checkbox matcher: {e}")
            return False
    
    async def _test_css_matcher_with_parent(self, page, target: Dict, parent_config: Dict) -> bool:
        """Test CSS matcher with parent selector support"""
        try:
            parent_selector = parent_config.get('selector', '')
            if not parent_selector:
                return False
            
            # Find parent elements
            parent_elements = await page.query_selector_all(parent_selector)
            if not parent_elements:
                return False
            
            target_selector = target.get('selector', '')
            if not target_selector:
                return False
            
            for parent_element in parent_elements:
                # Apply parent filters
                if not await self._apply_element_filters(parent_element, parent_config):
                    continue
                
                # Find target elements within this parent
                target_elements = await parent_element.query_selector_all(target_selector)
                
                for target_element in target_elements:
                    # Apply target filters
                    if await self._apply_element_filters(target_element, target):
                        return True
            
            return False
            
        except Exception as e:
            logging.debug(f"Error testing CSS matcher with parent: {e}")
            return False
    
    async def _apply_element_filters(self, element, config: Dict) -> bool:
        """Apply all filters to an element (displayFilter, textFilter, etc.)"""
        try:
            # Check display filter
            if config.get('displayFilter', False):
                if not await element.is_visible():
                    return False
            
            # Check text filter
            text_filter = config.get('textFilter')
            if text_filter:
                element_text = await element.inner_text()
                if isinstance(text_filter, list):
                    if not any(text in element_text for text in text_filter):
                        return False
                elif isinstance(text_filter, str):
                    if text_filter not in element_text:
                        return False
            
            # Check attribute filter
            attr_filter = config.get('attributeFilter')
            if attr_filter:
                attr_name = attr_filter.get('name', '')
                attr_value = attr_filter.get('value', '')
                element_attr = await element.get_attribute(attr_name) or ''
                if attr_value not in element_attr:
                    return False
            
            # Check child filter
            child_filter = config.get('childFilter')
            if child_filter:
                child_target = child_filter.get('target', {})
                child_selector = child_target.get('selector', '')
                if child_selector:
                    child_elements = await element.query_selector_all(child_selector)
                    
                    # Apply filters to child elements
                    valid_children = []
                    for child in child_elements:
                        if await self._apply_element_filters(child, child_target):
                            valid_children.append(child)
                    
                    has_valid_children = len(valid_children) > 0
                    
                    # Check if we should negate the child filter
                    if config.get('childFilterNegate', False):
                        if has_valid_children:
                            return False  # Skip if children found but we want none
                    else:
                        if not has_valid_children:
                            return False  # Skip if no children found but we want some
            
            return True
            
        except Exception as e:
            logging.debug(f"Error applying element filters: {e}")
            return False
    
    async def _extract_banner_text(self, page, detector: Dict) -> str:
        """Extract banner text"""
        try:
            present_matchers = detector.get('presentMatcher', [])
            for matcher in present_matchers:
                if matcher.get('type') == 'css':
                    target = matcher.get('target', {})
                    selector = target.get('selector', '')
                    if selector:
                        element = await page.query_selector(selector)
                        if element:
                            return await element.inner_text()
            return ""
        except:
            return ""
    
    async def _find_banner_element(self, page, detector: Dict):
        """Find the banner element"""
        try:
            present_matchers = detector.get('presentMatcher', [])
            for matcher in present_matchers:
                if matcher.get('type') == 'css':
                    target = matcher.get('target', {})
                    selector = target.get('selector', '')
                    if selector:
                        element = await page.query_selector(selector)
                        if element and await element.is_visible():
                            return element
            
            # Fallback: Check for Daily Mail specific selector if no banner found
            current_url = page.url.lower()
            if any(domain in current_url for domain in ['dailymail', 'metro']):
                dailymail_selector = '.overlay_QGo9N.fullHeight_Of_IL'
                element = await page.query_selector(dailymail_selector)
                if element and await element.is_visible():
                    return element
            
            return None
        except:
            return None
    
    async def execute_cmp_method(self, page, cmp_rule: Dict, method_name: str) -> bool:
        """Execute CMP method from Consent-O-Matic rules"""
        try:
            methods = cmp_rule.get('methods', [])
            for method in methods:
                if method.get('name') == method_name:
                    logging.debug(f"Executing CMP method: {method_name}")
                    await self._execute_action(page, method.get('action', {}))
                    return True
            return False
        except Exception as e:
            logging.error(f"Error executing CMP method {method_name}: {e}")
            return False
    
    async def _execute_action(self, page, action: Dict):
        """Execute Consent-O-Matic action"""
        try:
            action_type = action.get('type')
            
            if action_type == 'click':
                await self._execute_click_action(page, action)
            elif action_type == 'list':
                actions = action.get('actions', [])
                for sub_action in actions:
                    await self._execute_action(page, sub_action)
                    await asyncio.sleep(0.5)
            elif action_type == 'consent':
                await self._execute_consent_action(page, action)
            elif action_type == 'waitcss':
                await self._execute_waitcss_action(page, action)
            elif action_type == 'ifcss':
                await self._execute_ifcss_action(page, action)
            elif action_type == 'wait':
                await asyncio.sleep(action.get('waitTime', 1000) / 1000)
            else:
                logging.warning(f"Unknown action type: {action_type}")
                
        except Exception as e:
            logging.error(f"Error executing action {action.get('type')}: {e}")
    
    async def _execute_click_action(self, page, action: Dict):
        """Execute click action with simplified parent support"""
        target = action.get('target', {})
        selector = target.get('selector', '')
        
        if not selector:
            return
        
        # Handle parent selector
        parent_config = action.get('parent')
        if parent_config:
            parent_selector = parent_config.get('selector', '')
            if parent_selector:
                parent_elements = await page.query_selector_all(parent_selector)
                for parent_element in parent_elements:
                    if await self._apply_element_filters(parent_element, parent_config):
                        target_elements = await parent_element.query_selector_all(selector)
                        for target_element in target_elements:
                            if await self._apply_element_filters(target_element, target):
                                await target_element.click()
                                return
            return
        
        # Direct selector
        elements = await page.query_selector_all(selector)
        for element in elements:
            if await self._apply_element_filters(element, target):
                await element.click()
                return
    
    async def _execute_consent_action(self, page, action: Dict):
        """Execute consent action with user preferences"""
        consents = action.get('consents', [])
        
        # Use configured consent preferences
        consent_preferences = self.config.get('consent_preferences', {
            'D': True,  # Information Storage and Access
            'A': True,   # Preferences and Functionality  
            'B': True,  # Performance and Analytics
            'E': True,  # Content selection, delivery, reporting
            'F': True,  # Ad selection, delivery, reporting
            'X': True   # Other Purposes
        })
        
        for consent in consents:
            consent_type = consent.get('type')
            user_choice = consent_preferences.get(consent_type, False)
            
            # Apply consent based on user preference
            if 'toggleAction' in consent and 'matcher' in consent:
                # Check current state and toggle if needed
                current_state = await self._check_consent_state(page, consent['matcher'])
                if current_state != user_choice:
                    await self._execute_action(page, consent['toggleAction'])
            else:
                # Use true/false actions
                action_key = 'trueAction' if user_choice else 'falseAction'
                if action_key in consent:
                    await self._execute_action(page, consent[action_key])
    
    async def _execute_waitcss_action(self, page, action: Dict):
        """Execute wait for CSS action"""
        target = action.get('target', {})
        selector = target.get('selector', '')
        retries = action.get('retries', 10)
        wait_time = action.get('waitTime', 250)
        negated = action.get('negated', False)
        
        if not selector:
            return
        
        for _ in range(retries):
            element = await page.query_selector(selector)
            found = element is not None and await element.is_visible()
            
            if (found and not negated) or (not found and negated):
                return
            
            await asyncio.sleep(wait_time / 1000)
    
    async def _execute_ifcss_action(self, page, action: Dict):
        """Execute conditional CSS action"""
        target = action.get('target', {})
        selector = target.get('selector', '')
        
        if not selector:
            return
        
        element = await page.query_selector(selector)
        condition_met = element is not None and await element.is_visible()
        
        if condition_met and 'trueAction' in action:
            await self._execute_action(page, action['trueAction'])
        elif not condition_met and 'falseAction' in action:
            await self._execute_action(page, action['falseAction'])
    
    async def _check_consent_state(self, page, matcher: Dict) -> bool:
        """Check current consent state using matcher"""
        return await self._test_matcher(page, matcher)
    
    def _calculate_rule_confidence(self, cmp_name: str, banner_text: str, privacy_links: List) -> str:
        """Calculate confidence based on CMP reputation and detection quality"""
        high_confidence_cmps = [
            'onetrust', 'cookiebot', 'trustarc', 'quantcast', 'didomi', 
            'ketch', 'termly', 'osano', 'iubenda', 'usercentrics'
        ]
        
        cmp_lower = cmp_name.lower()
        
        # High confidence for well-known CMPs
        if any(known_cmp in cmp_lower for known_cmp in high_confidence_cmps):
            return 'high'
        
        # Check banner text quality
        text_length = len(banner_text.strip()) if banner_text else 0
        
        # High confidence for substantial content
        if text_length > 300 and len(privacy_links) > 0:
            return 'high'
        elif text_length > 150:
            return 'medium'
        else:
            return 'low'

class PrivacyPolicyExtractor:
    """Extracts privacy policy and cookie policy links from pages"""
    
    def __init__(self):
        self.privacy_patterns = [
            r'privacy\s+polic', r'privacy\s+notice', r'cookie\s+polic', r'cookie\s+notice',
            r'terms\s+of\s+service', r'terms\s+of\s+use', r'data\s+protection',
            r'gdpr', r'privacy\s+settings', r'cookie\s+settings'
        ]
        
        self.url_patterns = [
            r'privacy', r'cookie', r'terms', r'legal', r'policy', r'gdpr'
        ]
    
    async def extract_privacy_links(self, page, base_url: str, 
                                  banner_links: List[Dict] = None) -> List[Dict[str, Any]]:
        """Extract privacy-related links from the page with enhanced filtering"""
        all_links = banner_links or []
        
        try:
            # Find all links on the page
            link_elements = await page.query_selector_all('a[href]')
            
            for link in link_elements:
                href = await link.get_attribute('href') or ''
                link_text = await link.inner_text()
                
                # Skip non-functional URLs
                if ConsentUtils.is_non_functional_url(href):
                    continue
                
                # Convert relative URLs to absolute
                if href and not href.startswith('http'):
                    href = urljoin(base_url, href)
                
                if ConsentUtils.is_privacy_related_link(link_text, href):
                    # Check if we already have this link
                    if not any(existing['url'] == href for existing in all_links):
                        all_links.append({
                            'text': link_text.strip(),
                            'url': href,
                            'type': 'privacy_policy',
                            'source': 'page_scan'
                        })
            
            # Apply prioritization to all collected links
            all_links = ConsentUtils.prioritize_privacy_links(all_links)
        
        except Exception as e:
            logging.debug(f"Error extracting privacy links: {e}")
        
        return all_links
    


class PolicyContentScraper:
    """Scrapes content from privacy and cookie policy pages"""
    
    def __init__(self):
        self.policy_selectors = [
            'main', 'article', '.content', '.policy-content', 
            '[role="main"]', '.main-content', '#content'
        ]
    
    async def scrape_policy_content(self, browser, url: str) -> Dict[str, Any]:
        """Scrape content from a policy page"""
        try:
            page = await browser.new_page()
            await page.goto(url, wait_until='load', timeout=20000)
            
            # Extract content
            content = await self._extract_content(page)
            
            await page.close()
            return content
            
        except Exception as e:
            logging.error(f"Error scraping policy content from {url}: {e}")
            return {
                'url': url,
                'title': 'Error',
                'content': f'Failed to scrape: {e}',
                'error': str(e)
            }
    
    async def _extract_content(self, page) -> Dict[str, Any]:
        """Extract content from the policy page"""
        try:
            title = await page.title()
            
            # Try different selectors to find main content
            content_text = ""
            for selector in self.policy_selectors:
                try:
                    element = await page.query_selector(selector)
                    if element:
                        content_text = await element.inner_text()
                        if len(content_text.strip()) > 100:  # Found substantial content
                            break
                except:
                    continue
            
            # If no good content found, try body
            if not content_text or len(content_text.strip()) < 100:
                body = await page.query_selector('body')
                if body:
                    content_text = await body.inner_text()
            
            return {
                'url': page.url,
                'title': title,
                'content': content_text[:80000],  
                'content_length': len(content_text),
            }
            
        except Exception as e:
            return {
                'url': page.url,
                'title': 'Error',
                'content': f'Error extracting content: {e}',
                'error': str(e)
            }

class HybridConsentBannerScraper:
    
    def __init__(self, config: Optional[Dict] = None):
        if not PLAYWRIGHT_AVAILABLE:
            raise ImportError("Playwright is required but not available. Install with: pip install playwright")
        
        self.config = config or self._default_config()
        
        # Initialize components
        self.rule_loader = ConsentOMaticRuleLoader(self.config.get('rules_dir', 'rules'))
        self.rule_loader.load_rules()
        
        self.detector = HybridConsentDetector(self.rule_loader, self.config)
        self.privacy_extractor = PrivacyPolicyExtractor()
        self.policy_scraper = PolicyContentScraper()
    
    async def scrape_website(self, url: str) -> Dict[str, Any]:
        """Main method to scrape a website for consent banners and privacy policies"""
        if not PLAYWRIGHT_AVAILABLE:
            return {
                'url': url,
                'status': 'error',
                'error': 'Playwright not available',
            }
        
        async with async_playwright() as p:
            try:
                browser = await self._create_optimized_browser(p)
                return await self._scrape_with_browser(browser, url)
            except Exception as e:
                logging.error(f"Error setting up browser for {url}: {e}")
                return {
                    'url': url,
                    'status': 'error',
                    'error': str(e),
                }
    
    async def _create_optimized_browser(self, playwright):
        """Create optimized browser that preserves consent banner detection capabilities"""
        return await playwright.firefox.launch(
            headless=self.config.get('headless', True),
            args=[
                '--no-sandbox',
                '--disable-blink-features=AutomationControlled',
                '--disable-extensions',
                '--disable-plugins',
                '--disable-background-timer-throttling',
                '--disable-backgrounding-occluded-windows',
                '--disable-renderer-backgrounding',
                '--disable-features=TranslateUI',
                '--disable-ipc-flooding-protection',
                '--memory-pressure-off',
                '--disable-dev-shm-usage'
            ]
        )

    async def _scrape_with_browser(self, browser, url: str) -> Dict[str, Any]:
        """Scrape with an existing browser instance"""
        page = None
        try:
            page = await browser.new_page()
            
            # Navigate to the page with improved timeout handling
            try:
                await page.goto(url, wait_until='networkidle', timeout=45000)
            except:
                logging.debug("Networkidle timeout, trying load event...")
                try:
                    await page.goto(url, wait_until='load', timeout=60000)
                except:
                    logging.debug("Load timeout, trying domcontentloaded...")
                    await page.goto(url, wait_until='domcontentloaded', timeout=150000)
            
            # Clear browser state for fresh banner detection
            await page.context.clear_cookies()
            try:
                await page.evaluate("() => { localStorage.clear(); sessionStorage.clear(); }")
            except:
                pass  # Ignore localStorage access errors
            
            # Small wait for page to settle
            await asyncio.sleep(3)
            
            # Detect consent banner using hybrid method
            banner_info = await self.detector.detect_consent_banner(page)
            
            # Extract privacy links
            all_privacy_links = []
            if banner_info and isinstance(banner_info, dict):
                # Start with links found in banner
                all_privacy_links = banner_info.get('privacy_links', [])
            
            # Also extract privacy links from the entire page for comparison
            page_privacy_links = await self.privacy_extractor.extract_privacy_links(
                page, url, all_privacy_links
            )
            
            # Scrape policy content if enabled
            policy_content = {}
            if self.config.get('scrape_policies', True) and page_privacy_links:
                for link in page_privacy_links[:3]:  # Limit to first 3 policies
                    try:
                        content = await self.policy_scraper.scrape_policy_content(
                            browser, link['url']
                        )
                        policy_content[link['text'] or 'unnamed'] = content
                    except Exception as e:
                        logging.error(f"Error scraping policy {link['url']}: {e}")
            
            return {
                'url': url,
                'status': 'success',
                'consent_banner': banner_info,
                'privacy_links': page_privacy_links,
                'policy_content': policy_content,
                'rules_used': len(self.rule_loader.get_rules()),
            }
            
        except Exception as e:
            logging.error(f"Error scraping {url}: {e}")
            return {
                'url': url,
                'status': 'error',
                'error': str(e),
            }
        finally:
            if page:
                await page.close()
            await browser.close()
    
    async def scrape_multiple_websites(self, urls: List[str], output_dir: str = None) -> List[Dict[str, Any]]:
        """Scrape multiple websites sequentially, saving each result individually"""
        results = []
        
        # Create output directory if specified
        if output_dir:
            output_path = Path(output_dir)
            output_path.mkdir(parents=True, exist_ok=True)
        
        for i, url in enumerate(urls, 1):
            logging.debug(f"Processing {i}/{len(urls)}: {url}")
            
            # Process single URL
            result = await self.scrape_website(url)
            results.append(result)
            
            # Save individual result immediately if output directory is specified
            if output_dir:
                try:
                    parsed_url = urlparse(url)
                    domain = parsed_url.netloc.replace('www.', '').replace('.', '_')
                    if not domain:
                        domain = 'unknown_domain'
                    
                    # Create individual result data
                    consent_banner = result.get('consent_banner')
                    banner_detected = consent_banner is not None
                    privacy_links = result.get('privacy_links', [])
                    
                    individual_data = {
                        'metadata': {
                            'domain': domain,
                            'url': result.get('url', ''),
                            'banner_detected': banner_detected,
                            'average_confidence_score': consent_banner.get('confidence_score', 0.0) if consent_banner else 0.0,
                            'high_confidence_detections': 1 if consent_banner and consent_banner.get('confidence_score', 0.0) >= 0.8 else 0,
                        },
                        'consent_banner': {
                            'status': 'success' if banner_detected else 'no_banner_detected',
                            'content': consent_banner.get('banner_text', '') if consent_banner else '',
                            'privacy_links': privacy_links
                        },
                        'policy_content': result.get('policy_content', {})
                    }
                    
                    # Save individual file
                    filename = f"{domain}.json"
                    filepath = output_path / filename
                    
                    with open(filepath, 'w', encoding='utf-8') as f:
                        json.dump(individual_data, f, indent=2, ensure_ascii=False)
                    
                    logging.debug(f"Individual result saved to: {filepath}")
                    
                except Exception as e:
                    logging.error(f"Error saving individual result for {url}: {e}")
            
            # Rate limiting between requests
            if i < len(urls):
                await asyncio.sleep(self.config.get('delay_between_requests', 2))
        
        return results
    
    def save_results(self, results: List[Dict], filename: str = None, separate_domains: bool = False):
        # Resolve hints
        timestamp = time.strftime("%Y%m%d_%H%M%S")
        if separate_domains:
            output_dir = Path(filename) if filename else Path('.')
            output_dir.mkdir(parents=True, exist_ok=True)
            self._save_separate_domain_results(results, output_dir)
            return str(output_dir)

        # Auto-detect if filename indicates a directory (Windows or POSIX style)
        if filename:
            fname_str = str(filename)
            is_dir_hint = fname_str.endswith(('/', '\\')) or (Path(fname_str).suffix == '' and len(results) > 1)
            if is_dir_hint:
                output_dir = Path(fname_str)
                output_dir.mkdir(parents=True, exist_ok=True)
                self._save_separate_domain_results(results, output_dir)
                return str(output_dir)
        
        # Build default aggregated filename when not provided
        if not filename:
            domains = []
            for result in results:
                try:
                    parsed_url = urlparse(result.get('url', ''))
                    domain = parsed_url.netloc.replace('www.', '').replace('.', '_')
                    if domain and domain not in domains:
                        domains.append(domain)
                except:
                    continue
            if len(domains) == 1:
                filename = f"{domains[0]}.json"
            elif len(domains) <= 3:
                filename = f"{'_'.join(domains)}.json"
            else:
                filename = f"batch_results.json"

        # Ensure parent directory exists for aggregated file
        filepath = Path(filename)
        if filepath.parent and str(filepath.parent) not in ('', '.'):
            filepath.parent.mkdir(parents=True, exist_ok=True)
        
        # Create metadata with confidence statistics
        successful_scrapes = sum(1 for r in results if r.get('status') == 'success')
        banners_detected = sum(1 for r in results if r.get('consent_banner') is not None)
        
        # Calculate confidence statistics
        confidence_scores = []
        for result in results:
            if result.get('consent_banner'):
                score = result['consent_banner'].get('confidence_score', 0.0)
                confidence_scores.append(score)
        
        avg_confidence = sum(confidence_scores) / len(confidence_scores) if confidence_scores else 0.0
        high_confidence_detections = sum(1 for score in confidence_scores if score >= 0.8)
        
        output_data = {
            'metadata': {
                'total_websites': len(results),
                'successful_scrapes': successful_scrapes,
                'banners_detected': banners_detected,
                'average_confidence_score': round(avg_confidence, 3),
                'high_confidence_detections': high_confidence_detections,
                'confidence_score_range': {
                    'min': min(confidence_scores) if confidence_scores else 0.0,
                    'max': max(confidence_scores) if confidence_scores else 0.0
                },
            },
            'results': results
        }
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(output_data, f, indent=2, ensure_ascii=False)
        
        logging.debug(f"Results saved to: {filepath}")
        return str(filepath)
    
    def _save_separate_domain_results(self, results: List[Dict], output_dir: Optional[Path] = None) -> List[str]:
        """Save separate result files for each domain into output_dir (defaults to current dir)."""
        saved_files = []
        timestamp = time.strftime("%Y%m%d_%H%M%S")
        if output_dir is None:
            output_dir = Path('.')
        output_dir.mkdir(parents=True, exist_ok=True)

        for result in results:
            try:
                # Handle case where result might be None
                if result is None:
                    logging.warning("Skipping None result")
                    continue
                
                parsed_url = urlparse(result.get('url', ''))
                domain = parsed_url.netloc.replace('www.', '').replace('.', '_')
                if not domain:
                    domain = 'unknown_domain'
                
                # Create standardized individual result data
                consent_banner = result.get('consent_banner')
                banner_detected = consent_banner is not None
                privacy_links = result.get('privacy_links', [])
                
                individual_data = {
                    'metadata': {
                        'domain': domain,
                        'url': result.get('url', ''),
                        'banner_detected': banner_detected,
                        'average_confidence_score': consent_banner.get('confidence_score', 0.0) if consent_banner else 0.0,
                        'high_confidence_detections': 1 if consent_banner and consent_banner.get('confidence_score', 0.0) >= 0.8 else 0,
                        },
                    'consent_banner': {
                        'status': 'success' if banner_detected else 'no_banner_detected',
                        'content': consent_banner.get('banner_text', '') if consent_banner else '',
                        'privacy_links': privacy_links
                    },
                    'policy_content': result.get('policy_content', {})
                }
                
                # Save individual file
                filename = f"{domain}.json"
                filepath = output_dir / filename
                
                with open(filepath, 'w', encoding='utf-8') as f:
                    json.dump(individual_data, f, indent=2, ensure_ascii=False)
                
                saved_files.append(str(filepath))
                #logging.debug(f"Individual result saved to: {filepath}")
                
            except Exception as e:
                logging.error(f"Error saving individual result for {result.get('url', 'unknown')}: {e}")
                continue
        
        return saved_files
    
    def sort_results_by_confidence(self, results: List[Dict]) -> List[Dict]:
        """Sort results by confidence score (highest first)"""
        def get_confidence_score(result):
            banner = result.get('consent_banner')
            if banner:
                return banner.get('confidence_score', 0.0)
            return 0.0
        
        return sorted(results, key=get_confidence_score, reverse=True)
    
    def _default_config(self) -> Dict[str, Any]:
        """Default configuration"""
        return {
            'headless': True,
            'rules_dir': 'rules',
            'scrape_policies': True,
            'delay_between_requests': 2,
            'max_policies': 3,
            'smart_waiting': True,  # Enable intelligent waiting strategy
            'max_wait_time': 30,    # Maximum wait time in seconds
            'auto_consent': False,  # Enable automatic consent management
            'consent_preferences': {
                'D': True,  # Information Storage and Access
                'A': True,   # Preferences and Functionality  
                'B': True,  # Performance and Analytics
                'E': True,  # Content selection, delivery, reporting
                'F': True,  # Ad selection, delivery, reporting
                'X': True   # Other Purposes
            }
        }

class ConsentUtils:
    """Shared utility methods for consent banner detection"""
    
    @staticmethod
    def prioritize_privacy_links(links: List[Dict]) -> List[Dict]:
        """Prioritize privacy links based on text content: Policy > Privacy > Terms > Cookie"""
        if not links:
            return links
        
        priority_keywords = ['policy', 'privacy', 'terms', 'cookie']
        
        def get_link_priority(link):
            text_lower = link.get('text', '').lower()
            for i, keyword in enumerate(priority_keywords):
                if keyword in text_lower:
                    return i
            return len(priority_keywords)
        
        sorted_links = sorted(links, key=get_link_priority)
        return sorted_links[:3]
    
    @staticmethod
    def is_privacy_related_link(text: str, href: str) -> bool:
        """Check if a link is privacy/cookie policy related"""
        text_lower = text.lower()
        href_lower = href.lower()
        
        privacy_indicators = [
            'privacy policy', 'privacy notice', 'cookie policy', 'cookie notice',
            'terms of service', 'terms of use', 'data protection', 'gdpr',
            'privacy settings', 'cookie settings', 'manage cookies'
        ]
        
        url_indicators = ['privacy', 'cookie', 'terms', 'legal', 'policy', 'gdpr']
        
        return any(indicator in text_lower for indicator in privacy_indicators) or \
               any(indicator in href_lower for indicator in url_indicators)
    
    @staticmethod
    def is_non_functional_url(href: str) -> bool:
        """Check if URL is non-functional (JavaScript, void, etc.)"""
        if not href:
            return True
        
        href_lower = href.lower().strip()
        non_functional = [
            'javascript:', 'javascript:void(0)', 'javascript:void(0);', 
            '#', 'void(0)', 'data:', 'mailto:', 'tel:'
        ]
        
        return any(href_lower.startswith(prefix) for prefix in non_functional) or len(href_lower) < 3

async def main():
    """Main CLI interface"""
    parser = argparse.ArgumentParser(description="Hybrid Consent Banner Scraper")
    parser.add_argument('--url', type=str, help='Single URL to scrape')
    parser.add_argument('--batch', type=str, help='Path to text file with URLs')
    parser.add_argument('--output', type=str, help='Custom output filename')
    args = parser.parse_args()
    
    if not args.url and not args.batch:
        print("Error: Please provide either --url or --batch")
        sys.exit(1)
    
    # Use default configuration
    config = {
        'headless': True,
        'scrape_policies': True,
        'delay_between_requests': 2,
        'smart_waiting': True,
        'max_wait_time': 30,
        'auto_consent': False,
        'consent_preferences': {
            'D': True, 'A': True, 'B': True, 'E': True, 'F': True, 'X': True
        }
    }
    
    scraper = HybridConsentBannerScraper(config)
    
    # Determine URLs to process
    if args.batch:
        with open(args.batch, 'r', encoding='utf-8') as f:
            urls = [line.strip() for line in f if line.strip() and not line.strip().startswith('#')]
        print(f" Batch mode: Processing {len(urls)} URLs from {args.batch}")
    else:
        urls = [args.url]
        print(f" Single URL mode: {args.url}")
    
    print("\n HYBRID CONSENT BANNER SCRAPER")
    print(" Smart Waiting: Enabled")
    print()
    
    # Process URLs
    if len(urls) == 1:
        result = await scraper.scrape_website(urls[0])
        results = [result]
        # Save single result
        if args.output:
            output_path = scraper.save_results(results, args.output, separate_domains=True if (args.output and (args.output.endswith(('\\', '/')) or Path(args.output).suffix == '')) else False)
            print(f" Results saved to: {output_path}")
    else:
        # For multiple URLs, save each result individually as it's processed
        results = await scraper.scrape_multiple_websites(urls, output_dir=args.output)
        print(f" All results saved individually to: {args.output}")
    
    # Print summary with confidence statistics
    successful = sum(1 for r in results if r.get('status') == 'success')
    banners_detected = sum(1 for r in results if r.get('consent_banner') is not None)
    total_privacy_links = sum(len(r.get('privacy_links', [])) for r in results)
    
    # Calculate confidence statistics
    confidence_scores = []
    for result in results:
        if result.get('consent_banner'):
            score = result['consent_banner'].get('confidence_score', 0.0)
            confidence_scores.append(score)
    
    avg_confidence = sum(confidence_scores) / len(confidence_scores) if confidence_scores else 0.0
    high_confidence = sum(1 for score in confidence_scores if score >= 0.8)
    
    print(f"\n RESULTS SUMMARY:")
    print(f"Total websites processed: {len(results)}")
    print(f"Successful scrapes: {successful}")
    print(f"Consent banners detected: {banners_detected}")
    print(f"Privacy links found: {total_privacy_links}")
    print(f"Average confidence score: {avg_confidence:.3f}")
    print(f"High confidence detections (≥0.8): {high_confidence}")
    
    # Show detailed results
    print(f"\n DETAILED RESULTS:")
    for i, result in enumerate(results, 1):
        url = result.get('url', 'Unknown')
        status = result.get('status', 'unknown')
        banner = result.get('consent_banner')
        privacy_links = result.get('privacy_links', [])
        
        print(f"\n{i}. {url}")
        if status == 'success':
            if banner:
                platform = banner.get('platform', 'unknown')
                confidence = banner.get('confidence', 'unknown')
                confidence_score = banner.get('confidence_score', 0.0)
                print(f" Banner: {platform} (confidence: {confidence} [{confidence_score:.2f}])")
            else:
                print(f" No consent banner detected")
            print(f" Privacy links: {len(privacy_links)}")
            for link in privacy_links[:3]:  # Show first 3
                print(f"      - {link.get('text', 'No text')}: {link.get('url', 'No URL')}")
        else:
            error = result.get('error', 'Unknown error')
            print(f"  Error: {error}")
    
if __name__ == "__main__":
    asyncio.run(main())