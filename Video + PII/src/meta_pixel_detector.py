"""
Meta Pixel Detection Module
Based on research findings for detecting Facebook Meta pixels that evade traditional detection methods.
"""

import re
import json
import asyncio
from urllib.parse import urlparse, parse_qs
from typing import Dict, List, Set, Tuple, Optional
from playwright.async_api import Page, Response, Request

class MetaPixelDetector:
    def __init__(self):
        self.detected_pixels = []
        self.network_requests = []
        self.javascript_indicators = []
        self.dom_indicators = []
        
    async def detect_meta_pixels(self, page: Page) -> Dict:
        """
        Comprehensive Meta Pixel detection using multi-layered approach
        """
        # Set up network monitoring before navigation
        await self.setup_network_monitoring(page)
        
        # Multi-phase detection
        results = await asyncio.gather(
            self.detect_network_requests(page),
            self.analyze_javascript_context(page),
            self.scan_dom_for_pixels(page),
            self.monitor_user_interactions(page)
        )
        
        return self.compile_results(results)
    
    async def setup_network_monitoring(self, page: Page):
        """Monitor network requests for Meta Pixel indicators"""
        
        async def handle_request(request: Request):
            if any(domain in request.url for domain in ['facebook.com', 'facebook.net']):
                self.network_requests.append({
                    'url': request.url,
                    'method': request.method,
                    'timestamp': asyncio.get_event_loop().time(),
                    'headers': await request.all_headers()
                })
        
        page.on('request', handle_request)
        
        # Monitor responses for validation
        async def handle_response(response: Response):
            if 'facebook.com/tr' in response.url:
                await self.validate_pixel_response(response)
                
        page.on('response', handle_response)
    
    async def detect_network_requests(self, page: Page) -> Dict:
        """Detect Meta Pixel network requests"""
        
        def analyze_facebook_request(url: str, method: str, headers: Dict) -> Optional[Dict]:
            """Analyze individual Facebook request for pixel indicators"""
            parsed_url = urlparse(url)
            
            # Primary Facebook tracking endpoints
            if parsed_url.netloc in ['www.facebook.com', 'connect.facebook.net']:
                # Check for tracking endpoint
                if '/tr' in parsed_url.path:
                    query_params = parse_qs(parsed_url.query)
                    
                    # Validate pixel ID format (15-16 digits)
                    pixel_id = query_params.get('id', [None])[0]
                    if pixel_id and re.match(r'^\d{15,16}$', pixel_id):
                        
                        # Validate event type
                        event_type = query_params.get('ev', [None])[0]
                        known_events = ['PageView', 'Purchase', 'Lead', 'AddToCart', 
                                       'CompleteRegistration', 'InitiateCheckout', 'ViewContent']
                        
                        return {
                            'detected': True,
                            'pixel_id': pixel_id,
                            'event_type': event_type,
                            'endpoint': url,
                            'method': method,
                            'confidence': 0.9 if event_type in known_events else 0.7
                        }
                
                # Check for fbevents.js library
                elif 'fbevents.js' in parsed_url.path:
                    return {
                        'detected': True,
                        'type': 'library',
                        'endpoint': url,
                        'confidence': 0.8
                    }
                
                # Check for configuration endpoint
                elif '/signals/config/' in parsed_url.path:
                    pixel_id_match = re.search(r'/config/(\d{15,16})', parsed_url.path)
                    if pixel_id_match:
                        return {
                            'detected': True,
                            'type': 'config',
                            'pixel_id': pixel_id_match.group(1),
                            'endpoint': url,
                            'confidence': 0.9
                        }
            
            return None
        
        # Analyze collected network requests
        pixel_requests = []
        for req in self.network_requests:
            result = analyze_facebook_request(req['url'], req['method'], req['headers'])
            if result:
                pixel_requests.append(result)
        
        return {
            'network_detected': len(pixel_requests) > 0,
            'pixel_requests': pixel_requests,
            'total_facebook_requests': len(self.network_requests)
        }
    
    async def analyze_javascript_context(self, page: Page) -> Dict:
        """Analyze JavaScript context for Meta Pixel indicators"""
        
        return await page.evaluate("""() => {
            const results = {
                fbq_detected: false,
                pixel_ids: [],
                events_detected: [],
                implementation_type: null,
                queue_events: [],
                advanced_matching: false
            };
            
            // Check for global fbq function
            if (typeof window.fbq === 'function') {
                results.fbq_detected = true;
                
                // Check if fbq is loaded and ready
                if (window.fbq.loaded) {
                    results.implementation_type = 'standard_loaded';
                } else if (window.fbq.queue) {
                    results.implementation_type = 'standard_queued';
                }
                
                // Extract pixel configuration from script tags
                const scripts = Array.from(document.scripts);
                scripts.forEach(script => {
                    const content = script.innerHTML || script.textContent || '';
                    
                    // Match pixel initialization patterns
                    const initMatches = content.match(/fbq\\(['"]init['"],\\s*['"](\\d{15,16})['"]/g);
                    if (initMatches) {
                        initMatches.forEach(match => {
                            const id = match.match(/\\d{15,16}/)[0];
                            if (!results.pixel_ids.includes(id)) {
                                results.pixel_ids.push(id);
                            }
                        });
                    }
                    
                    // Detect implementation type
                    if (content.includes('connect.facebook.net')) {
                        results.implementation_type = 'standard';
                    } else if (content.includes('gtag') && content.includes('fbq')) {
                        results.implementation_type = 'gtm_integrated';
                    }
                    
                    // Check for Advanced Matching
                    if (content.includes('user_data') || content.includes('udff')) {
                        results.advanced_matching = true;
                    }
                });
                
                // Check for queued events
                if (window.fbq.queue && Array.isArray(window.fbq.queue)) {
                    results.queue_events = window.fbq.queue.slice(0, 10); // Limit to first 10
                }
            }
            
            // Check for renamed fbq functions (custom implementations)
            const globalProps = Object.getOwnPropertyNames(window);
            for (const prop of globalProps) {
                if (typeof window[prop] === 'function' && 
                    window[prop].toString().includes('facebook.com/tr')) {
                    results.implementation_type = 'custom_renamed';
                    break;
                }
            }
            
            // Check noscript fallback pixels
            const noscriptImages = document.querySelectorAll('noscript img[src*="facebook.com/tr"]');
            noscriptImages.forEach(img => {
                const src = img.getAttribute('src');
                const idMatch = src.match(/id=(\\d{15,16})/);
                if (idMatch && !results.pixel_ids.includes(idMatch[1])) {
                    results.pixel_ids.push(idMatch[1]);
                }
            });
            
            return results;
        }""")
    
    async def scan_dom_for_pixels(self, page: Page) -> Dict:
        """Scan DOM for static Meta Pixel indicators"""
        
        return await page.evaluate("""() => {
            const results = {
                script_based: false,
                noscript_fallback: false,
                pixel_ids: new Set(),
                confidence_score: 0,
                gtm_integration: false,
                custom_implementation: false
            };
            
            // Check script tags for Facebook pixel patterns
            const scripts = document.querySelectorAll('script');
            scripts.forEach(script => {
                const content = script.innerHTML || script.textContent || '';
                
                // Standard implementation pattern
                if (content.includes('connect.facebook.net') && content.includes('fbevents.js')) {
                    results.script_based = true;
                    results.confidence_score += 40;
                }
                
                // GTM integration
                if (content.includes('gtag') && content.includes('fbq')) {
                    results.gtm_integration = true;
                    results.confidence_score += 20;
                }
                
                // Custom implementation
                if (content.includes('facebook.com/tr') && !content.includes('connect.facebook.net')) {
                    results.custom_implementation = true;
                    results.confidence_score += 30;
                }
                
                // Extract pixel IDs
                const pixelIds = content.match(/fbq\\(['"]init['"],\\s*['"](\\d{15,16})['"]/g);
                if (pixelIds) {
                    pixelIds.forEach(match => {
                        const id = match.match(/\\d{15,16}/)[0];
                        results.pixel_ids.add(id);
                    });
                }
            });
            
            // Check noscript tags for fallback pixels  
            const noscriptImgs = document.querySelectorAll('noscript img[src*="facebook.com/tr"]');
            if (noscriptImgs.length > 0) {
                results.noscript_fallback = true;
                results.confidence_score += 20;
                
                noscriptImgs.forEach(img => {
                    const src = img.getAttribute('src');
                    const idMatch = src.match(/id=(\\d{15,16})/);
                    if (idMatch) {
                        results.pixel_ids.add(idMatch[1]);
                    }
                });
            }
            
            // Convert Set to Array for JSON serialization
            results.pixel_ids = Array.from(results.pixel_ids);
            
            return results;
        }""")
    
    async def monitor_user_interactions(self, page: Page) -> Dict:
        """Monitor user interactions to trigger conditional pixels"""
        
        interactions_performed = []
        pixels_triggered = []
        
        # Click buttons that might trigger conversion pixels
        buttons = await page.query_selector_all('button, input[type="submit"], .btn, a[href*="checkout"], a[href*="purchase"]')
        
        for button in buttons[:3]:  # Limit to prevent excessive interactions
            try:
                await button.click()
                await page.wait_for_timeout(1000)  # Allow pixel to fire
                interactions_performed.append('click')
                
                # Check if new Facebook requests were triggered
                recent_requests = [req for req in self.network_requests 
                                 if req['timestamp'] > asyncio.get_event_loop().time() - 2]
                if recent_requests:
                    pixels_triggered.extend(recent_requests)
                    
            except Exception:
                continue
        
        return {
            'interactions_performed': interactions_performed,
            'pixels_triggered': len(pixels_triggered),
            'interaction_based_detection': len(pixels_triggered) > 0
        }
    
    async def validate_pixel_response(self, response: Response):
        """Validate that detected pixels are actually functional"""
        try:
            # Check if response contains pixel validation indicators
            if response.status == 200:
                # Facebook typically returns 200 for successful pixel fires
                return True
        except Exception:
            pass
        return False
    
    def compile_results(self, results: List[Dict]) -> Dict:
        """Compile all detection results into comprehensive report"""
        
        network_results, js_results, dom_results, interaction_results = results
        
        # Extract unique pixel IDs from all sources
        all_pixel_ids = set()
        if 'pixel_requests' in network_results:
            for req in network_results['pixel_requests']:
                if 'pixel_id' in req:
                    all_pixel_ids.add(req['pixel_id'])
        
        if 'pixel_ids' in js_results:
            all_pixel_ids.update(js_results['pixel_ids'])
        
        if 'pixel_ids' in dom_results:
            all_pixel_ids.update(dom_results['pixel_ids'])
        
        # Calculate confidence score
        confidence_score = 0
        if network_results['network_detected']:
            confidence_score += 40
        if js_results['fbq_detected']:
            confidence_score += 30
        if dom_results['script_based']:
            confidence_score += 20
        if interaction_results['interaction_based_detection']:
            confidence_score += 10
        
        return {
            'meta_pixel_detected': len(all_pixel_ids) > 0,
            'confidence_score': min(confidence_score, 100),
            'pixel_ids': list(all_pixel_ids),
            'detection_methods': {
                'network_detection': network_results['network_detected'],
                'javascript_detection': js_results['fbq_detected'],
                'dom_detection': dom_results['script_based'],
                'interaction_detection': interaction_results['interaction_based_detection']
            },
            'implementation_details': {
                'type': js_results.get('implementation_type', 'unknown'),
                'advanced_matching': js_results.get('advanced_matching', False),
                'gtm_integration': dom_results.get('gtm_integration', False),
                'custom_implementation': dom_results.get('custom_implementation', False)
            },
            'detailed_results': {
                'network': network_results,
                'javascript': js_results,
                'dom': dom_results,
                'interactions': interaction_results
            }
        }
