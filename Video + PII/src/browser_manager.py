#!/usr/bin/env python3
"""
Enhanced Playwright Context Manager for VPPA Detection
Provides stealth browser capabilities with improved fingerprinting detection
"""

import time
import asyncio
from playwright.async_api import async_playwright
from pathlib import Path

class StealthBrowserManager:
    """
    Manages stealth browser contexts for VPPA violation detection
    """
    
    def __init__(self, auth_state_file: str = None):
        self.playwright = None
        self.browser = None
        self.context = None
        self.auth_state_file = auth_state_file
        self.page = None
        
    async def create_stealth_context(self, browser_name="chromium", url=None):
        """Create anti-detection browser context with fingerprinting detection"""
        print(f"Starting stealth browser: {browser_name}")
        
        # Start Playwright (proxy integration removed)
        self.playwright = await async_playwright().start()
        
        # Launch browser (no external proxy)
        browser_launcher = getattr(self.playwright, browser_name)
        launch_kwargs = {
            'headless': False,
            'args': [
                '--disable-blink-features=AutomationControlled',
                '--no-sandbox',
                '--disable-dev-shm-usage',
                '--disable-features=VizDisplayCompositor',
                '--disable-background-timer-throttling',
                '--disable-backgrounding-occluded-windows',
                '--disable-renderer-backgrounding',
                '--disable-field-trial-config',
                '--disable-hang-monitor',
                '--disable-ipc-flooding-protection',
                '--no-first-run',
                '--no-service-autorun',
                '--password-store=basic',
                '--use-mock-keychain',
                '--ignore-certificate-errors',
                '--ignore-ssl-errors',
                '--ignore-certificate-errors-spki-list',
                '--disable-web-security',
                '--allow-running-insecure-content',
                '--reduce-security-for-testing',
                '--allow-insecure-localhost',
                '--disable-site-isolation-trials',
                '--disable-background-media-suspend',
                '--autoplay-policy=no-user-gesture-required',
                '--disable-background-networking',
                '--disable-client-side-phishing-detection'
            ]
        }
        self.browser = await browser_launcher.launch(**launch_kwargs)
        
        # Create context
        timestamp = int(time.time())
        
        # Use domain-specific directory if URL is provided
        if url:
            from urllib.parse import urlparse
            from pathlib import Path
            
            # Extract domain and create directory
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            
            # Remove www. prefix for cleaner folder names
            if domain.startswith('www.'):
                domain = domain[4:]
            
            # Create domain-specific directory
            domain_dir = Path("runs") / domain
            domain_dir.mkdir(parents=True, exist_ok=True)
            
            har_path = str(domain_dir / f"{browser_name}_{timestamp}.har")
        else:
            har_path = f"runs/{browser_name}_{timestamp}.har"
        
        print(f"Recording HAR to: {har_path}")
        
        context_options = {
            'user_agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'viewport': {'width': 1366, 'height': 768},
            'ignore_https_errors': True,
            'record_har_path': har_path,
            'record_har_omit_content': False,
            'locale': 'en-US',
            'timezone_id': 'America/New_York',
            'geolocation': {'latitude': 40.7128, 'longitude': -74.0060},
            'permissions': ['geolocation'],
            'accept_downloads': True,
        }
        
        # Add authentication state if available
        if self.auth_state_file and Path(self.auth_state_file).exists():
            print(f"Loading authentication state from: {self.auth_state_file}")
            context_options['storage_state'] = self.auth_state_file
        
        self.context = await self.browser.new_context(**context_options)
        
        # Remove webdriver traces
        await self.context.add_init_script("""
            // Remove webdriver property
            Object.defineProperty(navigator, 'webdriver', {get: () => undefined});
            
            // Remove Chrome automation artifacts
            delete window.cdc_adoQpoasnfa76pfcZLmcfl_Array;
            delete window.cdc_adoQpoasnfa76pfcZLmcfl_Promise;
            delete window.cdc_adoQpoasnfa76pfcZLmcfl_Symbol;
            
            // Override plugin array
            Object.defineProperty(navigator, 'plugins', {
                get: () => [1, 2, 3, 4, 5].map(() => 'Plugin')
            });
            
            // Override languages
            Object.defineProperty(navigator, 'languages', {
                get: () => ['en-US', 'en']
            });
            
            console.log(' Stealth modifications applied');
        """)
        
        # Add focused fingerprinting detection hooks
        await self._load_fingerprinting_detection()
        
        # Create page
        self.page = await self.context.new_page()
        
        # Add console logging for debugging (filter out spam)
        def console_handler(msg):
            if "🔍 FINGERPRINT" in msg.text:
                # Show fingerprinting detections but limit spam
                if not hasattr(self, '_fp_log_count'):
                    self._fp_log_count = 0
                self._fp_log_count += 1
                
                if self._fp_log_count <= 20 or self._fp_log_count % 10 == 0:
                    print(f"{msg.text}")
                elif self._fp_log_count == 21:
                    print(f"... (fingerprinting detections continuing, showing every 10th)")
            elif "ERROR" in msg.text or "WARNING" in msg.text:
                print(f"Console: {msg.text}")
        
        self.page.on("console", console_handler)
        self.page.on("pageerror", lambda error: print(f"Page Error: {error}"))
        
        # Test fingerprinting detection after page load
        self.page.on("load", self._test_fingerprinting_detection)
        
        print("Stealth browser context created successfully")
        return self.page
    
    async def _load_fingerprinting_detection(self):
        """Load fingerprinting detection scripts with fallbacks"""
        
        # Primary: Try to load the enhanced lightweight Fingerprint.js
        fingerprint_path = Path("instrument/Fingerprint.js")
        if fingerprint_path.exists():
            try:
                await self.context.add_init_script(path=str(fingerprint_path))
                print("Enhanced fingerprinting detection loaded from Fingerprint.js")
                return
            except Exception as e:
                print(f"Could not load fingerprinting detector from Fingerprint.js: {e}")
        
        # Fallback 1: Try the fp_hooks.js  
        fp_hooks_path = Path("instrument/fp_hooks.js")
        if fp_hooks_path.exists():
            try:
                await self.context.add_init_script(path=str(fp_hooks_path))
                print("Fallback fingerprinting detection loaded from fp_hooks.js")
                return
            except Exception as e:
                print(f"Could not load fingerprinting detector from fp_hooks.js: {e}")
        
        # Fallback 2: Load inline lightweight detection script
        print("Loading inline lightweight fingerprinting detection...")
        await self.context.add_init_script("""
            // Inline Lightweight Fingerprinting Detection (fallback)
            (function() {
                'use strict';
                
                window.fingerprintingEvents = [];
                window.fingerprintingDetectionDisabled = false;
                
                function logFingerprintingAttempt(type, method, dataHash, details = {}) {
                    // Skip logging if detection is disabled
                    if (window.fingerprintingDetectionDisabled) {
                        return;
                    }
                    
                    const event = {
                        timestamp: Date.now(),
                        type: type,
                        method: method,
                        dataHash: dataHash,
                        details: details,
                        url: window.location.href,
                        userAgent: navigator.userAgent.substring(0, 100)
                    };
                    
                    window.fingerprintingEvents.push(event);
                    console.log(`FP-EVENT [${type}]: ${method}`, { hash: dataHash, details });
                }
                
                function simpleHash(str) {
                    let hash = 0;
                    if (str.length === 0) return hash;
                    for (let i = 0; i < str.length; i++) {
                        const char = str.charCodeAt(i);
                        hash = ((hash << 5) - hash) + char;
                        hash = hash & hash;
                    }
                    return Math.abs(hash).toString(16);
                }
                
                // Compatibility wrapper for old function calls
                function logFingerprinting(type, method, details = {}) {
                    const dataString = JSON.stringify(details);
                    const dataHash = simpleHash(dataString);
                    logFingerprintingAttempt(type, method, dataHash, details);
                }
                
                // Canvas Detection
                const originalToDataURL = HTMLCanvasElement.prototype.toDataURL;
                HTMLCanvasElement.prototype.toDataURL = function(...args) {
                    const result = originalToDataURL.apply(this, args);
                    const dataHash = simpleHash(result.substring(0, 200));
                    logFingerprintingAttempt('canvas', 'toDataURL', dataHash, {
                        format: args[0] || 'image/png',
                        size: [this.width, this.height],
                        dataLength: result.length
                    });
                    return result;
                };
                
                const originalFillText = CanvasRenderingContext2D.prototype.fillText;
                CanvasRenderingContext2D.prototype.fillText = function(text, x, y, maxWidth) {
                    logFingerprinting('canvas', 'fillText', {
                        text: text ? text.substring(0, 50) : '',
                        font: this.font
                    });
                    return originalFillText.call(this, text, x, y, maxWidth);
                };
                
                // WebGL Detection
                const originalGetContext = HTMLCanvasElement.prototype.getContext;
                HTMLCanvasElement.prototype.getContext = function(contextType, ...args) {
                    const context = originalGetContext.call(this, contextType, ...args);
                    
                    if (context && (contextType.includes('webgl') || contextType === 'experimental-webgl')) {
                        const originalGetParameter = context.getParameter;
                        context.getParameter = function(parameter) {
                            const result = originalGetParameter.call(this, parameter);
                            logFingerprinting('webgl', 'getParameter', {
                                parameter: parameter,
                                value: typeof result === 'string' ? result.substring(0, 100) : result
                            });
                            return result;
                        };
                    }
                    
                    return context;
                };
                
                // Navigator Properties
                const sensitiveProps = ['userAgent', 'platform', 'hardwareConcurrency', 'deviceMemory'];
                sensitiveProps.forEach(prop => {
                    if (navigator[prop] !== undefined) {
                        let originalValue = navigator[prop];
                        Object.defineProperty(navigator, prop, {
                            get: function() {
                                logFingerprinting('navigator', prop, {
                                    value: typeof originalValue === 'object' ? '[object]' : originalValue
                                });
                                return originalValue;
                            },
                            configurable: true
                        });
                    }
                });
                
                // Screen Properties
                const screenProps = ['width', 'height', 'colorDepth'];
                screenProps.forEach(prop => {
                    if (screen[prop] !== undefined) {
                        let originalValue = screen[prop];
                        Object.defineProperty(screen, prop, {
                            get: function() {
                                logFingerprinting('screen', prop, {
                                    value: originalValue
                                });
                                return originalValue;
                            },
                            configurable: true
                        });
                    }
                });
                
                // AudioContext Detection
                const AudioContext = window.AudioContext || window.webkitAudioContext;
                if (AudioContext) {
                    const OriginalAudioContext = AudioContext;
                    
                    const AudioContextWrapper = function(...args) {
                        logFingerprinting('audio', 'AudioContext', {
                            timestamp: Date.now()
                        });
                        const context = new OriginalAudioContext(...args);
                        
                        const originalCreateAnalyser = context.createAnalyser;
                        context.createAnalyser = function() {
                            logFingerprinting('audio', 'createAnalyser', {
                                sampleRate: this.sampleRate
                            });
                            return originalCreateAnalyser.call(this);
                        };
                        
                        return context;
                    };
                    
                    AudioContextWrapper.prototype = OriginalAudioContext.prototype;
                    window.AudioContext = AudioContextWrapper;
                    if (window.webkitAudioContext) {
                        window.webkitAudioContext = AudioContextWrapper;
                    }
                }
                
                // Summary Functions
                window.getFingerprintingSummary = function() {
                    const breakdown = {};
                    const methodBreakdown = {};
                    const hashToTimestamp = {};
                    
                    window.fingerprintingEvents.forEach(event => {
                        // Count by type
                        breakdown[event.type] = (breakdown[event.type] || 0) + 1;
                        
                        // Count by method
                        const methodKey = `${event.type}.${event.method}`;
                        methodBreakdown[methodKey] = (methodBreakdown[methodKey] || 0) + 1;
                        
                        // Map hashes to timestamps for network correlation
                        hashToTimestamp[event.dataHash] = event.timestamp;
                    });
                    
                    return {
                        total: window.fingerprintingEvents.length,
                        breakdown: breakdown,
                        methodBreakdown: methodBreakdown,
                        hashToTimestamp: hashToTimestamp,
                        events: window.fingerprintingEvents,
                        system_type: 'inline_network_correlation_detector'
                    };
                };
                
                window.getFingerprintingDataForNetworkAnalysis = function() {
                    return {
                        events: window.fingerprintingEvents,
                        hashes: window.fingerprintingEvents.map(e => ({
                            hash: e.dataHash,
                            timestamp: e.timestamp,
                            type: e.type,
                            method: e.method
                        })),
                        timeWindow: {
                            start: window.fingerprintingEvents[0]?.timestamp || 0,
                            end: window.fingerprintingEvents[window.fingerprintingEvents.length - 1]?.timestamp || 0
                        }
                    };
                };
                
                // PostMessage instrumentation (browser-level exfil correlation)
                try {
                    const _origPM = Window.prototype.postMessage;
                    Window.prototype.postMessage = function(message, targetOrigin, transfer) {
                        try {
                            const dataStr = (typeof message === 'string') ? message : JSON.stringify(message).substring(0, 500);
                            const dataHash = simpleHash((dataStr || '').substring(0, 200));
                            logFingerprintingAttempt('postmessage', 'postMessage_call', dataHash, {
                                targetOrigin: targetOrigin || '*',
                                length: (dataStr || '').length
                            });
                        } catch (e) {}
                        return _origPM.apply(this, arguments);
                    };
                } catch (e) {}

                try {
                    window.addEventListener('message', function(ev) {
                        try {
                            const dataStr = (typeof ev.data === 'string') ? ev.data : JSON.stringify(ev.data).substring(0, 500);
                            const dataHash = simpleHash((dataStr || '').substring(0, 200));
                            logFingerprintingAttempt('postmessage', 'message_event', dataHash, {
                                origin: ev.origin || 'unknown',
                                length: (dataStr || '').length
                            });
                        } catch (e) {}
                    }, true);
                } catch (e) {}

                console.log('Inline Lightweight Fingerprinting Detection Loaded for Network Correlation');
            })();
        """)
        
        print("Inline fingerprinting detection script loaded")

    async def disable_fingerprinting_detection(self):
        """Disable fingerprinting detection temporarily"""
        try:
            await self.page.evaluate("""
                () => {
                    // Disable fingerprinting detection by clearing events
                    if (window.fingerprintingEvents) {
                        window.fingerprintingEvents = [];
                    }
                    // Disable detection temporarily
                    window.fingerprintingDetectionDisabled = true;
                    console.log('Fingerprinting detection DISABLED');
                }
            """)
            print("Fingerprinting detection temporarily DISABLED")
        except Exception as e:
            print(f"Could not disable fingerprinting detection: {e}")

    async def enable_fingerprinting_detection(self):
        """Re-enable fingerprinting detection"""
        try:
            await self.page.evaluate("""
                () => {
                    // Re-enable detection
                    window.fingerprintingDetectionDisabled = false;
                    // Clear any accumulated events from disabled period
                    if (window.fingerprintingEvents) {
                        window.fingerprintingEvents = [];
                    }
                    console.log('Fingerprinting detection ENABLED');
                }
            """)
            print("Fingerprinting detection RE-ENABLED")
        except Exception as e:
            print(f"Could not enable fingerprinting detection: {e}")

    async def _test_fingerprinting_detection(self):
        """Test if fingerprinting detection is working"""
        try:
            await asyncio.sleep(1)  # Wait for page to settle
            
            test_result = await self.page.evaluate("""
                () => {
                    // Test if our detection system is loaded
                    const hasSystem = typeof window.getFingerprintingSummary === 'function';
                    
                    if (hasSystem) {
                        // Trigger a few fingerprinting attempts to test detection
                        try {
                            // Test canvas fingerprinting detection
                            const canvas = document.createElement('canvas');
                            const ctx = canvas.getContext('2d');
                            ctx.fillText('test', 10, 10);
                            canvas.toDataURL();
                            
                            // Test navigator fingerprinting detection
                            const ua = navigator.userAgent;
                            const platform = navigator.platform;
                            
                            // Test screen fingerprinting detection
                            const width = screen.width;
                            const height = screen.height;
                            
                            const summary = window.getFingerprintingSummary();
                            return {
                                system_loaded: true,
                                test_detections: summary.total,
                                types_detected: Object.keys(summary.breakdown)
                            };
                        } catch (e) {
                            return {
                                system_loaded: true,
                                test_error: e.message
                            };
                        }
                    } else {
                        return {
                            system_loaded: false,
                            available_functions: Object.keys(window).filter(k => k.includes('fingerprint')).slice(0, 5)
                        };
                    }
                }
            """)
            
            if test_result['system_loaded']:
                print(f" Fingerprinting detection system verified - detected {test_result.get('test_detections', 0)} test attempts")
                if test_result.get('types_detected'):
                    print(f" Detection types: {', '.join(test_result['types_detected'])}")
            else:
                print(f" Fingerprinting detection system not found")
                print(f" Available functions: {test_result.get('available_functions', [])}")
            
        except Exception as e:
            print(f" Could not test fingerprinting detection: {e}")
    
    async def manual_interaction_pause(self, message="Manual interaction needed", timeout=300):
        """
        Pause execution for manual user interaction
        Args:
            message: Instructions for the user
            timeout: Maximum wait time in seconds
        """
        # Ensure page is scrolled to top for consent banners
        if hasattr(self, 'page') and self.page:
            try:
                await self.page.evaluate("window.scrollTo(0, 0)")
                await asyncio.sleep(1)  # Brief pause to let scroll complete
                print(" Scrolled to top to ensure consent banners are visible")
            except Exception as e:
                print(f" Could not scroll to top: {e}")
        
        print(f"\n {message}")
        print("   Press ENTER in terminal when ready to continue...")
        
        # Wait for user input with timeout
        try:
            await asyncio.wait_for(
                asyncio.to_thread(input), 
                timeout=timeout
            )
        except asyncio.TimeoutError:
            print(f" Timeout after {timeout}s, continuing automatically")
        
        print(" Continuing automation...")
    
    async def wait_for_video_start(self, timeout=30):
        """
        Detect when video starts playing and return timestamp
        """
        print(" Waiting for video to start playing...")
        
        start_time = time.time()
        
        # Wait for video element and check if playing
        try:
            await self.page.wait_for_selector("video", timeout=timeout * 1000)
            
            # Check if video is playing
            is_playing = await self.page.evaluate("""
                () => {
                    const videos = document.querySelectorAll('video');
                    for (let video of videos) {
                        if (!video.paused && video.currentTime > 0) {
                            return true;
                        }
                    }
                    return false;
                }
            """)
            
            if is_playing:
                video_start_time = time.time()
                print(f" Video started playing at {video_start_time}")
                return video_start_time
            else:
                print(" Video element found but not playing")
                return None
                
        except Exception as e:
            print(f" Error detecting video: {e}")
            return None
    
    async def get_page_info(self):
        """Get current page information"""
        if not self.page:
            return None
            
        return {
            'url': self.page.url,
            'title': await self.page.title(),
            'timestamp': time.time()
        }
    
    async def close(self):
        """Clean up browser resources"""
        print(" DEBUG: BrowserManager.close() called")
        if getattr(self, '_closed', False):
            print(" DEBUG: Already closed, returning early")
            return  # Already closed, prevent double cleanup
        
        print(" DEBUG: Setting _closed flag")
        self._closed = True
        
        try:
            if self.context:
                print(" DEBUG: Closing context")
                await self.context.close()
                self.context = None
                print(" DEBUG: Context closed")
        except Exception as e:
            print(f" DEBUG: Context close error: {e}")
            pass
            
        try:
            if self.browser:
                print(" DEBUG: Closing browser")
                await self.browser.close()
                self.browser = None
                print(" DEBUG: Browser closed")
        except Exception as e:
            print(f" DEBUG: Browser close error: {e}")
            pass
            
        try:
            if self.playwright:
                print(" DEBUG: Stopping playwright")
                await self.playwright.stop()
                self.playwright = None
                print(" DEBUG: Playwright stopped")
        except Exception as e:
            print(f" DEBUG: Playwright stop error: {e}")
            pass
        print(" DEBUG: BrowserManager.close() completed")

# Convenience function for quick testing
async def test_stealth_browser():
    """Quick test of stealth browser functionality"""
    browser = StealthBrowserManager()
    
    try:
        page = await browser.create_stealth_context()
        
        # Test anti-detection
        print(" Testing stealth capabilities...")
        await page.goto("https://bot.sannysoft.com/")
        
        await browser.manual_interaction_pause(
            "Check the bot detection results. Press ENTER when ready.", 
            timeout=60
        )
        
        page_info = await browser.get_page_info()
        print(f" Page info: {page_info}")
        
    finally:
        await browser.close()

if __name__ == "__main__":
    asyncio.run(test_stealth_browser())