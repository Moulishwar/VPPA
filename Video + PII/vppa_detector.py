#!/usr/bin/env python3
"""
VPPA (Video Privacy Protection Act) Violation Detector
Integrates video detection, fingerprinting monitoring, and network traffic analysis
to detect potential VPPA violations where video viewing data is shared with PII.

Usage: python vppa_detector.py  --target <target_url> --title <title_content> --login <login_url> (Optional) --video <video_url> (optional)
"""

import argparse
import asyncio
import json
import time
import sys
import signal
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any
from urllib.parse import urlparse

# Local imports
from src.browser_manager import StealthBrowserManager
from src.network_analyzer import VPPANetworkAnalyzer


# Required packages
try:
    from colorama import init, Fore, Style
    init(autoreset=True)
except ImportError:
    print("Missing colorama package. Install with: pip install colorama")
    sys.exit(1)

class VPPADetector:
    """
    Complete VPPA violation detection system that combines:
    - Video element detection and identification
    - Browser fingerprinting monitoring  
    - Network traffic capture via Playwright HAR
    - Manual interaction workflow
    - Temporal correlation analysis
    """
    
    def __init__(self, auth_state_file: str = None):
        # Check for authentication state
        self.auth_state_file = auth_state_file or "auth_states/multi_site_auth.json"
        self.has_auth_state = Path(self.auth_state_file).exists() if self.auth_state_file else False
        
        self.browser_manager = StealthBrowserManager(auth_state_file=self.auth_state_file if self.has_auth_state else None)
        self.network_analyzer = VPPANetworkAnalyzer()
        
        # Meta Pixel detector 
        try:
            from src.meta_pixel_detector import MetaPixelDetector
            self.meta_pixel_detector = MetaPixelDetector()
        except Exception as e:
            print(f" MetaPixelDetector not available: {e}")
            self.meta_pixel_detector = None
        self.meta_pixel_results = {}
        
        self.page = None
        self._meta_pixel_monitor_attached = False
        
        # Detection results
        self.video_data = {}
        self.fingerprinting_data = {}
        self.network_analysis = {}
        self.timestamps = {}
        self.vppa_violations = []
        
        # Configuration (directory remains for HAR only; no result writes)
        self.results_dir = Path("runs")
        self.results_dir.mkdir(exist_ok=True)
    
    def _get_domain_directory(self, url: str) -> Path:
        """Create and return domain-specific directory for results"""
        from urllib.parse import urlparse
        
        # Extract domain from URL
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        
        if domain.startswith('www.'):
            domain = domain[4:]
        
        domain_dir = self.results_dir / domain
        domain_dir.mkdir(exist_ok=True)
        
        return domain_dir
    
    async def _verify_authenticated_sessions(self):
        """Verify which sites are still logged in using multiple tabs"""
        if not self.has_auth_state or not self.page:
            return {}
            
        verification_sites = {
            'Facebook': 'https://www.facebook.com/me',
            'Google': 'https://myaccount.google.com/',
            'X': 'https://x.com/home', 
            'LinkedIn': 'https://www.linkedin.com/feed/',
            'Amazon': 'https://www.amazon.com/gp/yourstore/home'
        }
        
        login_status = {}
        auth_tabs = {}
        
        print(f" Opening {len(verification_sites)} tabs to verify authenticated sessions...")
        
        initial_page_count = len(self.page.context.pages)
        
        for site_name, check_url in verification_sites.items():
            try:
                print(f"   Opening {site_name} in new tab...")
                
                # Get current page count before opening new tab
                current_page_count = len(self.page.context.pages)
                
                # Use JavaScript to open new tab in the same window
                await self.page.evaluate(f'''
                    () => {{
                        window.open("{check_url}", "_blank");
                    }}
                ''')
                
                # Wait for the new tab to appear in the context
                new_tab = None
                for attempt in range(10):  # Try for up to 5 seconds
                    await asyncio.sleep(0.5)
                    all_pages = self.page.context.pages
                    
                    if len(all_pages) > current_page_count:
                        # Find the newest page that's not already tracked
                        for page in all_pages:
                            if page != self.page and page not in auth_tabs.values():
                                new_tab = page
                                break
                        if new_tab:
                            break
                
                if new_tab:
                    # Wait for navigation to complete
                    try:
                        await new_tab.wait_for_load_state('domcontentloaded', timeout=8000)
                    except:
                        pass  # Continue even if timeout
                    
                    current_url = new_tab.url
                    is_logged_in = not any(keyword in current_url.lower() for keyword in ['login', 'signin', 'auth'])
                    login_status[site_name] = is_logged_in
                    auth_tabs[site_name] = new_tab
                    
                    status_icon = "" if is_logged_in else ""
                    print(f"   {status_icon} {site_name}: {'Logged In' if is_logged_in else 'Not Logged In'}")
                else:
                    login_status[site_name] = False
                    print(f"    {site_name}: Could not create or find tab")
                
            except Exception as e:
                login_status[site_name] = False
                print(f"    {site_name}: Error checking status ({str(e)[:50]}...)")
        
        self.auth_tabs = auth_tabs
        
        logged_in_count = sum(1 for status in login_status.values() if status)
        total_tabs = len(self.page.context.pages)
        print(f" Authentication Summary: {logged_in_count}/{len(verification_sites)} sites logged in")
        print(f" Total browser tabs: {total_tabs} (main + {len(auth_tabs)} auth tabs)")
        
        # Bring main tab back to focus
        await self.page.bring_to_front()
        print(f" Main tab focused, authentication tabs remain open in background")
        
        return login_status
    
    async def detect_vppa_violations_with_login_flow(self, login_url: str, video_url: str, manual_interaction: bool = True, save_results: bool = False, max_total_time: int = 120) -> Dict[str, Any]:
        """Main VPPA detection workflow with login → video flow"""
        print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"{Fore.CYAN} LOGIN → VIDEO WORKFLOW STARTED{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f" Login URL: {login_url}")
        print(f" Video URL: {video_url}")
        print(f" Manual Interaction: {'Enabled' if manual_interaction else 'Disabled'}")
        print(f" Max Total Time: {max_total_time} seconds")
        print(f" 📊 HAR Filtering: Login traffic will be excluded from analysis")
        
        initial_results = None
        
        try:
            # Phase 1: Login → Video workflow (with timeout)
            async def login_workflow_with_timeout():
                return await self._run_login_video_workflow(login_url, video_url, manual_interaction, save_results)
            
            initial_results = await asyncio.wait_for(login_workflow_with_timeout(), timeout=max_total_time)
            
        except asyncio.TimeoutError:
            print(f"{Fore.RED} Login → Video workflow timed out after {max_total_time} seconds{Style.RESET_ALL}")
            initial_results = {"error": f"Workflow timed out after {max_total_time} seconds", "success": False}
        except Exception as e:
            print(f"{Fore.RED} Login → Video workflow Error: {str(e)}{Style.RESET_ALL}")
            initial_results = {"error": str(e), "success": False}
        finally:
            print(" DEBUG: Entering finally block for browser cleanup")
            # Browser cleanup (HAR file gets finalized here)
            try:
                if hasattr(self, 'browser_manager') and self.browser_manager and not getattr(self, '_cleaned_up', False):
                    print(" DEBUG: Starting browser cleanup")
                    self._cleaned_up = True  # Prevent multiple cleanups
                    
                    # Close auth tabs if they exist
                    if hasattr(self, 'auth_tabs') and self.auth_tabs:
                        print(f" Closing {len(self.auth_tabs)} authentication tabs...")
                        for site_name, tab in self.auth_tabs.items():
                            try:
                                await tab.close()
                            except Exception as e:
                                print(f"  Warning: Could not close {site_name} tab: {e}")
                    
                    await self.browser_manager.close()
                    print(f"\n{Fore.GREEN} Browser resources cleaned up{Style.RESET_ALL}")
                    print(" DEBUG: Browser cleanup completed")
                else:
                    print(" DEBUG: Browser cleanup skipped (already cleaned or no browser)")
                    
            except Exception as cleanup_error:
                print(f" DEBUG: Cleanup exception: {cleanup_error}")
                print(f"{Fore.YELLOW}  Cleanup warning: {cleanup_error}{Style.RESET_ALL}")
                pass
            print(" DEBUG: Exiting finally block")
        
        # Phase 2: Post-cleanup analysis (HAR file is now ready)
        if initial_results and initial_results.get('success') != False:
            print(f"\n{Fore.YELLOW} Step 8: Post-cleanup network traffic analysis...{Style.RESET_ALL}")
            try:
                await self._analyze_network_traffic(video_url, save_filtered=save_results)  # Use video_url for analysis
                print(" DEBUG: Network analysis completed")
                
                print(f"\n{Fore.YELLOW}  Step 9: Final VPPA violation analysis...{Style.RESET_ALL}")
                final_vppa_analysis = await self._analyze_vppa_violations(video_url)
                print(" DEBUG: Final VPPA analysis completed")
                
                # Generate final results
                results = self._compile_results(video_url, final_vppa_analysis)
                print(" DEBUG: Results compiled")
                
                # Optionally persist results
                if save_results:
                    await self._save_results(results, video_url)
                
                # Display summary
                self._display_vppa_summary(results)
                print(" DEBUG: Summary displayed")
                
                return results
                
            except Exception as post_cleanup_error:
                print(f"{Fore.RED} Post-cleanup analysis error: {str(post_cleanup_error)}{Style.RESET_ALL}")
                print(f"DEBUG: Post-cleanup error: {post_cleanup_error}")
                
                # Return partial results with error
                return {
                    'url': video_url,
                    'error': f"Post-cleanup analysis failed: {str(post_cleanup_error)}",
                    'initial_data': initial_results,
                    'success': False
                }
        
        print(" DEBUG: Returning initial results (no post-cleanup)")
        return initial_results or {"error": "No initial results", "success": False}

    async def detect_vppa_violations_with_login(self, login_url: str, video_url: str, manual_interaction: bool = True, save_results: bool = True, max_total_time: int = 120) -> Dict[str, Any]:
        """VPPA detection with Login → Video workflow"""
        print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"{Fore.CYAN} LOGIN → VIDEO WORKFLOW STARTED{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f" Login URL: {login_url}")
        print(f" Video URL: {video_url}")
        print(f" Manual Interaction: {'Enabled' if manual_interaction else 'Disabled'}")
        print(f" Max Total Time: {max_total_time} seconds")
        
        initial_results = None
        
        try:
            # Phase 1: Login workflow (with timeout)
            async def login_workflow_with_timeout():
                return await self._run_login_video_workflow(login_url, video_url, manual_interaction, save_results)
            
            initial_results = await asyncio.wait_for(login_workflow_with_timeout(), timeout=max_total_time)
            
        except asyncio.TimeoutError:
            print(f"{Fore.RED} Login → Video workflow timed out after {max_total_time} seconds{Style.RESET_ALL}")
            initial_results = {"error": f"Workflow timed out after {max_total_time} seconds", "success": False}
        except Exception as e:
            print(f"{Fore.RED} Login → Video workflow Error: {str(e)}{Style.RESET_ALL}")
            initial_results = {"error": str(e), "success": False}
        
        return initial_results or {"error": "Unknown workflow error", "success": False}
    
    async def detect_vppa_violations(self, url: str, manual_interaction: bool = True, save_results: bool = True, max_total_time: int = 120) -> Dict[str, Any]:
        """Main VPPA detection workflow"""
        print(f"\n{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f"{Fore.CYAN} VPPA VIOLATION DETECTION STARTED{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*80}{Style.RESET_ALL}")
        print(f" Target URL: {url}")
        print(f" Manual Interaction: {'Enabled' if manual_interaction else 'Disabled'}")
        print(f" Max Total Time: {max_total_time} seconds")
        
        initial_results = None
        
        try:
            # Phase 1: Browser-based detection (with timeout)
            async def detection_with_timeout():
                return await self._run_detection_workflow(url, manual_interaction, save_results)
            
            initial_results = await asyncio.wait_for(detection_with_timeout(), timeout=max_total_time)
            
        except asyncio.TimeoutError:
            print(f"{Fore.RED} VPPA Detection timed out after {max_total_time} seconds{Style.RESET_ALL}")
            initial_results = {"error": f"Detection timed out after {max_total_time} seconds", "success": False}
        except Exception as e:
            print(f"{Fore.RED} VPPA Detection Error: {str(e)}{Style.RESET_ALL}")
            initial_results = {"error": str(e), "success": False}
        finally:
            # Browser cleanup (HAR file gets finalized here)
            print(" DEBUG: Entering finally block")
            try:
                print(" DEBUG: Checking browser_manager existence")
                if hasattr(self, 'browser_manager') and self.browser_manager and not getattr(self, '_cleaned_up', False):
                    print(" DEBUG: Starting browser cleanup")
                    self._cleaned_up = True  # Prevent multiple cleanups
                    
                    # Close auth tabs if they exist
                    if hasattr(self, 'auth_tabs') and self.auth_tabs:
                        print(f" Closing {len(self.auth_tabs)} authentication tabs...")
                        for site_name, tab in self.auth_tabs.items():
                            try:
                                await tab.close()
                            except Exception as e:
                                print(f"  Warning: Could not close {site_name} tab: {e}")
                    
                    await self.browser_manager.close()
                    print(f"\n{Fore.GREEN} Browser resources cleaned up{Style.RESET_ALL}")
                    print(" DEBUG: Browser cleanup completed")
                else:
                    print(" DEBUG: Browser cleanup skipped (already cleaned or no browser)")
                    
            except Exception as cleanup_error:
                print(f" DEBUG: Cleanup exception: {cleanup_error}")
                print(f"{Fore.YELLOW}  Cleanup warning: {cleanup_error}{Style.RESET_ALL}")
                pass
            print(" DEBUG: Exiting finally block")
        
        # Phase 2: Post-cleanup analysis (HAR file is now ready)
        if initial_results and initial_results.get('success') != False:
            print(f"\n{Fore.YELLOW} Step 8: Post-cleanup network traffic analysis...{Style.RESET_ALL}")
            try:
                await self._analyze_network_traffic(initial_results['url'], save_filtered=save_results)
                print(" DEBUG: Network analysis completed")
                
                print(f"\n{Fore.YELLOW}  Step 9: Final VPPA violation analysis...{Style.RESET_ALL}")
                final_vppa_analysis = await self._analyze_vppa_violations(initial_results['url'])
                print(" DEBUG: Final VPPA analysis completed")
                
                # Generate final results
                results = self._compile_results(initial_results['url'], final_vppa_analysis)
                print(" DEBUG: Results compiled")
                
                # Optionally persist results
                if save_results:
                    await self._save_results(results, initial_results['url'])
                
                # Display summary
                self._display_vppa_summary(results)
                print(" DEBUG: Summary displayed")
                
                return results
                
            except Exception as post_cleanup_error:
                print(f"{Fore.RED} Post-cleanup analysis error: {str(post_cleanup_error)}{Style.RESET_ALL}")
                print(f" DEBUG: Post-cleanup error: {post_cleanup_error}")
                
                # Return partial results with error
                return {
                    'url': url,
                    'error': f"Post-cleanup analysis failed: {str(post_cleanup_error)}",
                    'initial_data': initial_results,
                    'success': False
                }
        
        print(" DEBUG: Returning initial results (no post-cleanup)")
        return initial_results or {"error": "No initial results", "success": False}
    
    async def _run_login_video_workflow(self, login_url: str, video_url: str, manual_interaction: bool, save_results: bool) -> Dict[str, Any]:
        """Internal login → video workflow without timeout wrapper"""
        try:
            # Step 1: Initialize stealth browser (single session for entire workflow)
            print(f"\n{Fore.YELLOW} Step 1: Initializing stealth browser for complete workflow...{Style.RESET_ALL}")
            print(" Using single browser session to maintain login state")
            
            # Use the main browser manager for entire workflow
            self.page = await self.browser_manager.create_stealth_context("firefox", video_url)  # HAR will use video URL domain
            self.timestamps['browser_start'] = time.time()
            
            # Attach Meta Pixel monitoring before any navigation (capture early fires)
            await self._attach_meta_pixel_monitoring_if_needed()
            
            # Step 2: Navigate to login page first (but HAR is recording to video domain)
            print(f"\n{Fore.YELLOW} Step 2: Loading login page (maintaining session)...{Style.RESET_ALL}")
            await self.page.goto(login_url, wait_until="domcontentloaded", timeout=45000)
            self.timestamps['login_page_load'] = time.time()
            print(f" Login page loaded: {await self.page.title()}")
            
            # Step 2.1: DISABLE fingerprinting detection for login phase
            await self.browser_manager.disable_fingerprinting_detection()
            
            # Step 2.5: Verify authenticated sessions (if using auth)
            if self.has_auth_state:
                print(f"\n{Fore.CYAN} Verifying authenticated sessions...{Style.RESET_ALL}")
                login_status = await self._verify_authenticated_sessions()
                logged_in_sites = [site for site, status in login_status.items() if status]
                
                if logged_in_sites:
                    print(f" Authenticated sessions active for: {', '.join(logged_in_sites)}")
                    print(" Enhanced cross-platform tracking detection enabled!")
                else:
                    print("  No authenticated sessions detected (sessions may have expired)")
                    print(" Run: python scripts/setup_multi_login.py to refresh sessions")
            
            # Step 3: Manual login phase (fingerprinting detection DISABLED)
            if manual_interaction:
                print(f"\n{Fore.YELLOW} Step 3: Login Phase (60s timeout){Style.RESET_ALL}")
                print(" Fingerprinting detection DISABLED during login")
                print(" HAR recording active but will be filtered to exclude login traffic")
                await self.browser_manager.manual_interaction_pause(
                    " LOGIN PHASE:\n"
                    "   Please complete the login process:\n"
                    "   • Enter your username/email\n"
                    "   • Enter your password\n"
                    "   • Handle any 2FA/captcha if required\n"
                    "   • Accept any terms/conditions\n"
                    "   • Wait for successful login\n"
                    "    Make sure you're fully logged in before continuing\n"
                    "    You have 60 seconds to complete login...\n"
                    "    Fingerprinting detection is DISABLED during login\n"
                    "    HAR recording will be filtered to exclude login traffic",
                    timeout=60
                )
                self.timestamps['login_complete'] = time.time()
                print(f" Login phase completed at timestamp: {self.timestamps['login_complete']}")
                print(f" HAR traffic before this timestamp will be filtered out")
            
            # Step 4: Navigate to video page (SAME browser session - login preserved!)
            print(f"\n{Fore.GREEN} Step 4: Navigating to video page (login state preserved)...{Style.RESET_ALL}")
            print(f" Navigating to video page: {video_url}")
            print(" Login state will be preserved in same browser session")
            # Robust navigation with retry if site auto-navigates elsewhere
            try:
                await self.page.goto(video_url, wait_until="domcontentloaded", timeout=45000)
            except Exception as nav_err:
                err_txt = str(nav_err)
                if "interrupted by another navigation" in err_txt or "Navigation to\"" in err_txt:
                    print(f" Navigation interrupted, retrying: {err_txt[:80]}...")
                    try:
                        await asyncio.sleep(1)
                        await self.page.wait_for_load_state('domcontentloaded', timeout=10000)
                    except Exception:
                        pass
                    try:
                        await self.page.goto(video_url, wait_until="domcontentloaded", timeout=45000)
                    except Exception as nav_err2:
                        print(f" Retry navigation failed: {str(nav_err2)[:120]}")
                else:
                    raise
            self.timestamps['video_page_load'] = time.time()
            print(f" Video page loaded: {await self.page.title()}")
            # Ensure monitoring attached (new page still same context)
            await self._attach_meta_pixel_monitoring_if_needed()
            
            # Step 4.1: RE-ENABLE fingerprinting detection for video analysis
            await self.browser_manager.enable_fingerprinting_detection()
            
            # Step 5: NOW start video detection and analysis
            print(f"\n{Fore.GREEN} Step 5: Starting video detection and analysis (HAR active, fingerprinting enabled)...{Style.RESET_ALL}")
            print(" Fingerprinting detection NOW ENABLED")
            print(" HAR recording active for video page analysis")
            
            # Continue with the normal detection workflow from here
            initial_results = await self._continue_detection_from_video_page(video_url, manual_interaction, save_results)
            
            # Return to main detection workflow for complete analysis
            return initial_results
            
        except Exception as e:
            print(f"{Fore.RED} Error in login → video workflow: {str(e)}{Style.RESET_ALL}")
            return {"error": str(e), "success": False}
        finally:
            # Close auth tabs if they exist
            if hasattr(self, 'auth_tabs') and self.auth_tabs:
                try:
                    print(" Closing authentication tabs...")
                    for site_name, tab in self.auth_tabs.items():
                        await tab.close()
                    print(f" Closed {len(self.auth_tabs)} authentication tabs")
                except Exception as e:
                    print(f"  Could not close auth tabs: {e}")
            
            # Close browser
            if hasattr(self, 'browser_manager') and self.browser_manager:
                try:
                    await self.browser_manager.close()
                except Exception as e:
                    print(f"  Browser cleanup error: {e}")
    
    def _filter_har_by_timestamp(self, har_path: str, start_timestamp: float) -> str:
        """
        Filter HAR file to only include requests after the specified timestamp
        Returns path to the filtered HAR file
        """
        try:
            with open(har_path, 'r', encoding='utf-8') as f:
                har_data = json.load(f)
        except Exception as e:
            print(f" Error reading HAR file: {e}")
            return har_path  # Return original if filtering fails
        
        # Convert start_timestamp to milliseconds (HAR uses milliseconds)
        start_time_ms = int(start_timestamp * 1000)
        
        # Filter entries
        original_entries = har_data.get('log', {}).get('entries', [])
        filtered_entries = []
        
        for entry in original_entries:
            # Get the start time of this request
            start_time = entry.get('startedDateTime')
            if start_time:
                # Parse the HAR timestamp (ISO 8601 format)
                try:
                    # Convert ISO timestamp to milliseconds
                    import datetime
                    dt = datetime.datetime.fromisoformat(start_time.replace('Z', '+00:00'))
                    entry_time_ms = int(dt.timestamp() * 1000)
                    
                    # Only include entries after our start timestamp
                    if entry_time_ms >= start_time_ms:
                        filtered_entries.append(entry)
                except Exception as e:
                    print(f" Warning: Could not parse timestamp {start_time}: {e}")
                    # Include entry if we can't parse timestamp (better safe than sorry)
                    filtered_entries.append(entry)
            else:
                # Include entry if no timestamp (better safe than sorry)
                filtered_entries.append(entry)
        
        # Create filtered HAR data (kept in-memory)
        filtered_har_data = har_data.copy()
        filtered_har_data['log']['entries'] = filtered_entries
        
        # File writing disabled; return original path and print counts
        print(f" 📊 HAR filtering complete (in-memory only):")
        print(f"    Original requests: {len(original_entries)}")
        print(f"    Filtered requests: {len(filtered_entries)}")
        print(f"    Excluded requests: {len(original_entries) - len(filtered_entries)}")
        return har_path
        
    async def _continue_detection_from_video_page(self, video_url: str, manual_interaction: bool, save_results: bool) -> Dict[str, Any]:
        """Continue VPPA detection from video page (used by login workflow)"""
        try:
            # Collect Meta Pixel results after load (monitoring was attached before nav)
            await self._collect_meta_pixel_results()
            # Step 5: Passive capture windows (no prompt)
            print(f"\n{Fore.YELLOW} Step 5: Passive capture after page load (10s){Style.RESET_ALL}")
            self.timestamps['passive_after_load_start'] = time.time()
            await asyncio.sleep(10)
            self.timestamps['passive_after_load_end'] = time.time()

            print(f"\n{Fore.CYAN} Monitoring network traffic during playback window (20s){Style.RESET_ALL}")
            self.timestamps['playback_monitor_start'] = time.time()
            await asyncio.sleep(20)
            self.timestamps['playback_monitor_end'] = time.time()
            # Ensure minimal video_data structure
            self.video_data = self.video_data or {
                'html5_videos': [],
                'iframe_videos': [],
                'background_videos': [],
                'custom_components': [],
                'total_videos': 0
            }
            
            # Step 7: Collect fingerprinting data
            print(f"\n{Fore.YELLOW} Step 7: Analyzing fingerprinting attempts...{Style.RESET_ALL}")
            await self._collect_fingerprinting_data(video_url)
            self.timestamps['fingerprinting_analysis'] = time.time()
            
            # Step 8: Initial VPPA violation analysis (without network data)
            print(f"\n{Fore.YELLOW}  Step 8: Initial VPPA analysis...{Style.RESET_ALL}")
            initial_vppa_analysis = await self._analyze_vppa_violations(video_url)
            self.timestamps['initial_vppa_analysis'] = time.time()
            
            return {'initial_analysis': initial_vppa_analysis, 'url': video_url, 'save_results': save_results, 'success': True}
            
        except Exception as e:
            print(f"{Fore.RED} Video page detection error: {str(e)}{Style.RESET_ALL}")
            return {"error": str(e), "success": False}
    
    async def _run_detection_workflow(self, url: str, manual_interaction: bool, save_results: bool) -> Dict[str, Any]:
        """Internal detection workflow without timeout wrapper"""
        try:
            # Step 1: Initialize stealth browser
            print(f"\n{Fore.YELLOW} Step 1: Initializing stealth browser...{Style.RESET_ALL}")
            self.page = await self.browser_manager.create_stealth_context("firefox", url)
            self.timestamps['browser_start'] = time.time()
            # Attach Meta Pixel monitoring before any navigation
            await self._attach_meta_pixel_monitoring_if_needed()
            
            # Step 2: Verify authenticated sessions BEFORE loading target (if using auth)
            if self.has_auth_state:
                print(f"\n{Fore.CYAN} Step 2: Verifying authenticated sessions...{Style.RESET_ALL}")
                login_status = await self._verify_authenticated_sessions()
                logged_in_sites = [site for site, status in login_status.items() if status]
                
                if logged_in_sites:
                    print(f" Authenticated sessions active for: {', '.join(logged_in_sites)}")
                    print(" Enhanced cross-platform tracking detection enabled!")
                else:
                    print("  No authenticated sessions detected (sessions may have expired)")
                    print(" Run: python scripts/setup_multi_login.py to refresh sessions")
                
                # Pause for user to press Enter before loading target
                print(f"\n{Fore.GREEN} Press Enter to continue to target page...{Style.RESET_ALL}")
                await self.browser_manager.manual_interaction_pause(
                    " AUTHENTICATION COMPLETE:\n"
                    "   • Facebook, Google, X, LinkedIn, Amazon tabs are open\n"
                    "   • All authenticated sessions verified\n"
                    "   • Ready to load target page for VPPA detection\n"
                    "   Press Enter to continue...",
                    timeout=300  # 5 minutes timeout
                )
                # Record timestamp when user pressed Enter (filter out auth traffic)
                self.timestamps['auth_complete'] = time.time()
                print(f" Authentication phase completed at timestamp: {self.timestamps['auth_complete']}")
                print(f" HAR traffic before this timestamp will be filtered out")
            
            # Step 3: Navigate to target page
            print(f"\n{Fore.YELLOW} Step 3: Loading target page...{Style.RESET_ALL}")
            await self.page.goto(url, wait_until="domcontentloaded", timeout=45000)
            self.timestamps['page_load'] = time.time()
            print(f" Page loaded: {await self.page.title()}")
            # Run Meta Pixel detector phases post-load
            await self._collect_meta_pixel_results()
            
            # Step 4: Manual interaction for consent/ads (60 second timeout)
            if manual_interaction:
                 print(f"\n{Fore.YELLOW} Step 4: Manual interaction - Consent & Setup (60s timeout){Style.RESET_ALL}")
                 await self.browser_manager.manual_interaction_pause(
                     " CONSENT & SETUP PHASE:\n"
                     "   Please handle any:\n"
                     "   • Accept/reject cookie consent (usually at top of page)\n"
                     "   • Close privacy banners (look for 'Accept', 'Reject', 'Close' buttons)\n"
                     "   • Dismiss any popups (X buttons or 'Continue')\n"
                     "   • Scroll down if needed to find videos\n"
                     "    Browser is now scrolled to top for better banner visibility\n"
                     "    You have 60 seconds to complete setup...",
                     timeout=60
                 )
                 self.timestamps['consent_complete'] = time.time()
            
            # Step 5-6: Passive capture (no prompt)
            print(f"\n{Fore.YELLOW} Step 5: Passive capture after page load (10s){Style.RESET_ALL}")
            self.timestamps['passive_after_load_start'] = time.time()
            await asyncio.sleep(10)
            self.timestamps['passive_after_load_end'] = time.time()

            print(f"\n{Fore.CYAN} Monitoring network traffic during playback window (20s){Style.RESET_ALL}")
            self.timestamps['playback_monitor_start'] = time.time()
            await asyncio.sleep(20)
            self.timestamps['playback_monitor_end'] = time.time()
            # Ensure minimal video_data structure
            self.video_data = self.video_data or {
                'html5_videos': [],
                'iframe_videos': [],
                'background_videos': [],
                'custom_components': [],
                'total_videos': 0
            }
            
            # Step 7: Collect fingerprinting data
            print(f"\n{Fore.YELLOW} Step 7: Analyzing fingerprinting attempts...{Style.RESET_ALL}")
            await self._collect_fingerprinting_data(url)
            self.timestamps['fingerprinting_analysis'] = time.time()
            
            # Step 8: Initial VPPA violation analysis (without network data)
            print(f"\n{Fore.YELLOW}  Step 8: Initial VPPA analysis...{Style.RESET_ALL}")
            initial_vppa_analysis = await self._analyze_vppa_violations(url)
            self.timestamps['initial_vppa_analysis'] = time.time()
            
            return {'initial_analysis': initial_vppa_analysis, 'url': url, 'save_results': save_results}
            
        except Exception as e:
            print(f"{Fore.RED} VPPA Detection Error: {str(e)}{Style.RESET_ALL}")
            return {"error": str(e), "success": False}
        # No finally block here - cleanup handled by outer function
    
    async def _detect_video_elements(self):
        """Deprecated: DOM video detection removed; keep minimal structure"""
        self.video_data = {
        'html5_videos': [],
                'iframe_videos': [],
                'background_videos': [],
                'custom_components': [],
        'total_videos': 0
    }  
    
    async def _basic_video_detection(self):
        """Deprecated"""
        self.video_data = {
            'html5_videos': [],
                'iframe_videos': [],
                'background_videos': [],
                'custom_components': [],
            'total_videos': 0
            }
    
    def _has_videos(self) -> bool:
        """Deprecated; retained for compatibility"""
        return False
    
    async def _display_detected_videos(self):
        """Deprecated"""
        return
    
    async def _run_meta_pixel_detection(self):
        """Run Meta Pixel detection on current page if detector is available"""
        if not self.meta_pixel_detector or not self.page:
            return {}
        try:
            self.meta_pixel_results = await self.meta_pixel_detector.detect_meta_pixels(self.page)
            return self.meta_pixel_results
        except Exception as e:
            print(f" Meta Pixel detection failed: {e}")
            return {}

    async def _attach_meta_pixel_monitoring_if_needed(self):
        """Attach Meta Pixel network monitoring BEFORE any navigation (once per page)."""
        try:
            if self.meta_pixel_detector and self.page and not self._meta_pixel_monitor_attached:
                await self.meta_pixel_detector.setup_network_monitoring(self.page)
                self._meta_pixel_monitor_attached = True
        except Exception as e:
            print(f" Warning: Meta Pixel monitor attach failed: {e}")

    async def _collect_meta_pixel_results(self):
        """Run detector phases and compile results (assumes monitoring already attached)."""
        if not self.meta_pixel_detector or not self.page:
            return {}
        try:
            interactions = await self.meta_pixel_detector.monitor_user_interactions(self.page)
            await asyncio.sleep(1.5)
            network = await self.meta_pixel_detector.detect_network_requests(self.page)
            js = await self.meta_pixel_detector.analyze_javascript_context(self.page)
            dom = await self.meta_pixel_detector.scan_dom_for_pixels(self.page)
            self.meta_pixel_results = self.meta_pixel_detector.compile_results([network, js, dom, interactions])
            print(f" Meta Pixel: detected={self.meta_pixel_results.get('meta_pixel_detected')} confidence={self.meta_pixel_results.get('confidence_score', 0)} ids={self.meta_pixel_results.get('pixel_ids', [])}")
            return self.meta_pixel_results
        except Exception as e:
            print(f" Meta Pixel phase collection failed: {e}")
            return {}

    async def _collect_fingerprinting_data(self, url: str):
        """Collect fingerprinting data from the focused fingerprinting system"""
        try:
            # Wait a moment for any final fingerprinting attempts
            await asyncio.sleep(2)
            
            # Try multiple methods to get fingerprinting data
            fingerprinting_summary = await self.page.evaluate("""
                () => {
                    // Method 1: Try the lightweight network correlation system
                    if (window.getFingerprintingSummary && typeof window.getFingerprintingSummary === 'function') {
                        const summary = window.getFingerprintingSummary();
                        const networkData = window.getFingerprintingDataForNetworkAnalysis ? 
                                           window.getFingerprintingDataForNetworkAnalysis() : {};
                        
                        return {
                            total: summary.total || 0,
                            breakdown: summary.breakdown || {},
                            methodBreakdown: summary.methodBreakdown || {},
                            hashToTimestamp: summary.hashToTimestamp || {},
                            events: summary.events || [],
                            system_type: 'network_correlation_detector',
                            networkData: networkData,
                            raw_data: window.fingerprintingEvents || [] // All events for correlation
                        };
                    }
                    
                    // Method 2: Try the advanced system
                    else if (window.fpDetector && typeof window.getFingerprintingReport === 'function') {
                        const report = window.getFingerprintingReport();
                        const compliance = window.checkVPPACompliance();
                        
                        const summary = report.summary || {};
                        const violations = report.violations || [];
                        const riskAssessment = report.riskAssessment || {};
                        
                        return {
                            total: summary.totalEvents || 0,
                            breakdown: summary.byType || {},
                            recent_entries: violations.slice(-10),
                            system_type: 'advanced_fingerprint_js',
                            advanced_data: {
                                risk_assessment: riskAssessment,
                                vppa_compliance: compliance,
                                third_party_domains: summary.thirdPartyDomains || [],
                                video_sessions: summary.videoSessions || 0,
                                pii_operations: riskAssessment.piiOperations || 0,
                                violations: violations
                            }
                        };
                    }
                    
                    // Method 3: Try legacy window.fingerprintingData
                    else if (window.fingerprintingData && Array.isArray(window.fingerprintingData)) {
                        const summary = {};
                        window.fingerprintingData.forEach(entry => {
                            const type = entry.type || 'unknown';
                            if (!summary[type]) summary[type] = 0;
                            summary[type]++;
                        });
                        
                        return {
                            total: window.fingerprintingData.length,
                            breakdown: summary,
                            recent_entries: window.fingerprintingData.slice(-10),
                            system_type: 'legacy_fingerprint_data',
                            raw_data: window.fingerprintingData
                        };
                    }
                    
                    // Method 4: Manual detection of common fingerprinting attempts
                    else {
                        const manualDetection = {
                            canvas_detected: document.querySelectorAll('canvas').length > 0,
                            webgl_detected: false,
                            audio_detected: false,
                            font_detected: false
                        };
                        
                        // Check for WebGL
                        const canvases = document.querySelectorAll('canvas');
                        for (let canvas of canvases) {
                            try {
                                if (canvas.getContext('webgl') || canvas.getContext('experimental-webgl')) {
                                    manualDetection.webgl_detected = true;
                                    break;
                                }
                            } catch (e) {
                                // Ignore errors
                            }
                        }
                        
                        return {
                            total: Object.values(manualDetection).filter(v => v === true).length,
                            breakdown: manualDetection,
                            recent_entries: [],
                            system_type: 'manual_detection',
                            error: 'No fingerprinting detection system found - using manual detection'
                        };
                    }
                }
            """)
            
            self.fingerprinting_data = fingerprinting_summary
            
            try:
                print(f" Fingerprinting analysis complete:")
                print(f"    Total attempts: {fingerprinting_summary['total']}")
                print(f"    System type: {fingerprinting_summary.get('system_type', 'unknown')}")
                
                # Enhanced breakdown display
                breakdown = fingerprinting_summary.get('breakdown', {})
                if breakdown:
                    print(f"    Detection breakdown:")
                    for fp_type, count in sorted(breakdown.items(), key=lambda x: x[1], reverse=True):
                        print(f"      • {fp_type}: {count}")
                
                # Show advanced data if available
                if 'advanced_data' in fingerprinting_summary:
                    advanced = fingerprinting_summary['advanced_data']
                    print(f"    VPPA violations: {len(advanced.get('violations', []))}")
                    print(f"    PII operations: {advanced.get('pii_operations', 0)}")
                    print(f"    Video sessions: {advanced.get('video_sessions', 0)}")
                    print(f"    Third-party domains: {len(advanced.get('third_party_domains', []))}")
                
                # Show stats if available
                if 'stats' in fingerprinting_summary:
                    stats = fingerprinting_summary['stats']
                    print(f"     Detection timeframe: {stats.get('startTime', 'unknown')} to {stats.get('lastEntry', {}).get('timestamp', 'unknown')}")
                    
                    # Show top fingerprinting methods
                    method_breakdown = stats.get('methodBreakdown', {})
                    if method_breakdown:
                        top_methods = sorted(method_breakdown.items(), key=lambda x: x[1], reverse=True)[:5]
                        print(f"    Top methods:")
                        for method, count in top_methods:
                            print(f"      • {method}: {count}")
                
                # Show error if any
                if 'error' in fingerprinting_summary:
                    print(f"     {fingerprinting_summary['error']}")
                
            except Exception as e:
                print(f" Fingerprinting summary error: {e}")
                
                breakdown = fingerprinting_summary.get('breakdown', {})
                if breakdown:
                    for fp_type, count in breakdown.items():
                        print(f"   • {fp_type}: {count}")
        
        except Exception as e:
            print(f" Fingerprinting data collection failed: {e}")
            # Fallback fingerprinting data
            self.fingerprinting_data = {
                'total': 0,
                'breakdown': {},
                'recent_entries': [],
                'system_type': 'collection_failed',
                'error': str(e)
            }
    
    async def _analyze_network_traffic(self, url: str, save_filtered: bool = False):
        """Analyze captured network traffic for VPPA violations"""
        try:
            # Find the most recent HAR file for this session (check domain directory first)
            domain_dir = self._get_domain_directory(url)
            har_files = list(domain_dir.glob("*.har"))
            
            # Fallback to main directory if no HAR files in domain directory
            if not har_files:
                har_files = list(self.results_dir.glob("*.har"))
            if not har_files:
                print("  No HAR files found for network analysis")
                self.network_analysis = {
                    'error': 'No HAR files found',
                    'total_requests': 0,
                    'vppa_violations': []
                }
                return
            
            # Use the most recent HAR file
            latest_har = max(har_files, key=lambda p: p.stat().st_mtime)
            print(f" Analyzing HAR file: {latest_har.name}")
            
            # Load HAR JSON
            try:
                with open(latest_har, 'r', encoding='utf-8') as f:
                    har_data = json.load(f)
            except Exception as e:
                print(f"  Failed to read HAR file: {e}")
                self.network_analysis = { 'error': str(e), 'total_requests': 0, 'vppa_violations': [] }
                return

            # Filter entries in-memory if login timestamp present
            filter_timestamp = None
            if hasattr(self, 'timestamps'):
                if 'login_complete' in self.timestamps:
                    filter_timestamp = self.timestamps['login_complete']
                    print(f" Filtering HAR in-memory to exclude login traffic (before timestamp: {filter_timestamp})")
                elif 'auth_complete' in self.timestamps:
                    filter_timestamp = self.timestamps['auth_complete']
                    print(f" Filtering HAR in-memory to exclude authentication traffic (before timestamp: {filter_timestamp})")
            
            if filter_timestamp:
                try:
                    start_time_ms = int(filter_timestamp * 1000)
                    entries = har_data.get('log', {}).get('entries', [])
                    filtered = []
                    import datetime as _dt
                    for entry in entries:
                        ts = entry.get('startedDateTime')
                        if not ts:
                            filtered.append(entry)
                            continue
                        try:
                            dt = _dt.datetime.fromisoformat(ts.replace('Z', '+00:00'))
                            if int(dt.timestamp() * 1000) >= start_time_ms:
                                filtered.append(entry)
                        except Exception:
                            filtered.append(entry)
                    if 'log' in har_data and isinstance(har_data['log'], dict):
                        har_data['log']['entries'] = filtered

                    # Optionally persist filtered HAR file alongside results
                    if save_filtered:
                        try:
                            out_path = domain_dir / f"filtered_{latest_har.name}"
                            with open(out_path, 'w', encoding='utf-8') as f:
                                json.dump(har_data, f, ensure_ascii=False)
                            print(f" Saved filtered HAR to: {out_path}")
                        except Exception as save_e:
                            print(f"  Warning: Failed to save filtered HAR: {save_e}")
                except Exception as e:
                    print(f"  In-memory filter failed: {e} — analyzing full HAR")

            # Set analyzer context and run analysis without writing files
            self.network_analyzer.set_main_domain(url)
            if hasattr(self, 'video_title') and self.video_title:
                self.network_analyzer.set_target_video_title(self.video_title)
            if hasattr(self, 'fingerprinting_data') and self.fingerprinting_data:
                browser_events = self.fingerprinting_data.get('raw_data', [])
                if browser_events:
                    self.network_analyzer.set_browser_fingerprinting_events(browser_events)
            
            print(f" Running network analysis (in-memory)...")
            self.network_analysis = self.network_analyzer.analyze_har_data(har_data)
            
            print(f" Enhanced network analysis complete:")
            print(f"    Total requests: {self.network_analysis.get('total_requests', 0)}")
            print(f"    Video requests: {self.network_analysis.get('video_requests', 0)}")
            print(f"    PII requests: {self.network_analysis.get('pii_requests', 0)}")
            print(f"    Fingerprinting requests: {self.network_analysis.get('fingerprinting_requests', 0)}")
            print(f"    Browser correlations: {self.network_analysis.get('fingerprinting_correlations', 0)}")
            print(f"    Tracking requests: {self.network_analysis.get('tracking_requests', 0)}")
            print(f"    VPPA violations: {len(self.network_analysis.get('vppa_violations', []))}")

            if save_filtered:
                try:
                    na_path = domain_dir / f"network_analysis_{latest_har.stem}.json"
                    with open(na_path, 'w', encoding='utf-8') as f:
                        json.dump(self.network_analysis, f, ensure_ascii=False, indent=2)
                    print(f" Saved network analysis to: {na_path}")
                except Exception as save_e:
                    print(f"  Warning: Failed to save network analysis: {save_e}")
            
        except Exception as e:
            print(f" Network analysis failed: {e}")
            self.network_analysis = {
                'error': str(e),
                'total_requests': 0,
                'vppa_violations': []
            }
    
    async def _analyze_vppa_violations(self, url: str) -> Dict[str, Any]:
        """
        Analyze detected data for VPPA violations
        
        VPPA violations occur when:
        1. Video viewing data (titles, IDs, URLs, viewing behavior) is disclosed
        2. Along with PII (including browser fingerprinting data)  
        3. To third parties (not the video publisher)
        """
        analysis = {
            'has_videos': self._has_videos(),
            'has_fingerprinting': self.fingerprinting_data['total'] > 0,
            'video_titles_detected': [],
            'video_identifiers_detected': [],
            'pii_types_detected': list(self.fingerprinting_data['breakdown'].keys()),
            'potential_violations': [],
            'risk_level': 'UNKNOWN'
        }
        
        # Extract video viewing data
        for component in self.video_data['custom_components']:
            if component.get('title'):
                analysis['video_titles_detected'].append(component['title'])
            if component.get('videoId'):
                analysis['video_identifiers_detected'].append(component['videoId'])
        
        for iframe in self.video_data['iframe_videos']:
            if iframe.get('title'):
                analysis['video_titles_detected'].append(iframe['title'])
        
        for video in self.video_data['html5_videos']:
            if video.get('title'):
                analysis['video_titles_detected'].append(video['title'])
        
        # Incorporate network analysis findings
        network_violations = self.network_analysis.get('vppa_violations', [])
        network_risk = self.network_analysis.get('risk_assessment', {})
        
        analysis['network_violations'] = network_violations
        analysis['network_risk_level'] = network_risk.get('level', 'UNKNOWN')
        
        # Add network violations to potential violations list
        for violation in network_violations:
            analysis['potential_violations'].append(
                f"{violation['type']}: {violation['description']}"
            )
        
        # Assess combined VPPA violation risk (browser + network)
        browser_risk_score = 0
        if analysis['has_videos'] and analysis['has_fingerprinting']:
            if self.fingerprinting_data['total'] > 100:
                browser_risk_score = 3
                analysis['potential_violations'].append(
                    f"Extensive fingerprinting ({self.fingerprinting_data['total']} attempts) on video page"
                )
            elif self.fingerprinting_data['total'] > 50:
                browser_risk_score = 2
                analysis['potential_violations'].append(
                    f"Moderate fingerprinting ({self.fingerprinting_data['total']} attempts) on video page"
                )
            else:
                browser_risk_score = 1
        elif analysis['has_videos']:
            browser_risk_score = 1
            analysis['potential_violations'].append("Video content present but limited PII collection detected")
        elif analysis['has_fingerprinting']:
            browser_risk_score = 1
            analysis['potential_violations'].append("PII collection detected but no video content found")
        
        # Combine browser and network risk scores
        network_risk_score = network_risk.get('score', 0)
        total_risk_score = browser_risk_score + network_risk_score
        
        # Determine final risk level
        if total_risk_score >= 6:
            analysis['risk_level'] = 'CRITICAL'
        elif total_risk_score >= 4:
            analysis['risk_level'] = 'HIGH'
        elif total_risk_score >= 2:
            analysis['risk_level'] = 'MEDIUM'
        elif total_risk_score >= 1:
            analysis['risk_level'] = 'LOW'
        else:
            analysis['risk_level'] = 'MINIMAL'
        
        return analysis
    
    async def _analyze_initial_vppa_violations(self, url: str) -> Dict[str, Any]:
        """
        Initial VPPA analysis using only browser-detected data (before network analysis)
        """
        analysis = {
            'has_videos': self._has_videos(),
            'has_fingerprinting': self.fingerprinting_data['total'] > 0,
            'video_titles_detected': [],
            'video_identifiers_detected': [],
            'pii_types_detected': list(self.fingerprinting_data['breakdown'].keys()),
            'potential_violations': [],
            'risk_level': 'UNKNOWN',
            'analysis_stage': 'INITIAL_BROWSER_ONLY'
        }
        
        # Extract video viewing data
        for component in self.video_data['custom_components']:
            if component.get('title'):
                analysis['video_titles_detected'].append(component['title'])
            if component.get('videoId'):
                analysis['video_identifiers_detected'].append(component['videoId'])
        
        for iframe in self.video_data['iframe_videos']:
            if iframe.get('title'):
                analysis['video_titles_detected'].append(iframe['title'])
        
        for video in self.video_data['html5_videos']:
            if video.get('title'):
                analysis['video_titles_detected'].append(video['title'])
        
        # Initial risk assessment (browser-only)
        if analysis['has_videos'] and analysis['has_fingerprinting']:
            if self.fingerprinting_data['total'] > 100:
                analysis['risk_level'] = 'HIGH'
                analysis['potential_violations'].append(
                    f"Extensive fingerprinting ({self.fingerprinting_data['total']} attempts) on video page"
                )
            elif self.fingerprinting_data['total'] > 50:
                analysis['risk_level'] = 'MEDIUM'
                analysis['potential_violations'].append(
                    f"Moderate fingerprinting ({self.fingerprinting_data['total']} attempts) on video page"
                )
            else:
                analysis['risk_level'] = 'LOW'
        elif analysis['has_videos']:
            analysis['risk_level'] = 'LOW'
            analysis['potential_violations'].append("Video content present but limited PII collection detected")
        elif analysis['has_fingerprinting']:
            analysis['risk_level'] = 'LOW'
            analysis['potential_violations'].append("PII collection detected but no video content found")
        else:
            analysis['risk_level'] = 'MINIMAL'
        
        return analysis
    
    def _categorize_vppa_violations(self, violations: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Categorize VPPA violations by severity levels with detailed evidence"""
        level_1_violations = []  # Video + Email/Phone/Geolocation
        level_2_violations = []  # Video + IP/Fingerprint
        level_3_violations = []  # Video + Tracking Identifier
        
        for violation in violations:
            if violation.get('type') != 'BOTH_VIDEO_PII_DISCLOSURE':
                continue
                
            # Check for Level 1: Email, Phone, Geolocation, or Known PII
            evidence = violation.get('evidence', {})
            pii_types = evidence.get('pii_types', [])
            known_pii_types = evidence.get('known_pii_types', [])
            channels = violation.get('channels', [])
            video_evidence = evidence.get('video_evidence', {})

            # Determine identity strength: require strong identity for Level 1 and 2
            def _has_strong_identity(ve: dict) -> bool:
                try:
                    if not isinstance(ve, dict):
                        return False
                    # identity_signals is a list of lists (or a flat list); any non-empty counts
                    id_sigs = ve.get('identity_signals', [])
                    has_id_sigs = False
                    if isinstance(id_sigs, list):
                        has_id_sigs = any(
                            (isinstance(s, list) and len(s) > 0) or (isinstance(s, str) and s.strip())
                            for s in id_sigs
                        )
                    # Keys that constitute strong identity on their own
                    strong_keys = {
                        'target_webpage_url', 'target_video_url', 'target_video_url_encoded',
                        'og_title', 'twitter_title', 'jsonld_video_name',
                        'target_webpage_url_inferred'  # inferred from POST form
                    }
                    has_strong_key = any(k in ve for k in strong_keys)

                    # Treat non-generic, human-readable video_title as strong identity
                    has_strong_title = False
                    vt = ve.get('video_title')
                    titles = []
                    if isinstance(vt, list):
                        titles = [t for t in vt if isinstance(t, str)]
                    elif isinstance(vt, str):
                        titles = [vt]

                    def _non_generic_title(s: str) -> bool:
                        s2 = (s or '').strip().lower()
                        if not s2 or s2 in {'title', 'video', 'untitled', 'none', 'n/a', 'na', 'null', 'undefined', 'youtube', 'pixels'}:
                            return False
                        return len(s2) >= 6

                    if titles:
                        has_strong_title = any(_non_generic_title(t) for t in titles)

                    return has_id_sigs or has_strong_key or has_strong_title
                except Exception:
                    return False
            
            # Check for known PII types (user's personal identifiers) - automatic Level 1
            has_known_pii = len(known_pii_types) > 0
            
            has_level_1 = any(pii_type in ['email', 'phone', 'geolocation'] for pii_type in pii_types) or has_known_pii
            # Treat browser_fingerprinting as Level 2 as well
            has_level_2 = any(pii_type in ['ip_address', 'fingerprint', 'browser_fingerprinting'] for pii_type in pii_types)
            has_level_3 = 'tracking_identifier' in pii_types

            # Demote generic placeholder-only titles to Level 3 (unless stronger identity also present)
            try:
                def _is_generic_title_str(s: str) -> bool:
                    s2 = (s or '').strip().lower()
                    return s2 in {'title', 'video', 'untitled', 'none', 'n/a', 'na', 'null', 'undefined'} or len(s2) < 6

                generic_only_title = False
                # Collect detected titles from aggregated video_evidence
                titles = []
                vt = video_evidence.get('video_title') if isinstance(video_evidence, dict) else None
                if isinstance(vt, list):
                    titles.extend(vt)
                elif isinstance(vt, str):
                    titles.append(vt)
                # Also look for contextual detected titles list if present
                ctx_methods = evidence.get('video_evidence', {}).get('detection_methods') if isinstance(evidence.get('video_evidence', {}), dict) else None
                
                all_generic = bool(titles) and all(_is_generic_title_str(t) for t in titles)
                # Check for any stronger identity evidence
                has_strong_identity = _has_strong_identity(video_evidence)
                generic_only_title = all_generic and not has_strong_identity

                if generic_only_title:
                    # Force Level 3 by clearing L1/L2 flags
                    has_level_1 = False
                    has_level_2 = False
                    has_level_3 = True
            except Exception:
                pass

            # Enforce strong identity for Level 1 and Level 2
            if not _has_strong_identity(video_evidence):
                has_level_1 = False
                has_level_2 = False
                # Allow weak identity to count for Level 3 per policy
                if not has_level_3:
                    has_level_3 = True

            # Promote Facebook-specific identifiers to Level 2 (e.g., c_user, known FB test UID)
            try:
                if isinstance(pii_types, dict):
                    fb_uid = ''  # Add C_user ID here / Detection works without it as well
                    ti_entries = pii_types.get('tracking_identifier', []) or []
                    for ent in ti_entries:
                        ent_s = str(ent)
                        ent_l = ent_s.lower()
                        if 'c_user' in ent_l or fb_uid in ent_s:
                            # Guard against generic-only titles: only promote if strong identity or L1 PII present
                            def _is_generic_title_str(s: str) -> bool:
                                s2 = (s or '').strip().lower()
                                return s2 in {'title', 'video', 'untitled', 'none', 'n/a', 'na', 'null', 'undefined'} or len(s2) < 6
                            titles = []
                            vt = video_evidence.get('video_title') if isinstance(video_evidence, dict) else None
                            if isinstance(vt, list):
                                titles.extend(vt)
                            elif isinstance(vt, str):
                                titles.append(vt)
                            all_generic = bool(titles) and all(_is_generic_title_str(t) for t in titles)
                            strong_keys = {'target_webpage_url','target_video_url','target_video_url_encoded','og_title','twitter_title','jsonld_video_name'}
                            has_strong_identity = isinstance(video_evidence, dict) and any(k in video_evidence for k in strong_keys)
                            # Final rule per requirement:
                            # - c_user + actual title => Level 2
                            # - c_user + generic-only title => Level 3 (do not promote)
                            # - both present => Level 2
                            if not (all_generic and not has_strong_identity and not has_level_1):
                                has_level_2 = True
                                break
            except Exception:
                pass

            # Promote Meta Pixel title+identifier cases to Level 2 (unless Level 1 already)
            try:
                is_meta_pixel = 'meta_pixel_network' in channels
                video_title_present = bool(video_evidence.get('video_title'))
                if not video_title_present:
                    # Also treat VPPA contextual detection as title evidence
                    video_title_present = bool(any(k in video_evidence for k in ['target_webpage_url', 'target_video_url']))
                if is_meta_pixel and video_title_present and ('tracking_identifier' in pii_types):
                    has_level_2 = True
                    # Do not unset level_3; precedence handled below
            except Exception:
                pass

            # Promote fingerprint + tracking_identifier combo to Level 2
            try:
                if isinstance(pii_types, dict):
                    has_fp = bool(pii_types.get('fingerprint')) or bool(pii_types.get('fingerprint_parameter'))
                    has_tid = bool(pii_types.get('tracking_identifier'))
                    if has_fp and has_tid:
                        has_level_2 = True
            except Exception:
                pass
            
            # Create violation summary
            violation_summary = {
                'domain': violation.get('domain'),
                'description': violation.get('description'),
                'video_requests': violation.get('video_requests', 0),
                'pii_requests': violation.get('pii_requests', 0),
                'evidence': {
                    'video_urls': evidence.get('video_urls', [])[:3],  # First 3 URLs
                    'pii_types': pii_types,
                    'known_pii_types': known_pii_types,
                    'video_evidence': evidence.get('video_evidence', {})
                }
            }
            
            # Categorize by priority (Level 1 > Level 2 > Level 3 > Uncategorized)
            if has_level_1:
                level_1_violations.append(violation_summary)
            elif has_level_2:
                level_2_violations.append(violation_summary)
            elif has_level_3:
                level_3_violations.append(violation_summary)
            else:
                level_3_violations.append(violation_summary)
        
        return {
            'level_1_count': len(level_1_violations),
            'level_2_count': len(level_2_violations),
            'level_3_count': len(level_3_violations),
            'total_violations': len(level_1_violations) + len(level_2_violations) + len(level_3_violations),
            'level_1_violations': level_1_violations,
            'level_2_violations': level_2_violations,
            'level_3_violations': level_3_violations
        }
    
    def _compile_results(self, url: str, vppa_analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Compile all detection results into final report"""
        # Get network analysis data
        network_analysis = self.network_analysis or {}
        network_violations = network_analysis.get('vppa_violations', [])
        
        # Build extra tracker/pixel summary
        tracker_pixel_summary = {
            'meta_pixel_detected': bool(self.meta_pixel_results.get('meta_pixel_detected')) if hasattr(self, 'meta_pixel_results') else False,
            'meta_pixel_confidence': self.meta_pixel_results.get('confidence_score', 0) if hasattr(self, 'meta_pixel_results') else 0,
            'meta_pixel_ids': self.meta_pixel_results.get('pixel_ids', []) if hasattr(self, 'meta_pixel_results') else [],
            'other_pixels_detected': len(getattr(self.network_analyzer, 'tracking_requests', [])) - len(getattr(self.network_analyzer, 'video_requests', [])),
            'cname_cloaked_domains': len({r['domain'] for r in getattr(self.network_analyzer, 'cname_cloaked_requests', [])})
        }

        # Aggregate disclosure channels across violations
        channels_counter = {}
        if self.network_analysis and 'vppa_violations' in self.network_analysis:
            for v in self.network_analysis['vppa_violations']:
                for ch in v.get('channels', []):
                    channels_counter[ch] = channels_counter.get(ch, 0) + 1
        
        # Calculate disclosure breakdown from network analysis
        both_count = len([v for v in network_violations if v.get('type') == 'BOTH_VIDEO_PII_DISCLOSURE'])
        video_only_count = len([v for v in network_violations if v.get('type') == 'VIDEO_ONLY_DISCLOSURE'])
        pii_only_count = len([v for v in network_violations if v.get('type') == 'PII_ONLY_DISCLOSURE'])
        
        # Categorize VPPA violations by level
        vppa_violations = self._categorize_vppa_violations(network_violations)
        
        # Validate that total violations match both_count
        total_violations = vppa_violations.get('total_violations', 0)
        if total_violations != both_count:
            print(f"  Warning: VPPA violation count mismatch - Expected: {both_count}, Found: {total_violations}")
            # Adjust level_3_count to match both_count
            current_total = vppa_violations['level_1_count'] + vppa_violations['level_2_count'] + vppa_violations['level_3_count']
            if current_total < both_count:
                vppa_violations['level_3_count'] += (both_count - current_total)
            vppa_violations['total_violations'] = both_count
        
        return {
            'url': url, # Will be set if available
            'detection_summary': {
                #'videos_detected': getattr(self, 'video_data', {}).get('total_videos', 0),
                'fingerprinting_attempts': self.fingerprinting_data['total'],
                'fingerprinting_requests': self.network_analysis.get('fingerprinting_requests', 0),
                'fingerprinting_correlations': self.network_analysis.get('fingerprinting_correlations', 0),
                'network_requests': self.network_analysis.get('total_requests', 0),
                'network_violations': len(self.network_analysis.get('vppa_violations', [])),
                'tracker_pixel_summary': tracker_pixel_summary,
                'disclosure_channels': channels_counter,
                'disclosure_breakdown': {
                    'both_count': both_count,
                    'video_only_count': video_only_count,
                    'pii_only_count': pii_only_count
                },
                'vppa_violations': vppa_violations
            },
            'success': True
        }
    
    async def _save_results(self, results: Dict[str, Any], url: str):
        """Persist results JSON to runs/<domain>/vppa_detection_<domain>_<timestamp>.json (domain normalized like HAR)."""
        try:
            import json
            import re
            from datetime import datetime

            # Use the same domain directory logic as HAR files
            base_dir = self._get_domain_directory(url)

            ts = int(datetime.now().timestamp())
            # Derive a consistent domain label for filename from the base_dir name
            safe_domain = re.sub(r'[^A-Za-z0-9_.-]', '_', base_dir.name)
            filename = f"vppa_detection_{safe_domain}_{ts}.json"
            out_path = base_dir / filename

            with open(out_path, 'w', encoding='utf-8') as f:
                json.dump(results, f, ensure_ascii=False, indent=2)
            print(f" Results saved to: {out_path}")
        except Exception as e:
            print(f" Warning: Failed to save results: {e}")
    
    def _display_vppa_summary(self, results: Dict[str, Any]):
        """Display final VPPA detection summary"""
        
        print(f"\n{Fore.GREEN}{'='*80}{Style.RESET_ALL}")
        print(f"{Fore.GREEN} VPPA DETECTION SUMMARY{Style.RESET_ALL}")
        print(f"{Fore.GREEN}{'='*80}{Style.RESET_ALL}")
        
        # Enhanced detection summary
        print(f"\n Enhanced Detection Results:")
        print(f"    Fingerprinting attempts: {results['detection_summary']['fingerprinting_attempts']}")
        print(f"    Fingerprinting requests: {results['detection_summary'].get('fingerprinting_requests', 0)}")
        print(f"    Browser-network correlations: {results['detection_summary'].get('fingerprinting_correlations', 0)}")
        print(f"    Network requests analyzed: {results['detection_summary']['network_requests']}")
        print(f"    Network violations found: {results['detection_summary']['network_violations']}")
        
        # Display disclosure breakdown
        breakdown = results['detection_summary']['disclosure_breakdown']
        print(f"    Disclosure breakdown:")
        print(f"       Both Video+PII: {breakdown['both_count']}")
        print(f"       Video Only: {breakdown['video_only_count']}")
        print(f"       PII Only: {breakdown['pii_only_count']}")
        
        # Display VPPA violation levels
        vppa_violations = results['detection_summary'].get('vppa_violations', {})
        if vppa_violations:
            total_violations = vppa_violations.get('total_violations', 0)
            print(f"    VPPA Violation Levels (Total: {total_violations}):")
            print(f"       Level 1 (Video + Email/Phone/Geo): {vppa_violations.get('level_1_count', 0)}")
            print(f"       Level 2 (Video + IP/Fingerprint): {vppa_violations.get('level_2_count', 0)}")
            print(f"       Level 3 (Video + Tracking ID): {vppa_violations.get('level_3_count', 0)}")
            
            # Show sample violations for each level
            if vppa_violations.get('level_1_violations'):
                print(f"\n Level 1 Violations (Sample):")
                for i, violation in enumerate(vppa_violations['level_1_violations'][:3]):
                    print(f"   {i+1}. {violation['domain']} - {violation['description']}")
            
            if vppa_violations.get('level_2_violations'):
                print(f"\n Level 2 Violations (Sample):")
                for i, violation in enumerate(vppa_violations['level_2_violations'][:3]):
                    print(f"   {i+1}. {violation['domain']} - {violation['description']}")
            
            if vppa_violations.get('level_3_violations'):
                print(f"\n Level 3 Violations (Sample):")
                for i, violation in enumerate(vppa_violations['level_3_violations'][:3]):
                    print(f"   {i+1}. {violation['domain']} - {violation['description']}")
        
        # Display domain activity summary (condensed)
        if 'all_domains_frequency' in breakdown and breakdown['all_domains_frequency']:
            total_domains = len(breakdown['all_domains_frequency'])
            total_requests = sum(breakdown['all_domains_frequency'].values())
            print(f"\n Domain Activity: {total_domains} domains, {total_requests} total requests")
        
        # Display violation summary (removed verbose domain listing)
        if breakdown.get('both_domains'):
            both_count = len(breakdown['both_domains'])
            print(f"\n Both Video+PII: {both_count} domains")
        
        if breakdown.get('video_only_domains'):
            video_only_count = len(breakdown['video_only_domains'])
            print(f"\n Video-Only: {video_only_count} domains")
        
        if breakdown.get('pii_only_domains'):
            pii_only_count = len(breakdown['pii_only_domains'])
            print(f"\n PII-Only: {pii_only_count} domains")
        
        # Recommendations
        print(f"\n Recommendations:")
        total_violations = vppa_violations.get('total_violations', 0) if vppa_violations else 0
        if total_violations > 10:
            print("    Further investigation recommended")
            print("    Analyze network traffic for third-party data sharing")
            print("    Review privacy policy for video data disclosures")
        elif total_violations > 0:
            print("     Some VPPA violations detected, monitor for changes")
        else:
            print("    Minimal VPPA risk detected")
        
        print(f"\n{Fore.GREEN} VPPA Detection Complete{Style.RESET_ALL}")

async def main():
    """Main function with command-line interface"""
    
    # Set up signal handler for graceful shutdown
    def signal_handler(signum, frame):
        print(f"\n{Fore.YELLOW}  Received interrupt signal, shutting down gracefully...{Style.RESET_ALL}")
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    parser = argparse.ArgumentParser(
        description='VPPA Violation Detection System (Login → Video workflow only)',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='Example: python vppa_detector.py --login "https://profile.theguardian.com/signin" --target "https://www.theguardian.com/world/video/2025/jun/03/god-gave-us-israel-all-of-it-along-the-green-line-episode-1-video" --title "God gave us Israel, all of it | Along the Green Line: episode 1" --video "https://youtu.be/AEiL_5h14pY"'
    )
    
    parser.add_argument('--login', required=False, type=str,
                       help='Login page URL (will navigate to target URL after login)')
    parser.add_argument('--target', required=True, type=str,
                       help='Target webpage URL where video is embedded (exact match required)')
    parser.add_argument('--title', required=True, type=str,
                       help='Expected video title for enhanced detection (e.g., "God gave us Israel, all of it | Along the Green Line: episode 1")')
    parser.add_argument('--video', required=False, type=str,
                       help='Actual embedded video URL to detect (exact match if provided, e.g., "https://youtu.be/AEiL_5h14pY")')
    
    args = parser.parse_args()
    
    # Dynamic workflow based on --login presence
    if args.login:
        target_url = args.login
        final_video_url = args.target
        print(f" Login → Video Workflow Mode")
        print(f" Login URL: {args.login}")
        print(f" Video URL: {args.target}")
    else:
        target_url = args.target
        print(f" Direct Video Workflow Mode")
        print(f" Video URL: {args.target}")
    print(f" Video Title: {args.title}")
    if args.video:
        print(f" Video Stream URL: {args.video}")
    
    try:
        print(" DEBUG: Creating VPPADetector instance")
        
        # Always use auth state if available
        detector = VPPADetector(auth_state_file='auth_states/multi_site_auth.json')
        if detector.has_auth_state:
            print(f" Using authenticated sessions from: {detector.auth_state_file}")
        else:
            print(" No authentication state found; proceeding without preloaded sessions")
        
        # Set targets (always set webpage URL and title)
        detector.network_analyzer.set_target_webpage_url(args.target)
        detector.network_analyzer.set_target_video_title(args.title)
        detector.video_title = args.title
        if args.video:
            detector.network_analyzer.set_target_video_url(args.video)
        
        print(" DEBUG: Starting VPPA detection")
        
        max_total_time = 300  # Fixed total timeout
        if args.login:
            results = await detector.detect_vppa_violations_with_login_flow(
                    login_url=target_url,
                    video_url=final_video_url,
            manual_interaction=True,   # Manual interaction default ON
            save_results=True,         # Save results to files
                    max_total_time=max_total_time
                )
        else:
            results = await detector.detect_vppa_violations(
                    url=target_url,
            manual_interaction=True,   # Manual interaction default ON
            save_results=True,         # Save results to files
                    max_total_time=max_total_time
                )
        print(" DEBUG: VPPA detection completed")
        print(f" DEBUG: Results success: {results.get('success')}")
        
        # Return normally and let the main function handle exit
        return results.get('success', False)
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}  VPPA detection interrupted by user{Style.RESET_ALL}")
        print(" DEBUG: KeyboardInterrupt - force exiting with code 1")
        os._exit(1)  # Force immediate exit
    except Exception as e:
        print(f"\n{Fore.RED} Error: {str(e)}{Style.RESET_ALL}")
        print(f" DEBUG: Exception occurred: {e}")
        os._exit(1)  # Force immediate exit

def run_main():
    """Wrapper to handle asyncio.run() and immediate exit"""
    try:
        # Force aggressive task cleanup
        import asyncio
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        
        try:
            success = loop.run_until_complete(main())
            print(" DEBUG: Main function completed")
        finally:
            # Cancel all remaining tasks
            pending = asyncio.all_tasks(loop)
            if pending:
                print(f" DEBUG: Cancelling {len(pending)} remaining tasks")
                for task in pending:
                    task.cancel()
                # Wait for cancellation to complete
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.close()
            
        if success:
            print(" DEBUG: Success - force exiting with code 0")
            os._exit(0)
        else:
            print(" DEBUG: Failure - force exiting with code 1") 
            os._exit(1)
    except Exception as e:
        print(f" DEBUG: Run main error: {e}")
        os._exit(1)

if __name__ == "__main__":
    run_main()