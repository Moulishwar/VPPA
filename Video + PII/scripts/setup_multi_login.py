#!/usr/bin/env python3
"""
Multi-Site Login Setup for VPPA Detection
Login to Facebook, Google, X (Twitter), LinkedIn, and Amazon once and save state
"""

from playwright.sync_api import sync_playwright
import json
from pathlib import Path

def setup_multi_site_login():
    """Setup login sessions for multiple sites and save state"""
    
    print("Setting up multi-site login sessions...")
    print("You'll need to manually log in to each site when prompted")
    
    with sync_playwright() as p:
        # Launch browser in headful mode for manual login (using Firefox to match VPPA detector exactly)
        browser = p.firefox.launch(
            headless=False,
            args=[
                '--disable-blink-features=AutomationControlled',
                '--no-sandbox',
                '--disable-dev-shm-usage',
                '--disable-features=VizDisplayCompositor',
                '--disable-background-timer-throttling',
                '--disable-backgrounding-occluded-windows',
                '--disable-renderer-backgrounding',
                '--disable-field-trial-config',
                '--disable-hang-monitor',
                '--disable-web-security'
            ]
        )
        
        context = browser.new_context(
            user_agent='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            viewport={'width': 1366, 'height': 768},
            ignore_https_errors=True,
            locale='en-US',
            timezone_id='America/New_York',
            geolocation={'latitude': 40.7128, 'longitude': -74.0060},
            permissions=['geolocation'],
            accept_downloads=True
        )
        
        page = context.new_page()
        
        # Sites to login to
        login_sites = [
            {
                'name': 'Facebook',
                'url': 'https://www.facebook.com/login',
                'check_url': 'https://www.facebook.com/me',
                'logged_in_indicator': 'profile'
            },
            {
                'name': 'Google',
                'url': 'https://accounts.google.com/signin',
                'check_url': 'https://myaccount.google.com/',
                'logged_in_indicator': 'account'
            },
            {
                'name': 'X (Twitter)',
                'url': 'https://x.com/login',
                'check_url': 'https://x.com/home',
                'logged_in_indicator': 'home'
            },
            {
                'name': 'LinkedIn',
                'url': 'https://www.linkedin.com/login',
                'check_url': 'https://www.linkedin.com/feed/',
                'logged_in_indicator': 'feed'
            },
            {
                'name': 'Amazon',
                'url': 'https://www.amazon.com/ap/signin',
                'check_url': 'https://www.amazon.com/gp/yourstore/home',
                'logged_in_indicator': 'yourstore'
            }
        ]
        
        successful_logins = []
        
        for site in login_sites:
            print(f"\nLogging into {site['name']}...")
            
            try:
                # Navigate to login page
                page.goto(site['url'], wait_until='networkidle')
                
                # Pause for manual login
                input(f"⏸Please log into {site['name']} manually in the browser, then press Enter to continue...")
                
                # Verify login by checking if we can access a protected page
                page.goto(site['check_url'], wait_until='networkidle')
                
                # Check if login was successful (simple URL check)
                current_url = page.url
                if site['logged_in_indicator'] in current_url.lower() or not 'login' in current_url.lower():
                    print(f" {site['name']} login successful!")
                    successful_logins.append(site['name'])
                else:
                    print(f" {site['name']} login failed or incomplete")
                
            except Exception as e:
                print(f" Error with {site['name']}: {e}")
        
        # Save the authenticated state
        state_dir = Path("auth_states")
        state_dir.mkdir(exist_ok=True)
        
        state_file = state_dir / "multi_site_auth.json"
        context.storage_state(path=str(state_file))
        
        browser.close()
        
        print(f"\n Setup complete!")
        print(f"Successfully logged into: {', '.join(successful_logins)}")
        print(f" Auth state saved to: {state_file}")
        print(f" You can now use this state in your VPPA detection scripts")
        
        return state_file

if __name__ == "__main__":
    setup_multi_site_login()
