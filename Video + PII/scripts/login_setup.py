#!/usr/bin/env python3
"""
Facebook Login Setup for VPPA Detection
Login to Facebook and save authentication state for c_user detection
"""

from playwright.sync_api import sync_playwright
import json
from pathlib import Path
import time

def setup_facebook_login():
    """Setup Facebook login session and save state for c_user detection"""
    
    print("=" * 60)
    print("FACEBOOK LOGIN SETUP FOR VPPA DETECTION")
    print("=" * 60)
    print("This script will help you log into Facebook to enable c_user detection")
    print("in the VPPA detector. The c_user cookie is essential for detecting")
    print("Facebook tracking and VPPA violations.")
    print()
    
    with sync_playwright() as p:
        # Launch browser in headful mode for manual login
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
        
        print("Step 1: Navigating to Facebook login page...")
        try:
            # Navigate to Facebook login
            page.goto('https://www.facebook.com/login', wait_until='networkidle')
            print("✓ Facebook login page loaded successfully")
        except Exception as e:
            print(f"✗ Error loading Facebook login page: {e}")
            browser.close()
            return None
        
        print("\nStep 2: Manual Login Required")
        print("Please log into Facebook manually in the browser window that opened.")
        print("Make sure to:")
        print("  - Enter your Facebook username/email")
        print("  - Enter your Facebook password")
        print("  - Complete any 2FA if enabled")
        print("  - Accept any security prompts")
        
        input("\n⏸ Press Enter after you have successfully logged into Facebook...")
        
        print("\nStep 3: Verifying login status...")
        try:
            # Check if login was successful by navigating to profile
            page.goto('https://www.facebook.com/me', wait_until='networkidle')
            time.sleep(3)  # Wait for page to load
            
            current_url = page.url
            if 'login' not in current_url.lower() and 'facebook.com' in current_url:
                print("✓ Facebook login verified successfully!")
                
                # Check for c_user cookie specifically
                cookies = context.cookies()
                c_user_cookie = None
                for cookie in cookies:
                    if cookie['name'] == 'c_user':
                        c_user_cookie = cookie
                        break
                
                if c_user_cookie:
                    print(f"✓ c_user cookie found: {c_user_cookie['value'][:10]}...")
                else:
                    print("⚠ Warning: c_user cookie not found. Login may not be complete.")
                
            else:
                print("✗ Login verification failed. Please try again.")
                browser.close()
                return None
                
        except Exception as e:
            print(f"✗ Error verifying login: {e}")
            browser.close()
            return None
        
        print("\nStep 4: Saving authentication state...")
        try:
            # Create auth_states directory
            state_dir = Path("auth_states")
            state_dir.mkdir(exist_ok=True)
            
            # Save the authenticated state
            state_file = state_dir / "facebook_auth.json"
            context.storage_state(path=str(state_file))
            
            print(f"✓ Authentication state saved to: {state_file}")
            
        except Exception as e:
            print(f"✗ Error saving authentication state: {e}")
            browser.close()
            return None
        
        browser.close()
        
        print("\n" + "=" * 60)
        print("FACEBOOK LOGIN SETUP COMPLETE!")
        print("=" * 60)
        print(f"✓ Authentication state saved to: auth_states/facebook_auth.json")
        print("✓ You can now use this state in your VPPA detection scripts")
        print("✓ The c_user cookie will enable Facebook tracking detection")
        print()
        print("Next steps:")
        print("1. Run your VPPA detector with the saved authentication state")
        print("2. The detector will automatically load the Facebook login session")
        print("3. Facebook tracking and c_user detection should now work properly")
        
        return state_file

def verify_auth_state(state_file_path):
    """Verify that the saved authentication state is valid"""
    
    if not Path(state_file_path).exists():
        print(f"✗ Authentication state file not found: {state_file_path}")
        return False
    
    try:
        with open(state_file_path, 'r') as f:
            state_data = json.load(f)
        
        # Check if cookies exist
        if 'cookies' not in state_data:
            print("✗ No cookies found in authentication state")
            return False
        
        # Check for c_user cookie specifically
        c_user_found = False
        for cookie in state_data['cookies']:
            if cookie.get('name') == 'c_user':
                c_user_found = True
                print(f"✓ c_user cookie found: {cookie['value'][:10]}...")
                break
        
        if not c_user_found:
            print("⚠ Warning: c_user cookie not found in authentication state")
            print("   Facebook tracking detection may not work properly")
        
        print("✓ Authentication state verification complete")
        return True
        
    except Exception as e:
        print(f"✗ Error verifying authentication state: {e}")
        return False

if __name__ == "__main__":
    print("Facebook Login Setup for VPPA Detection")
    print("This script will help you log into Facebook to enable c_user detection")
    print()
    
    # Check if auth state already exists
    existing_state = Path("auth_states/facebook_auth.json")
    if existing_state.exists():
        print("Existing authentication state found!")
        response = input("Do you want to verify the existing state? (y/n): ")
        if response.lower() == 'y':
            verify_auth_state(existing_state)
        
        response = input("Do you want to create a new authentication state? (y/n): ")
        if response.lower() != 'y':
            print("Setup cancelled.")
            exit(0)
    
    # Run the setup
    state_file = setup_facebook_login()
    
    if state_file:
        print("\nVerifying saved authentication state...")
        verify_auth_state(state_file)
