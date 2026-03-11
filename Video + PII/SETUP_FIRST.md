# SETUP FIRST: Authentication Required

## ⚠️ IMPORTANT: Run This Before Using VPPA Detector

**You MUST complete the authentication setup before running the VPPA detector.**

The VPPA detector requires authentication states to properly detect Facebook tracking and other VPPA violations. Without proper authentication, the detector will not be able to identify critical tracking mechanisms like the Facebook c_user cookie.

## Quick Setup Guide

### Step 1: Install Dependencies

```bash
# Install Python dependencies
pip install -r requirements.txt

# Install Playwright browsers
playwright install firefox
```

### Step 2: Set Up Facebook Authentication (REQUIRED)

```bash
# Run the Facebook login setup
python scripts/login_setup.py
```

**What this does:**
- Opens a browser window for manual Facebook login
- Verifies successful login and c_user cookie presence
- Saves authentication state to `auth_states/facebook_auth.json`
- Enables Facebook tracking detection in VPPA analysis

**Follow the on-screen instructions:**
1. Enter your Facebook username/email
2. Enter your Facebook password
3. Complete any 2FA if enabled
4. Accept any security prompts
5. Press Enter when login is complete

### Step 3: Verify Authentication State

The script will automatically verify that the authentication state was saved correctly and contains the essential c_user cookie.

### Step 4: Now You Can Use VPPA Detector

After completing the authentication setup, you can run the VPPA detector:

```bash
# Single URL analysis
python vppa_detector.py --target "https://example.com" --title "Video Title"

# With authentication state
python vppa_detector.py --target "https://example.com" --title "Video Title" --auth-state auth_states/facebook_auth.json
```

## Why Authentication is Required

### Facebook c_user Cookie Detection

The c_user cookie is essential for detecting:
- **Facebook Pixel tracking** on video pages
- **Cross-site tracking** to Facebook domains
- **Video content sharing** with Facebook
- **PII transmission** to third parties

### VPPA Violation Detection

Without proper authentication, the detector cannot identify:
- Facebook tracking mechanisms
- Cross-site video data sharing
- PII transmission to social media platforms
- VPPA compliance violations

## Troubleshooting

### Authentication Issues

1. **Login Failed**
   - Check your Facebook credentials
   - Ensure 2FA is completed if enabled
   - Try logging in manually in a regular browser first

2. **c_user Cookie Missing**
   - Re-run the login setup script
   - Ensure you're fully logged into Facebook
   - Check for any security prompts or verification steps

3. **Authentication State Not Saved**
   - Check file permissions in the auth_states directory
   - Ensure the script has write access to the project directory
   - Re-run the setup script

### Common Error Messages

| Error | Solution |
|-------|----------|
| "Authentication state not found" | Run `python scripts/login_setup.py` |
| "c_user cookie missing" | Re-login to Facebook and re-run setup |
| "Login verification failed" | Complete Facebook login and try again |

## Optional: Multi-Platform Authentication

For comprehensive tracking detection, you can also set up authentication for other platforms:

```bash
# Multi-platform login setup (optional)
python scripts/setup_multi_login.py
```

This supports:
- Google (for analytics tracking)
- Twitter/X (for social media tracking)
- LinkedIn (for professional network tracking)
- Amazon (for e-commerce tracking)

## Security Notes

- **Local Storage**: All authentication states are stored locally on your machine
- **No External Transmission**: No login credentials are sent to external servers
- **Secure Handling**: Authentication states are stored securely in JSON format
- **Privacy Compliance**: The tool respects website privacy policies

## Next Steps

After completing authentication setup:

1. **Read the main README**: For detailed usage instructions
2. **Test with a sample URL**: Verify the detector is working properly
3. **Run your analysis**: Use the VPPA detector for your research

## Support

If you encounter issues with the authentication setup:

1. Check the troubleshooting section above
2. Verify all dependencies are installed correctly
3. Ensure you have valid Facebook credentials
4. Check the main README for additional guidance

---

**Remember: Authentication setup is REQUIRED before using the VPPA detector.**
