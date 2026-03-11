import json
import csv
import os
from pathlib import Path

def process_validation_json_file(file_path, is_login):
    """Process a single validation JSON file and extract the required fields"""
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        # Extract basic fields
        site_name = data.get('site_name', '')
        url = data.get('url', '')
        
        # Extract tracking domains data
        tracking_domains = data.get('tracking_domains', {})
        detected_domains = tracking_domains.get('detected_domains', 0)
        wec_domains = tracking_domains.get('wec_domains', 0)
        
        # Extract cookies data
        cookies = data.get('cookies', {})
        detected_cookies = cookies.get('detected_cookies', 0)
        wec_cookies = cookies.get('wec_cookies', 0)
        
        # Extract storage data
        local_storage = data.get('local_storage', {})
        detected_storage = local_storage.get('detected_storage', 0)
        wec_storage = local_storage.get('wec_storage', 0)
        
        # Extract scores data
        scores = data.get('scores', {})
        
        return {
            'site_name': site_name,
            'url': url,
            'login': is_login,
            'detected_domains': detected_domains,
            'wec_domains': wec_domains,
            'detected_cookies': detected_cookies,
            'wec_cookies': wec_cookies,
            'detected_storage': detected_storage,
            'wec_storage': wec_storage,
            'tracking_overlap': scores.get('tracking_overlap', 0),
            'tracking_coverage': scores.get('tracking_coverage', 0),
            'tracking_missing': scores.get('tracking_missing', 0),
            'cookie_overlap': scores.get('cookie_overlap', 0),
            'cookie_coverage': scores.get('cookie_coverage', 0),
            'cookie_missing': scores.get('cookie_missing', 0),
            'storage_overlap': scores.get('storage_overlap', 0),
            'storage_coverage': scores.get('storage_coverage', 0),
            'storage_missing': scores.get('storage_missing', 0),
            'total_overlap_rate': scores.get('total_overlap_rate', 0),
            'total_coverage_rate': scores.get('total_coverage_rate', 0),
            'total_missing_rate': scores.get('total_missing_rate', 0)
        }
        
    except Exception as e:
        print(f"Error processing {file_path}: {e}")
        return None

def main():
    all_data = []
    
    # Process Login_Validation_Result files
    login_dir = Path("Validation/Login_Validation_Result")
    if login_dir.exists():
        for json_file in login_dir.glob("*.json"):
            data = process_validation_json_file(json_file, True)
            if data:
                all_data.append(data)
                print(f"Processed login file: {json_file.name}")
    
    # Process No_Login_Validation_Result files
    no_login_dir = Path("Validation/No_Login_Validation_Result")
    if no_login_dir.exists():
        for json_file in no_login_dir.glob("*.json"):
            data = process_validation_json_file(json_file, False)
            if data:
                all_data.append(data)
                print(f"Processed no-login file: {json_file.name}")
    
    print(f"\nTotal files processed: {len(all_data)}")
    
    # Write to CSV
    output_file = "validation_data.csv"
    headers = [
        'site_name', 'url', 'login', 'detected_domains', 'wec_domains',
        'detected_cookies', 'wec_cookies', 'detected_storage', 'wec_storage',
        'tracking_overlap', 'tracking_coverage', 'tracking_missing',
        'cookie_overlap', 'cookie_coverage', 'cookie_missing',
        'storage_overlap', 'storage_coverage', 'storage_missing',
        'total_overlap_rate', 'total_coverage_rate', 'total_missing_rate'
    ]
    
    with open(output_file, 'w', newline='', encoding='utf-8') as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=headers)
        writer.writeheader()
        writer.writerows(all_data)
    
    print(f"Validation CSV file created: {output_file}")

if __name__ == "__main__":
    main()



