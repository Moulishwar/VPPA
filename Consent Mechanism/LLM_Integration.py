"""
Enhanced VPPA Analyzer with IRAC Framework

Usage: 
Single Mode: python LLM_Integration.py --file <results.json> --output <results.json>
Batch Mode: python LLM_Integration.py -d <Directory_Path> --output <results_folder/>
"""

import json
import requests
import os
import glob
import re
import argparse
import sys
from pathlib import Path
from typing import Dict, List, Any, Optional
import time

class EnhancedVPPAAnalyzer:
    def __init__(self, openrouter_api_key: str):
        self.api_key = openrouter_api_key
        self.model = "deepseek/deepseek-r1-0528:free"
        
        # Enhanced character limits with better prioritization
        self.content_limits = {
            'consent_banner': 5000,
            'privacy_policy': 150000,
            'cookie_policy': 50000,
            'terms_conditions': 100000,
            'total_domain_limit': 280000
        }
        
        
        # Legal keyword validation for VPPA analysis
        self.vppa_keywords = {
            'consent_duration': [
                'months', 'years', 'year', 'month', 'period', 'duration', 
                'expire', 'expiry', 'expiration', 'valid', 'validity',
                'renew', 'renewal', 'refresh'
            ],
            'video_data': [
                'video', 'viewing', 'watch', 'stream', 'streaming',
                'content', 'media', 'audiovisual', 'viewing history',
                'watch history', 'viewing behavior', 'viewing patterns'
            ],
            'sharing_practices': [
                'share', 'sharing', 'disclose', 'disclosure', 'third party',
                'third-party', 'partner', 'vendor', 'affiliate', 'subsidiary',
                'transfer', 'provide', 'sell', 'exchange'
            ],
            'consent_mechanisms': [
                'consent', 'agree', 'agreement', 'permission', 'authorize',
                'opt-in', 'opt-out', 'choice', 'withdraw', 'revoke'
            ]
        }
        
        # Legal standards for validation
        self.vppa_legal_standards = {
            'max_consent_duration_months': 24,  # VPPA 2-year limit
            'required_consent_elements': [
                'knowing', 'voluntary', 'specific', 'informed'
            ],
            'prohibited_practices': [
                'pre-checked boxes', 'automatic consent', 
                'bundled consent', 'forced consent'
            ]
        }
    
    def load_scraper_results(self, file_path: str) -> Dict[str, Any]:
        """Load and parse JSON file from consent scraper"""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            print(f"Error loading {file_path}: {e}")
            return {}
    
    def extract_content_for_analysis(self, scraper_data: Dict[str, Any]) -> Dict[str, str]:
        """Extract and process content from scraper JSON for VPPA analysis"""
        
        extracted_content = {}
        
        if 'results' in scraper_data and isinstance(scraper_data['results'], list) and len(scraper_data['results']) > 0:
            # Use the first result from the array
            data = scraper_data['results'][0]
        else:
            # Use the root level data (old format)
            data = scraper_data
        
        # Extract consent banner content
        consent_banner = data.get('consent_banner', {})
        if consent_banner and isinstance(consent_banner, dict) and consent_banner.get('status') == 'success' and consent_banner.get('content'):
            extracted_content['consent_banner'] = consent_banner['content']
        elif consent_banner and isinstance(consent_banner, str):
            # Handle case where consent_banner is a string
            extracted_content['consent_banner'] = consent_banner
        
        # Extract policy contents
        policy_content = data.get('policy_content', {})
        
        for policy_name, policy_data in policy_content.items():
            if isinstance(policy_data, dict) and 'content' in policy_data:
                normalized_name = self._normalize_policy_name(policy_name)
                extracted_content[normalized_name] = policy_data['content']
        
        # Apply character limits with VPPA priority
        limited_content = self._apply_vppa_priority_limits(extracted_content)
        
        return limited_content
    
    def _normalize_policy_name(self, policy_name: str) -> str:
        """Normalize policy names for consistent processing"""
        name_lower = policy_name.lower()
        
        if 'privacy' in name_lower:
            return 'privacy_policy'
        elif 'cookie' in name_lower:
            return 'cookie_policy'
        elif 'terms' in name_lower or 'conditions' in name_lower:
            return 'terms_conditions'
        else:
            return policy_name.lower().replace(' ', '_')
    
    def _apply_vppa_priority_limits(self, content: Dict[str, str]) -> Dict[str, str]:
        """Apply character limits with VPPA analysis priority"""
        
        # Priority order for VPPA analysis
        priority_order = ['privacy_policy', 'cookie_policy', 'consent_banner', 'terms_conditions']
        
        result = {}
        remaining_budget = self.content_limits['total_domain_limit']
        
        # Process in priority order
        for content_type in priority_order:
            if content_type in content and content[content_type]:
                text = content[content_type]
                max_allowed = min(
                    self.content_limits.get(content_type, 50000), 
                    remaining_budget
                )
                
                if len(text) > max_allowed:
                    result[content_type] = text[:max_allowed]
                    print(f"Truncated {content_type}: {len(text):,} → {max_allowed:,} chars")
                else:
                    result[content_type] = text
                
                remaining_budget -= len(result[content_type])
                
                if remaining_budget <= 1000:
                    break
        
        # Add any remaining content types that fit
        for content_type, text in content.items():
            if content_type not in result and remaining_budget > len(text):
                result[content_type] = text
                remaining_budget -= len(text)
        
        return result
    
    def analyze_vppa_compliance(self, domain_content: Dict[str, str], domain_url: str) -> Dict[str, Any]:
        """Enhanced VPPA compliance analysis using research-validated techniques"""
        
        # Prepare content for analysis
        combined_content = self._prepare_content_for_analysis(domain_content)
        
        # Pre-analysis keyword validation
        keyword_analysis = self._perform_keyword_analysis(combined_content)
        
        # Create enhanced VPPA analysis prompt using Legal Syllogism and IRAC
        prompt = self._create_enhanced_vppa_prompt(combined_content, domain_url, keyword_analysis)
        
        # Send to DeepSeek R1-0528
        try:
            response = self._call_deepseek_api(prompt)
            
            # Enhanced parsing with multiple strategies
            analysis_result = self._enhanced_parse_vppa_response(
                api_response=response,
                domain_url=domain_url,
                original_content=domain_content,
                keyword_coverage=keyword_analysis.get('overall_coverage', 0.0)
            )
            
            return analysis_result
            
        except Exception as e:
            print(f"Error analyzing {domain_url}: {e}")
            return {
                'domain': domain_url,
                'status': 'error',
                'error': str(e),
                'analyzed_at': time.strftime("%Y-%m-%d %H:%M:%S")
            }
    
    def _perform_keyword_analysis(self, content: str) -> Dict[str, Any]:
        """Perform preliminary keyword analysis to guide LLM analysis"""
        
        content_lower = content.lower()
        keyword_matches = {}
        
        for category, keywords in self.vppa_keywords.items():
            matches = []
            for keyword in keywords:
                if keyword in content_lower:
                    # Find contexts around the keyword
                    pattern = re.compile(rf'\b.{{0,50}}{re.escape(keyword)}.{{0,50}}\b', re.IGNORECASE)
                    contexts = pattern.findall(content)
                    matches.extend(contexts[:3])  # Limit to 3 contexts per keyword
            
            keyword_matches[category] = {
                'found': bool(matches),
                'count': len(matches),
                'contexts': matches[:5]  # Top 5 contexts
            }
        
        return {
            'keyword_analysis': keyword_matches,
            'overall_coverage': sum(1 for m in keyword_matches.values() if m['found']) / len(keyword_matches),
            'high_relevance_indicators': [
                cat for cat, data in keyword_matches.items() 
                if data['count'] >= 3
            ]
        }
    
    def _prepare_content_for_analysis(self, content: Dict[str, str]) -> str:
        """Prepare content for VPPA analysis with structured formatting"""
        
        sections = []
        
        # Add content in structured format with metadata
        for content_type, text in content.items():
            if text and text.strip():
                section_header = f"=== {content_type.upper().replace('_', ' ')} ==="
                section_content = f"{section_header}\n{text}\n"
                sections.append(section_content)
        
        return "\n".join(sections)
    
    def _create_enhanced_vppa_prompt(self, content: str, domain_url: str, keyword_analysis: Dict[str, Any]) -> str:
        """Create enhanced prompt using IRAC framework (single vppa_analysis; no duplicate block)"""
        
        # Extract keyword insights for prompt enhancement
        high_relevance = keyword_analysis.get('high_relevance_indicators', [])
        coverage_score = keyword_analysis.get('overall_coverage', 0)
        
        prompt = f"""<think>
I need to perform a comprehensive VPPA (Video Privacy Protection Act) compliance analysis using IRAC framework. Let me apply systematic legal analysis:

ISSUE IDENTIFICATION: 
- VPPA compliance assessment for video data disclosure and retention
- Consent mechanisms for video viewing information
- Data retention practices and duration limitations
- Login credentials storage vs VPPA-covered data storage

RULE APPLICATION:
- VPPA 18 U.S.C. § 2710(b)(1): Video viewing information disclosure requires consent
- VPPA 18 U.S.C. § 2710(b)(2)(ii)(II) : Consent period should not exceed 2 years (24 months)
- Distinguish between legitimate login storage and VPPA-covered data storage

APPLICATION TO FACTS:
- Domain: {domain_url}
- Content coverage: {coverage_score:.1%}
- High-relevance areas detected: {', '.join(high_relevance) if high_relevance else 'None'}

CONCLUSION: Provide binary determinations with evidence support
</think>

**ENHANCED VPPA COMPLIANCE ANALYSIS**

**Domain**: {domain_url}

**Legal Framework - Video Privacy Protection Act (VPPA)**:
1. **Consent for Video Data Disclosure**: Requires explicit consent for sharing video viewing information
2. **Data Retention Limits**: Consent should not exceed 2 years (24 months) for VPPA-covered data
3. **Login Credentials**: Distinguish between legitimate account storage and VPPA-covered data storage
4. **Disclosure Requirements**: Must disclose video data sharing practices with consent requirement

**Preliminary Analysis Context**:
- Content completeness score: {coverage_score:.1%}
- Key areas with strong indicators: {', '.join(high_relevance) if high_relevance else 'Limited indicators found'}

**Content to Analyze**:
{content}

**SYSTEMATIC LEGAL ANALYSIS USING IRAC FRAMEWORK**:

**ISSUE IDENTIFICATION**:
- Are data retention practices mentioned with specific duration?
- Are data retention practices mentioned without duration (infinite)?
- Are login credentials stored indefinitely for legitimate service access?
- Is video-specific retention mentioned?
- Is video data sharing with third parties disclosed?

**RULE APPLICATION**:
- Apply VPPA § 2710(b)(2)(B) for video data disclosure consent
- Distinguish between legitimate login storage and VPPA-covered data storage
- Identify specific retention periods vs infinite storage
- Assess video data sharing practices

**APPLICATION TO FACTS**:
- Analyze consent banner and policy content for retention practices
- Identify video-specific vs general data retention
- Distinguish login credentials from video viewing data
- Assess third-party sharing of video data

**LEGAL CONCLUSION**:
Provide binary determinations (Yes/No/Not_Mentioned) with evidence support

**CRITICAL CONSISTENCY REQUIREMENT**:
- Any retention periods, durations, or specific timeframes mentioned in the detailed analysis MUST be reflected in the vppa_analysis.consent_duration structure
- If you find "13-month retention" in fact_pattern_analysis, then consent_duration.general_data_retention_found should be true with matching evidence and duration
- If you find "indefinite storage" in detailed analysis, reflect it in consent_duration and overall findings

        **REQUIRED STRUCTURED JSON OUTPUT**:
        ```json
        {{
          "domain": "{domain_url}",
          "vppa_analysis": {{
            "legal_framework_analysis": {{
              "issue_identification": ["specific VPPA compliance issues identified"],
              "applicable_rules": ["relevant VPPA provisions that apply"],
              "fact_pattern_analysis": ["how observed practices relate to legal requirements"],
            }},
            "consent_duration": {{
               "general_data_retention_found": true/false,
               "general_retention_statements": ["exact quotes about general data retention periods"],
               "general_retention_sources": ["privacy_policy|cookie_policy|consent_banner|terms_conditions|other"],
               "general_retention_duration": "specific timeframe or 'not_specified'",
               "general_retention_months": number or null,
               "consent_withdrawal_mechanism": true/false,
               "consent_withdrawal_statements": ["exact quotes about consent withdrawal mechanism"],
               "consent_withdrawal_sources": ["privacy_policy|cookie_policy|consent_banner|terms_conditions|other"],
               "legal_risk_factors": ["specific risks identified"]
             }},
            "video_sharing": {{
               "general_data_sharing_present": true/false,
               "general_data_sharing_statement": ["exact quotes about general data sharing"],
               "general_data_sharing_sources": ["privacy_policy|cookie_policy|consent_banner|terms_conditions|other"],
               "video_sharing_consent": true/false,
               "video_disclosure_consent_statement": ["exact quotes showing consent required for video data disclosure"],
               "video_disclosure_consent_source": ["privacy_policy|cookie_policy|consent_banner|terms_conditions|other"],
               "legal_risk_factors": ["specific risks identified"]
             }},
            "overall_assessment": {{
              "key_findings": ["top 3-5 most important compliance findings with evidence"],
              "legal_recommendations": ["specific actions needed for VPPA compliance"],
              "requires_legal_review": true/false,
              "evidence_quality": "strong/moderate/weak/insufficient"
            }},
            "evidence_analysis": {{
              "explicit_statements_found": true/false,
              "inference_level": "direct_evidence/circumstantial/speculative",
              "source_reliability": "high/medium/low",
              "missing_critical_information": ["what additional information would improve analysis"]
            }}
          }},
            "analysis_metadata": {{
            "total_content_analyzed": {sum(len(c) for c in content.split('===')) if content else 0},
            "analysis_date": "{time.strftime('%Y-%m-%d %H:%M:%S')}",
            "model_used": "{self.model}",
            "prompt_methodology": "IRAC_Framework_with_Enhanced_Validation",
            "keyword_coverage_score": {coverage_score:.2f}
          }},
          
        }}
        ```

**ANALYSIS REQUIREMENTS**:
1. **Evidence-Based**: Cite specific text evidence for each determination
2. **Binary Clarity**: Use Yes/No/Not_Mentioned for all fields
3. **Login Credentials Analysis**: Distinguish legitimate account storage from VPPA violations
4. Do not add any extra top-level blocks beyond domain, vppa_analysis, and analysis_metadata
5. **CRITICAL CONSISTENCY**: Ensure vppa_analysis matches all findings in detailed analysis

**Critical Focus Areas**:
        - **Data Retention with Duration**: Look for specific time periods (months, years) - ANY mention of duration must be reflected in vppa_analysis
- **Data Retention without Duration**: Look for "indefinitely", "permanently", "as long as"
- **Login Credentials**: Distinguish between "account credentials for authentication" vs "video data stored indefinitely"
- **Video-Specific Retention**: Look for "video viewing data retained for X", "viewing history kept"
        - **Video Third-Party Sharing**: Look for "video data shared with", "viewing information provided to"

        **STRICT CLASSIFICATION RULES (Video Third-Party Sharing)**:
        - Apply to TWO places under vppa_analysis.video_sharing:
          1) general_data_sharing_present (boolean):
             - Set true if ANY third-party sharing of personal data is disclosed (general or video-specific). Include exact quotes in general_data_sharing_statement.
          2) video_disclosure_consent_statement (array of quotes):
             - Include ONLY exact quotes that meet ALL of the following in the same sentence or adjacent sentence window:
               a) video scope tokens present: [video/viewing/watched/Viewing Activities/stream/player]
               b) sharing verbs present: [share/disclose/disclosure/provide/sell/transfer]
               c) third-party nouns present: [third party/partners/vendors/platforms/affiliates]
               d) consent tokens present: [consent/agree/opt-in/permission/authorize]
             - Set video_sharing_consent = true if at least one qualifying quote exists; otherwise false.
        - Examples:
          - Add to general_data_sharing_statement and video_disclosure_consent_statement (sets video_sharing_consent = true):
            "By watching video content... you are consenting to share your personal information, together with your Viewing Activities, with third parties"
          - Add to general_data_sharing_statement ONLY (not disclosure consent statements):
            "We share and receive online data collected through cookies with our advertising partners... including information about what you have viewed"  (no explicit consent)
            "Third party platforms may collect and share viewing data when accessing ITV services"  (no explicit consent)
        - Not allowed (general_data_sharing_present may still be true if general sharing is present, but do NOT add to video_disclosure_consent_statement):
          - Generic cookie/partner statements without explicit video scope, e.g., "We and our 151 partners will store and access information on your device with your consent" or statements that only list "Third-party business partners that support our business" without linking to video or viewing data.
        - If only generic consent banners or partner listings are present, set general_data_sharing_present = false.

**CONSISTENCY CHECK**:
- If you mention any retention period in fact_pattern_analysis, it MUST appear in vppa_analysis.consent_duration
- If you find "13-month retention" anywhere, reflect it in consent_duration
- If you find "indefinite storage" anywhere, reflect it in consent_duration
- Cross-reference all findings between detailed analysis and vppa_analysis

**Login Credentials Analysis Guidelines**:
- **Legitimate**: "Account credentials stored for authentication", "Login information retained for service access"
- **VPPA Violation**: "Video viewing data stored indefinitely", "Content preferences retained permanently"
- **Maybe**: Ambiguous language requiring further analysis

Provide comprehensive VPPA compliance analysis with legally sound reasoning and clear evidence support. ENSURE CONSISTENCY between detailed analysis and vppa_analysis."""

        return prompt
    
    def _call_deepseek_api(self, prompt: str) -> Dict[str, Any]:
        """Call DeepSeek R1-0528 via OpenRouter API with enhanced error handling and timeout management"""
        
        # Timeout settings
        timeout_seconds = 120  # 2 minutes timeout
        max_retries = 3
        
        for attempt in range(max_retries):
            try:
                response = requests.post(
                    url="https://openrouter.ai/api/v1/chat/completions",
                    headers={
                        "Authorization": f"Bearer {self.api_key}",
                        "Content-Type": "application/json",
                        "HTTP-Referer": "https://academic-vppa-research.edu",
                        "X-Title": "Enhanced VPPA Academic Research Analysis",
                    },
                    json={
                        "model": self.model,
                        "messages": [
                            {
                                "role": "user",
                                "content": prompt
                            }
                        ],
                        "temperature": 0.1,  # Low temperature for consistent legal analysis
                        "max_tokens": 4000   # Increased for detailed analysis
                    },
                    timeout=timeout_seconds  # Add explicit timeout
                )
                
                if response.status_code == 200:
                    return response.json()
                elif response.status_code == 408:
                    print(f"  Timeout error (attempt {attempt + 1}/{max_retries}). Retrying...")
                    if attempt < max_retries - 1:
                        time.sleep(5)  # Wait 5 seconds before retry
                        continue
                    else:
                        raise Exception(f"API timeout after {max_retries} attempts: {response.status_code} - {response.text}")
                else:
                    raise Exception(f"API call failed: {response.status_code} - {response.text}")
                    
            except requests.exceptions.Timeout:
                print(f"  Request timeout (attempt {attempt + 1}/{max_retries}). Retrying...")
                if attempt < max_retries - 1:
                    time.sleep(5)
                    continue
                else:
                    raise Exception(f"Request timeout after {max_retries} attempts")
            except requests.exceptions.RequestException as e:
                print(f"Network error (attempt {attempt + 1}/{max_retries}): {e}")
                if attempt < max_retries - 1:
                    time.sleep(5)
                    continue
                else:
                    raise Exception(f"Network error after {max_retries} attempts: {e}")
        
        raise Exception("Unexpected error in API call")
    
    def _enhanced_parse_vppa_response(self, api_response: Dict[str, Any], domain_url: str, 
                                    original_content: Dict[str, str], keyword_coverage: float = 0.0) -> Dict[str, Any]:
        """Enhanced parsing with multiple strategies and validation"""
        
        try:
            response_text = api_response['choices'][0]['message']['content']
            
            # Strategy 1: Extract JSON using multiple methods
            parsed_analysis = self._multi_strategy_json_extraction(response_text)
            
            if not parsed_analysis:
                # Strategy 2: Structured text parsing
                parsed_analysis = self._fallback_structured_parsing(
                    response_text=response_text,
                    domain_url=domain_url,
                    original_content=original_content,
                    keyword_coverage=keyword_coverage
                )
            
            # Normalize to ensure exact required schema
            parsed_analysis = self._normalize_analysis_schema(
                analysis=parsed_analysis,
                domain_url=domain_url,
                original_content=original_content,
                keyword_coverage=keyword_coverage
            )

            # Add metadata and usage information
            self._enhance_analysis_metadata(parsed_analysis, api_response, original_content, keyword_coverage)
            
            return parsed_analysis
            
        except Exception as e:
            print(f"Enhanced parsing error for {domain_url}: {e}")
            return self._create_error_analysis(domain_url, str(e), api_response)
    
    def _multi_strategy_json_extraction(self, response_text: str) -> Optional[Dict[str, Any]]:
        """Try multiple JSON extraction strategies"""
        
        # Strategy 1: Standard JSON block extraction
        json_match = re.search(r'```json\s*(\{.*?\})\s*```', response_text, re.DOTALL)
        if json_match:
            try:
                return json.loads(json_match.group(1))
            except json.JSONDecodeError:
                pass
        
        # Strategy 2: Find largest JSON object
        json_pattern = re.compile(r'\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}', re.DOTALL)
        json_candidates = json_pattern.findall(response_text)
        
        for candidate in sorted(json_candidates, key=len, reverse=True):
            try:
                parsed = json.loads(candidate)
                if isinstance(parsed, dict) and 'vppa_analysis' in parsed:
                    return parsed
            except json.JSONDecodeError:
                continue
        
        # Strategy 3: Basic extraction
        start_idx = response_text.find('{')
        end_idx = response_text.rfind('}') + 1
        
        if start_idx != -1 and end_idx > start_idx:
            try:
                return json.loads(response_text[start_idx:end_idx])
            except json.JSONDecodeError:
                pass
        
        return None
    
    def _fallback_structured_parsing(self, response_text: str, domain_url: str,
                                     original_content: Dict[str, str], keyword_coverage: float = 0.0) -> Dict[str, Any]:
        """Fallback parsing when JSON extraction fails; conform exactly to requested schema keys."""
        
        # Minimal schema honoring user's required fields; include analysis_metadata with coverage
        return {
            "domain": domain_url,
            "vppa_analysis": {
                "legal_framework_analysis": {
                    "issue_identification": [],
                    "applicable_rules": [],
                    "fact_pattern_analysis": []
                },
                "consent_duration": {
                    "general_data_retention_found": False,
                    "general_retention_statements": [],
                    "general_retention_duration": "not_specified",
                    "general_retention_months": None,
                    "consent_withdrawal_mechanism": False,
                    "consent_withdrawal_statements": [],
                    "legal_risk_factors": []
                },
                "video_sharing": {
                    "general_data_sharing_present": False,
                    "general_data_sharing_statement": [],
                    "general_data_sharing_sources": [],
                    "video_sharing_consent": False,
                    "video_disclosure_consent_statement": [],
                    "video_disclosure_consent_source": [],
                    "legal_risk_factors": []
                },
                "overall_assessment": {
                    "key_findings": ["Analysis parsing failed - manual review required"],
                    "legal_recommendations": [],
                    "requires_legal_review": True,
                    "evidence_quality": "insufficient"
                },
                "evidence_analysis": {
                    "explicit_statements_found": False,
                    "inference_level": "speculative",
                    "source_reliability": "low",
                    "missing_critical_information": []
                }
            },
            "analysis_metadata": {
                "total_content_analyzed": sum(len(text) for text in original_content.values()),
                "analysis_date": time.strftime("%Y-%m-%d %H:%M:%S"),
                "model_used": self.model,
                "prompt_methodology": "IRAC_Framework_with_Enhanced_Validation",
                "keyword_coverage_score": round(float(keyword_coverage), 2)
            }
        }
    
    # Scoring and validation removed
    
    def _enhance_analysis_metadata(self, analysis: Dict[str, Any], api_response: Dict[str, Any], 
                                 original_content: Dict[str, str], keyword_coverage: float = 0.0):
        """Enhance analysis with comprehensive metadata"""
        
        # Build exactly the requested metadata schema
        analysis['analysis_metadata'] = {
            'total_content_analyzed': sum(len(text) for text in original_content.values()),
            'analysis_date': time.strftime("%Y-%m-%d %H:%M:%S"),
            'model_used': self.model,
            'prompt_methodology': 'IRAC_Framework_with_Enhanced_Validation',
            'keyword_coverage_score': round(float(keyword_coverage), 2)
        }
    
    def _create_error_analysis(self, domain_url: str, error_msg: str, api_response: Dict[str, Any]) -> Dict[str, Any]:
        """Create structured error analysis"""
        
        return {
            'domain': domain_url,
            'status': 'analysis_error',
            'error': error_msg,
            'vppa_analysis': {
                'overall_assessment': {
                    'vppa_risk_level': 'unknown',
                    'confidence_level': 'none',
                    'key_findings': ['Analysis failed due to parsing error'],
                    'requires_legal_review': True
                }
            },
            'analyzed_at': time.strftime("%Y-%m-%d %H:%M:%S")
        }
    
    # Rest of the methods remain the same as original implementation
    def process_directory(self, directory_path: str, output_path: str = None) -> List[Dict[str, Any]]:
        """Process all JSON files in a directory and save outputs.
        - If output_path is a directory hint (ends with slash/backslash or no extension), save individual
          per-domain files into that directory.
        - If output_path looks like a filename, individual files will be saved to the default results
          directory or the filename's parent directory if provided.
        """

        results = []
        json_files = glob.glob(os.path.join(directory_path, "*.json"))

        # Determine output directory behavior (no aggregated file creation)
        output_dir = None
        if output_path:
            p = Path(output_path)
            is_dir_hint = str(output_path).endswith(("/", "\\")) or p.suffix == ""
            if is_dir_hint:
                output_dir = p
                output_dir.mkdir(parents=True, exist_ok=True)
            else:
                output_dir = p.parent if str(p.parent) not in ("", ".") else None

        print(f"Found {len(json_files)} JSON files to process with enhanced analysis")

        for i, file_path in enumerate(json_files, 1):
            print(f"\n Processing {i}/{len(json_files)}: {os.path.basename(file_path)}")

            # Load scraper data
            scraper_data = self.load_scraper_results(file_path)

            if not scraper_data:
                continue

            # Extract domain URL
            if 'results' in scraper_data and isinstance(scraper_data['results'], list) and len(scraper_data['results']) > 0:
                domain_url = scraper_data['results'][0].get('url', 'unknown')
            else:
                domain_url = scraper_data.get('metadata', {}).get('url', 'unknown')

            content = self.extract_content_for_analysis(scraper_data)
            if not content:
                print(f" No content found in {file_path}")
                continue

            # Enhanced VPPA compliance analysis
            analysis_result = self.analyze_vppa_compliance(content, domain_url)

            # Add source info
            analysis_result['source_file'] = os.path.basename(file_path)
            analysis_result['original_metadata'] = self._extract_metadata_from_scraper_data(scraper_data)

            # Save individual result file, using provided output directory when set
            self.save_individual_result(analysis_result, domain_url, output_dir=output_dir)

            results.append(analysis_result)

            # Minimal log output
            print(f" Analysis complete")

            time.sleep(1)

        return results
    
    def save_individual_result(self, result: Dict[str, Any], domain_url: str, output_dir: Optional[Path] = None):
        """Save only the analysis JSON (domain, vppa_analysis) to file. Analysis metadata excluded from display."""

        # Determine destination directory
        results_dir = output_dir if output_dir else Path("VPPA_Results")
        results_dir.mkdir(parents=True, exist_ok=True)
        
        # Extract domain name from URL
        domain_name = self._extract_domain_name(domain_url)
        
        # Create filename with domain name only 
        filename = f"{domain_name}.json"
        filepath = results_dir / filename
        
        # Ensure domain is present and consistent
        if not result.get('domain'):
            result['domain'] = domain_url

        # Filter to only the required top-level keys 
        allowed_keys = {"domain", "vppa_analysis"}
        individual_data = {k: v for k, v in result.items() if k in allowed_keys}
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(individual_data, f, indent=2, ensure_ascii=False)
        
        print(f" Individual result saved: {filename}")
        
        return str(filepath)
    
    def _normalize_analysis_schema(self, analysis: Dict[str, Any], domain_url: str,
                                   original_content: Dict[str, str], keyword_coverage: float) -> Dict[str, Any]:
        """Ensure the analysis dict has exactly the required top-level keys and nested structure.
        Adds missing sections with safe defaults and harmonizes field names.
        """
        if not isinstance(analysis, dict):
            analysis = {}
        
        # Domain
        if not analysis.get('domain'):
            analysis['domain'] = domain_url
        
        # vppa_analysis
        vppa = analysis.get('vppa_analysis')
        if not isinstance(vppa, dict):
            vppa = {}
            analysis['vppa_analysis'] = vppa
        # Strip document_sources if present
        if 'document_sources' in vppa:
            vppa.pop('document_sources', None)
        
        # legal_framework_analysis
        vppa.setdefault('legal_framework_analysis', {})
        lfa = vppa['legal_framework_analysis']
        lfa.setdefault('issue_identification', [])
        lfa.setdefault('applicable_rules', [])
        lfa.setdefault('fact_pattern_analysis', [])
        
        # consent_duration
        vppa.setdefault('consent_duration', {})
        cd = vppa['consent_duration']
        cd.setdefault('general_data_retention_found', False)
        cd.setdefault('general_retention_statements', [])
        cd.setdefault('general_retention_sources', [])
        cd.setdefault('general_retention_duration', 'not_specified')
        cd.setdefault('general_retention_months', None)
        cd.setdefault('consent_withdrawal_mechanism', False)
        cd.setdefault('consent_withdrawal_statements', [])
        cd.setdefault('consent_withdrawal_sources', [])
        cd.setdefault('legal_risk_factors', [])
        
        # video_sharing
        vppa.setdefault('video_sharing', {})
        vs = vppa['video_sharing']
        vs.setdefault('general_data_sharing_present', False)
        vs.setdefault('general_data_sharing_statement', [])
        vs.setdefault('general_data_sharing_sources', [])
        vs.setdefault('video_sharing_consent', False)
        vs.setdefault('video_disclosure_consent_statement', [])
        vs.setdefault('video_disclosure_consent_source', [])
        vs.setdefault('legal_risk_factors', [])


        try:
            if vs.get('general_data_sharing_present'):
                enriched = []
                for quote in vs.get('general_data_sharing_statement', []):
                    ql = (quote or '').lower()
                    has_video = any(t in ql for t in [
                        'video', 'viewing', 'watched', 'viewing activities', 'stream', 'player'
                    ])
                    has_share = any(t in ql for t in [
                        'share', 'disclose', 'disclosure', 'provide', 'sell', 'transfer'
                    ])
                    has_third_party = any(t in ql for t in [
                        'third party', 'third-party', 'partners', 'vendors', 'platforms', 'affiliates'
                    ])
                    has_consent = any(t in ql for t in [
                        'consent', 'agree', 'opt-in', 'permission', 'authorize'
                    ])
                    if has_video and has_share and has_third_party and has_consent:
                        enriched.append(quote)
                if enriched:
                    vs['video_disclosure_consent_statement'] = enriched
                    vs['video_sharing_consent'] = True
        except Exception:
            pass
        
        # overall_assessment
        vppa.setdefault('overall_assessment', {})
        oa = vppa['overall_assessment']
        oa.setdefault('key_findings', [])
        oa.setdefault('legal_recommendations', [])
        oa.setdefault('requires_legal_review', False)
        oa.setdefault('evidence_quality', 'insufficient')
        
        vppa.setdefault('evidence_analysis', {})
        ea = vppa['evidence_analysis']
        ea.setdefault('explicit_statements_found', False)
        ea.setdefault('inference_level', 'speculative')
        ea.setdefault('source_reliability', 'low')
        ea.setdefault('missing_critical_information', [])
        
        
        return analysis

    def _extract_domain_name(self, url: str) -> str:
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
    
    def _extract_metadata_from_scraper_data(self, scraper_data: Dict[str, Any]) -> Dict[str, Any]:
        """Extract metadata from scraper data, handling both old and new JSON structures"""
        if 'results' in scraper_data and isinstance(scraper_data['results'], list) and len(scraper_data['results']) > 0:
            return {
                'url': scraper_data['results'][0].get('url', 'unknown'),
                'scraped_at': scraper_data['results'][0].get('scraped_at', 'unknown'),
                'status': scraper_data['results'][0].get('status', 'unknown'),
                'rules_used': scraper_data['results'][0].get('rules_used', 0)
            }
        else:
            return scraper_data.get('metadata', {})
    
    def save_enhanced_results(self, results: List[Dict[str, Any]], filename: str, include_simplified: bool = False, output_dir: Optional[Path] = None):
        """Save enhanced VPPA analysis results; if output_dir is provided, save there."""

        # Determine destination directory
        results_dir = output_dir if output_dir else Path("VPPA_Results")
        results_dir.mkdir(parents=True, exist_ok=True)

        # Generate filename if no extension
        if not filename.endswith('.json'):
            timestamp = time.strftime("%Y%m%d_%H%M%S")
            filename = f"enhanced_vppa_analysis_{timestamp}.json"

        filepath = results_dir / filename
        
        # Calculate enhanced summary statistics
        total_domains = len(results)
        successful_analyses = sum(1 for r in results if r.get('vppa_analysis') and r.get('status') != 'error')
        
        risk_distribution = {'low': 0, 'medium': 0, 'high': 0, 'critical': 0, 'unknown': 0}
        
        for result in results:
            vppa_analysis = result.get('vppa_analysis', {})
            risk_level = vppa_analysis.get('overall_assessment', {}).get('vppa_risk_level', 'unknown')
            if risk_level in risk_distribution:
                risk_distribution[risk_level] += 1
        
        # Create comprehensive output
        output_data = {
            'analysis_summary': {
                'total_domains': total_domains,
                'successful_analyses': successful_analyses,
                'analysis_method': 'IRAC_Framework_with_Enhanced_Validation',
                'risk_distribution': risk_distribution,
                'generated_at': time.strftime("%Y-%m-%d %H:%M:%S"),
                'model_used': self.model,
                'enhancement_version': '3.0'
            },
            'detailed_results': results
        }
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(output_data, f, indent=2, ensure_ascii=False)
        
        print(f"\n Enhanced VPPA analysis results saved to: {filepath}")
        
        return str(filepath)
    
    def _create_simplified_report(self, results: List[Dict[str, Any]], base_filename: str) -> str:
        """Create simplified, easy-to-read report"""
        
        simplified_results = []
        
        for result in results:
            domain = result.get('domain', 'Unknown Domain')
            vppa_analysis = result.get('vppa_analysis', {})
            
            # Extract key information
            overall_assessment = vppa_analysis.get('overall_assessment', {})
            consent_duration = vppa_analysis.get('consent_duration', {})
            video_sharing = vppa_analysis.get('video_sharing', {})
            consent_quality = vppa_analysis.get('consent_quality_assessment', {})
            
            # Create simplified structure
            simplified = {
                "domain": domain,
                "analysis_date": time.strftime("%Y-%m-%d %H:%M:%S"),
                
                "risk_assessment": {
                    "overall_risk": overall_assessment.get('vppa_risk_level', 'unknown').upper()
                },
                
                "compliance_status": {
                    "consent_duration": self._simplify_compliance_status(consent_duration.get('vppa_compliance', 'unclear')),
                    "video_sharing": self._simplify_compliance_status(video_sharing.get('vppa_compliance', 'unclear')),
                    "overall_compliant": self._determine_overall_compliance_status(consent_duration, video_sharing)
                },
                
                "key_issues": self._extract_simple_issues(overall_assessment, consent_duration, video_sharing),
                "recommendations": self._simplify_legal_recommendations(overall_assessment.get('legal_recommendations', [])),
                
                "evidence_found": {
                     "general_data_retention": consent_duration.get('general_data_retention_found', False),
                     "consent_withdrawal_mechanism": consent_duration.get('consent_withdrawal_mechanism', False),
                     "general_data_sharing": video_sharing.get('general_data_sharing_present', False),
                     "video_sharing_consent": video_sharing.get('video_sharing_consent', False)
                 }
            }
            
            simplified_results.append(simplified)
        
        # Create summary statistics
        total_domains = len(simplified_results)
        compliant_count = sum(1 for r in simplified_results if r['compliance_status']['overall_compliant'] == 'COMPLIANT')
        non_compliant_count = sum(1 for r in simplified_results if r['compliance_status']['overall_compliant'] == 'NON-COMPLIANT')
        high_risk_count = sum(1 for r in simplified_results if r['risk_assessment']['overall_risk'] in ['HIGH', 'CRITICAL'])
        
        # Create final simplified report
        simplified_report = {
            "summary": {
                "total_domains": total_domains,
                "compliant": compliant_count,
                "non_compliant": non_compliant_count, 
                "high_risk": high_risk_count,
                "analysis_date": time.strftime("%Y-%m-%d"),
                "model_used": "Enhanced VPPA Analyzer v3.0 (DeepSeek R1-0528)"
            },
            "domains": simplified_results
        }
        
        # Generate simplified filename
        simplified_filename = f"simplified_{base_filename}"
        if not simplified_filename.endswith('.json'):
            simplified_filename += '.json'
        
        simplified_filepath = Path("VPPA_Results") / simplified_filename
        
        with open(simplified_filepath, 'w', encoding='utf-8') as f:
            json.dump(simplified_report, f, indent=2, ensure_ascii=False)
        
        return str(simplified_filepath)
    
    def _simplify_compliance_status(self, status: str) -> str:
        """Convert technical compliance status to simple terms"""
        status_map = {
            'compliant': 'COMPLIANT',
            'non_compliant': 'NON-COMPLIANT', 
            'violation_risk': 'HIGH RISK',
            'unclear': 'UNCLEAR',
            'not_applicable': 'N/A'
        }
        return status_map.get(status, 'UNKNOWN')
    
    def _determine_overall_compliance_status(self, consent_duration: Dict, video_sharing: Dict) -> str:
        """Determine simple overall compliance status"""
        duration_status = consent_duration.get('vppa_compliance', 'unclear')
        sharing_status = video_sharing.get('vppa_compliance', 'unclear')
        
        if duration_status == 'non_compliant' or sharing_status in ['violation_risk', 'non_compliant']:
            return 'NON-COMPLIANT'
        elif duration_status == 'compliant' and sharing_status == 'compliant':
            return 'COMPLIANT'
        else:
            return 'UNCLEAR'
    
    def _extract_simple_issues(self, overall: Dict, duration: Dict, sharing: Dict) -> List[str]:
        """Extract key issues in plain English (updated for relaxed criteria)"""
        issues = []
        
        # Duration issues (updated, remove video-specific consent)
        general_retention = duration.get('general_data_retention_found', False)
        
        if not general_retention:
            issues.append("No data retention periods specified")
        
        # Video sharing issues (updated for relaxed criteria)
        general_sharing = sharing.get('general_data_sharing_present', False)
        video_consent = sharing.get('video_sharing_consent', False)
        
        if general_sharing and not video_consent:
            issues.append("General data sharing present but no video-specific consent mentioned")
        elif not general_sharing:
            issues.append("No data sharing practices disclosed")
        
        # Add key findings from overall assessment
        key_findings = overall.get('key_findings', [])
        for finding in key_findings[:3]:  # Top 3 most important
            if not any(existing in finding for existing in issues):  # Avoid similar duplicates
                issues.append(finding)
        
        return issues[:5]  # Limit to top 5 issues
    
    def _simplify_legal_recommendations(self, recommendations: List[str]) -> List[str]:
        """Simplify legal recommendations for easier reading"""
        simple_recs = []
        
        for rec in recommendations[:5]:  # Top 5 recommendations
            # Simplify legal language
            if 'consent duration' in rec.lower() or '24-month' in rec.lower():
                simple_recs.append("Add explicit consent duration (24 months max)")
            elif 'video' in rec.lower() and 'consent' in rec.lower():
                simple_recs.append("Create separate video data consent mechanism")
            elif 'withdrawal' in rec.lower() or 'opt-out' in rec.lower():
                simple_recs.append("Provide clear video consent withdrawal option")
            elif 'privacy notice' in rec.lower():
                simple_recs.append("Update privacy notice for VPPA compliance")
            else:
                # Truncate long recommendations
                simple_recs.append(rec[:80] + "..." if len(rec) > 80 else rec)
        
        return simple_recs
    
    def print_enhanced_summary(self, results: List[Dict[str, Any]]):
        """Print enhanced summary with validation metrics"""
        
        print(f"\n{'='*70}")
        print(f"ENHANCED VPPA ANALYSIS SUMMARY")
        print(f"{'='*70}")
        
        total = len(results)
        successful = sum(1 for r in results if r.get('vppa_analysis') and r.get('status') != 'error')
        
        print(f"Total domains analyzed: {total}")
        print(f"Successful analyses: {successful}")
        
        if successful > 0:
            risk_stats = {'low': 0, 'medium': 0, 'high': 0, 'critical': 0}
            
            for result in results:
                if result.get('vppa_analysis'):
                    # Risk distribution
                    risk_level = result.get('vppa_analysis', {}).get('overall_assessment', {}).get('vppa_risk_level', 'unknown')
                    if risk_level in risk_stats:
                        risk_stats[risk_level] += 1
            
            print(f"\n  Risk Level Distribution:")
            for risk, count in risk_stats.items():
                percentage = (count / successful) * 100 if successful > 0 else 0
                print(f"  {risk.title()}: {count} ({percentage:.1f}%)")
            
            # High-risk findings summary
            high_risk_domains = [
                r for r in results 
                if r.get('vppa_analysis', {}).get('overall_assessment', {}).get('vppa_risk_level') in ['high', 'critical']
            ]
            
            if high_risk_domains:
                print(f"\n High-Risk Domains ({len(high_risk_domains)}):")
                for result in high_risk_domains[:5]:  # Show top 5
                    domain = result.get('domain', 'Unknown')
                    risk_level = result.get('vppa_analysis', {}).get('overall_assessment', {}).get('vppa_risk_level', 'unknown')
                    print(f"  {domain} - Risk: {risk_level}")
        
        print(f"\n Model Used: {self.model} (FREE)")
        #print(f" Enhancement Version: 3.0 (Legal Syllogism + IRAC + Validation)")

def parse_arguments():
    """Parse command line arguments"""
    parser = argparse.ArgumentParser(
        description="Enhanced VPPA Analyzer with Relaxed Legal Criteria",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    # Input options (mutually exclusive)
    input_group = parser.add_mutually_exclusive_group(required=True)
    input_group.add_argument(
        '--file', '-f',
        type=str,
        help='Process a single JSON file from consent scraper'
    )
    input_group.add_argument(
        '--folder', '-d',
        type=str,
        help='Process all JSON files in the specified directory'
    )

    parser.add_argument(
        '--output', '-o',
        type=str,
        help='Output filename for results (auto-generated if not specified)'
    )
        
    return parser.parse_args()

def process_single_file(analyzer: EnhancedVPPAAnalyzer, file_path: str) -> Dict[str, Any]:
    """Process a single JSON file with enhanced VPPA analysis"""
    
    if not os.path.exists(file_path):
        print(f" File not found: {file_path}")
        return None
    
    print(f" Processing: {os.path.basename(file_path)}")
    
    # Load scraper data
    scraper_data = analyzer.load_scraper_results(file_path)
    if not scraper_data:
        print(f" Failed to load scraper data from {file_path}")
        return None
    
    # Extract domain URL and content
    # Handle different JSON structures for domain URL extraction
    if 'results' in scraper_data and isinstance(scraper_data['results'], list) and len(scraper_data['results']) > 0:
        # Use the first result from the array
        domain_url = scraper_data['results'][0].get('url', 'unknown')
    else:
        # Use the root level metadata (old format)
        domain_url = scraper_data.get('metadata', {}).get('url', 'unknown')
    
    content = analyzer.extract_content_for_analysis(scraper_data)
    
    if not content:
        print(f" No content found for analysis in {file_path}")
        return None
        
    
    try:
        analysis_result = analyzer.analyze_vppa_compliance(content, domain_url)
        
        # Add source file information
        analysis_result['source_file'] = os.path.basename(file_path)
        analysis_result['original_metadata'] = analyzer._extract_metadata_from_scraper_data(scraper_data)
        
        # Display results
        validation = analysis_result.get('validation', {})
        confidence_score = validation.get('confidence_score', 0)
        validation_status = validation.get('validation_status', 'unknown')
        
        
        return analysis_result
        
    except Exception as e:
        print(f" Analysis failed for {domain_url}: {e}")
        return None

def main():
    """Main function with command line interface"""
    
    # Parse command line arguments
    args = parse_arguments()
    
    print(" Enhanced VPPA Analyzer with IRAC Framework")
    print("="*60)
    
    try:
        api_key = "<API_KEY>" 
        analyzer = EnhancedVPPAAnalyzer(api_key)
        print(f" Using model: {analyzer.model}")
        print(f" Analysis method: IRAC Framework")
    except Exception as e:
        print(f" Failed to initialize analyzer: {e}")
        return 1
    
    results = []
    
    if args.file:
        # Process single file
        print(f"\n Single File Mode: {args.file}")
        result = process_single_file(analyzer, args.file)
        if result:
            results.append(result)

            output_dir = None
            if args.output:
                p = Path(args.output)
                is_dir_hint = str(args.output).endswith(("/", "\\")) or p.suffix == ""
                if is_dir_hint:
                    output_dir = p
                    output_dir.mkdir(parents=True, exist_ok=True)
                else:
                    output_dir = p.parent if str(p.parent) not in ("", ".") else None

            saved_path = analyzer.save_individual_result(result, result.get('domain', 'unknown'), output_dir=output_dir)
            print(f"\n Results saved to: {saved_path}")
        else:
            print("\n Single file processing failed")
            return 1
    
    elif args.folder:
        # Process directory
        print(f"\n Directory Mode: {args.folder}")
        
        if not os.path.exists(args.folder):
            print(f" Directory not found: {args.folder}")
            return 1
        
        try:
            results = analyzer.process_directory(args.folder, args.output)
            
        except Exception as e:
            print(f" Directory processing failed: {e}")
            return 1
    
    # Final status
    if results:
        successful_count = sum(1 for r in results if r.get('vppa_analysis') and r.get('status') != 'error')
        total_count = len(results)
        
        print(f"   - Total files: {total_count}")
        print(f"   - Successful analyses: {successful_count}")
        print(f"   - Success rate: {(successful_count/total_count)*100:.1f}%")
        
        # Show high-risk domains if any
        high_risk_domains = [
            r for r in results 
            if r.get('vppa_analysis', {}).get('overall_assessment', {}).get('vppa_risk_level') in ['high', 'critical']
        ]
        
        if high_risk_domains:
            print(f"\n  High-Risk Domains Found: {len(high_risk_domains)}")
            for result in high_risk_domains[:3]:
                domain = result.get('domain', 'Unknown')
                risk = result.get('vppa_analysis', {}).get('overall_assessment', {}).get('vppa_risk_level', 'unknown')
                print(f"   - {domain}: {risk} risk")
        else:
            pass  
    
    return 0

if __name__ == "__main__":
    sys.exit(main())