import sys
import json
import os
import time
from crawler import SiteCrawler
import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin
import time as time_module
import re
import math
from collections import Counter

CSRF_TOKENS = ['csrf_token', 'csrfmiddlewaretoken', 'authenticity_token', 'token', 'csrf', '_csrf']
SECURITY_HEADERS = ['X-CSRF-Token', 'X-XSRF-Token', 'X-Frame-Options', 'Content-Security-Policy']

class CSRFScanner:
    def __init__(self, target_url):
        self.target_url = target_url
        self.results = []
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        })
        self.session.verify = False
        self.requests_made = 0
        self.start_time = time_module.time()

    def calculate_entropy(self, token):
        """Calculate the entropy of a token to determine its randomness"""
        if not token:
            return 0
        prob = [float(token.count(c)) / len(token) for c in dict.fromkeys(list(token))]
        entropy = -sum([p * math.log(p) / math.log(2.0) for p in prob])
        return entropy

    def check_protections(self, response):
        self.requests_made += 1
        protections = []
        headers = response.headers
        
        for header in SECURITY_HEADERS:
            if header in headers:
                protections.append(f"{header} present: {headers[header]}")
            else:
                protections.append(f"{header} missing")
        
        if 'Set-Cookie' in headers:
            cookies = headers['Set-Cookie'].split(';')
            if any('SameSite=Strict' in c for c in cookies):
                protections.append("SameSite=Strict cookie set")
            elif any('SameSite=Lax' in c for c in cookies):
                protections.append("SameSite=Lax cookie set")
            else:
                protections.append("SameSite attribute missing in cookies")
        
        return protections

    def verify_token_validation(self, form, url):
        """Attempt to verify if token is actually validated server-side"""
        try:
            form_method = form.get('method', 'GET').upper()
            if form_method != 'POST':
                return False
                
            form_action = form.get('action', '')
            form_url = urljoin(url, form_action) if form_action else url
            
            inputs = {inp.get('name'): inp.get('value', '') for inp in form.find_all('input')}
            
            valid_response = self.session.post(form_url, data=inputs)
            
            if any(k.lower() in CSRF_TOKENS for k in inputs.keys()):
                invalid_inputs = inputs.copy()
                for k in invalid_inputs:
                    if k.lower() in CSRF_TOKENS:
                        invalid_inputs[k] = 'INVALID_TOKEN_TEST'
                invalid_response = self.session.post(form_url, data=invalid_inputs)
                
                if valid_response.status_code == invalid_response.status_code:
                    return False
            return True
        except:
            return False

    def scan_form(self, form, url):
        try:
            form_method = form.get('method', 'GET').upper()
            if form_method not in ['POST', 'PUT', 'DELETE']:
                return None
            
            form_action = form.get('action', '')
            form_url = urljoin(url, form_action) if form_action else url
            
            csrf_fields = [inp for inp in form.find_all('input') 
                          if inp.get('name', '').lower() in CSRF_TOKENS]
            
            token_validation = self.verify_token_validation(form, url) if csrf_fields else False
            
            vulnerability = {
                'url': form_url,
                'form_method': form_method,
                'form_action': form_action,
                'csrf_fields': [{
                    'name': f.get('name'), 
                    'type': f.get('type'),
                    'value_present': bool(f.get('value')),
                    'entropy': self.calculate_entropy(f.get('value', ''))
                } for f in csrf_fields],
                'protections': [],
                'vulnerable': False,
                'description': '',
                'token_validation': token_validation
            }
            
            if len(csrf_fields) == 0:
                vulnerability['vulnerable'] = True
                vulnerability['description'] = "No CSRF protection token found in state-changing form"
            elif not any(field.get('value') for field in csrf_fields):
                vulnerability['vulnerable'] = True
                vulnerability['description'] = "CSRF token present but empty value"
            elif any(field['entropy'] < 3.0 for field in vulnerability['csrf_fields']):
                vulnerability['vulnerable'] = True
                vulnerability['description'] = "CSRF token present but has low entropy (potentially predictable)"
            elif not token_validation:
                vulnerability['vulnerable'] = True
                vulnerability['description'] = "CSRF token present but server validation appears weak"
            
            return vulnerability

        except Exception as e:
            print(f"Error scanning form at {url}: {str(e)}")
            return None

    def scan_page(self, url):
        try:
            print(f"Scanning URL: {url}")
            response = self.session.get(url, timeout=10)
            protections = self.check_protections(response)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            for form in soup.find_all('form'):
                vulnerability = self.scan_form(form, url)
                if vulnerability:
                    vulnerability['protections'] = protections
                    if vulnerability['vulnerable']:
                        self.results.append(vulnerability)
                        print(f"CSRF Vulnerability found at {url}: {vulnerability['description']}")
                    else:
                        print(f"Form at {url} appears protected against CSRF")

        except Exception as e:
            print(f"Error scanning {url}: {str(e)}")

    def generate_report(self):
        report_id = f"csrf_{int(time.time())}"
        scan_duration = time_module.time() - self.start_time
        
        report_data = {
            'scan_id': report_id,
            'target_url': self.target_url,
            'timestamp': time.time(),
            'vulnerabilities': self.results,
            'scan_type': 'CSRF',
            'summary': {
                'total_pages_scanned': len(self.results),
                'vulnerable_forms': len([r for r in self.results if r['vulnerable']]),
                'protected_forms': len([r for r in self.results if not r['vulnerable']]),
                'requests_made': self.requests_made,
                'scan_duration': round(scan_duration, 2)
            }
        }
        
        os.makedirs('reports', exist_ok=True)
        report_path = os.path.join('reports', f'{report_id}.json')
        
        with open(report_path, 'w') as f:
            json.dump(report_data, f, indent=2)
        
        print(f"REPORT_GENERATED:{report_id}")
        return report_id

def main(target_url):
    print(f"Starting CSRF scan for {target_url}")
    
    crawler = SiteCrawler(target_url)
    crawler.crawl(target_url, depth=2)
    
    scanner = CSRFScanner(target_url)
    for url in crawler.links:
        scanner.scan_page(url)
    
    report_id = scanner.generate_report()
    return report_id

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python csrf.py <target_url>")
        sys.exit(1)
    main(sys.argv[1])