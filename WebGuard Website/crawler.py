import requests
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import re

class SiteCrawler:
    def __init__(self, base_url):
        self.base_url = self.normalize_url(base_url)
        self.visited = set()
        self.links = set()
        self.forms = []
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        })
        self.session.verify = False

    @staticmethod
    def normalize_url(url):
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        parsed = urlparse(url)
        return f"{parsed.scheme}://{parsed.netloc}"

    def is_same_domain(self, url):
        return urlparse(url).netloc == urlparse(self.base_url).netloc

    def crawl(self, url, depth=3, current_depth=0):
        if current_depth >= depth or url in self.visited or not self.is_same_domain(url):
            return
            
        self.visited.add(url)
        
        try:
            response = self.session.get(url, timeout=10)
            if response.status_code == 200 and 'text/html' in response.headers.get('Content-Type', ''):
                soup = BeautifulSoup(response.text, 'html.parser')
                
                for link in soup.find_all('a', href=True):
                    full_url = urljoin(url, link['href'])
                    if full_url not in self.visited and self.is_same_domain(full_url):
                        self.links.add(full_url)
                        self.crawl(full_url, depth, current_depth + 1)
                
                for form in soup.find_all('form'):
                    form_action = form.get('action', '')
                    form_method = form.get('method', 'GET').upper()
                    form_inputs = []
                    
                    for inp in form.find_all('input'):
                        form_inputs.append({
                            'name': inp.get('name'),
                            'type': inp.get('type', 'text'),
                            'value': inp.get('value')
                        })
                    
                    full_url = urljoin(url, form_action) if form_action else url
                    self.forms.append({
                        'url': full_url,
                        'method': form_method,
                        'inputs': form_inputs
                    })

        except Exception as e:
            print(f"Error crawling {url}: {str(e)}")

    def get_site_map(self):
        return {
            'base_url': self.base_url,
            'pages': list(self.links),
            'forms': self.forms
        }

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python crawler.py <target_url> [depth]")
        sys.exit(1)
    
    depth = int(sys.argv[2]) if len(sys.argv) > 2 else 3
    crawler = SiteCrawler(sys.argv[1])
    crawler.crawl(sys.argv[1], depth)
    
    print(f"Crawled {len(crawler.links)} URLs:")
    for url in crawler.links:
        print(f" - {url}")
    
    print(f"\nFound {len(crawler.forms)} forms:")
    for form in crawler.forms:
        print(f" - {form['method']} {form['url']}")