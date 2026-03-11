import json
import time
from mitmproxy import http

class TrafficLogger:
    def __init__(self):
        self.requests = []
    
    def request(self, flow: http.HTTPFlow) -> None:
        self.requests.append({
            'timestamp': time.time(),
            'url': flow.request.pretty_url,
            'method': flow.request.method,
            'headers': dict(flow.request.headers),
            'content': flow.request.content.decode('utf-8', errors='ignore') if flow.request.content else None,
            'host': flow.request.pretty_host
        })

addons = [TrafficLogger()]