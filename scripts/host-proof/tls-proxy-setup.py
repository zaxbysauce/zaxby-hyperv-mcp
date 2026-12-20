import json
import os
import urllib.error
import urllib.request

base = 'http://127.0.0.1:8474'
tok = os.environ.get('TOXIPROXY_AUTH_TOKEN', '')
def req(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(base + path, data=data, method=method)
    r.add_header('Authorization', 'Bearer ' + tok)
    r.add_header('Content-Type', 'application/json')
    try:
        return urllib.request.urlopen(r, timeout=8).read().decode()
    except urllib.error.HTTPError as e:
        return f"HTTP{e.code} {e.read().decode()[:200]}"
print('delete:', req('DELETE', '/proxies/synthdep'))
print('create tls:', req('POST', '/proxies', {'name': 'synthdep', 'listen': '0.0.0.0:15000',
      'upstream': '127.0.0.1:16000', 'tls': True}))
print('get:', req('GET', '/proxies/synthdep'))
