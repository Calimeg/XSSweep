'''
XSSweep - Modern XSS Scanner
Copyright under the MIT license
'''
import requests, json, random
##### Warna ####### 
N = '\033[0m'
W = '\033[1;37m'
R = '\033[1;31m'
G = '\033[1;32m'
Y = '\033[1;33m'
C = '\033[1;36m'
##### User Agents #####
AGENTS = [
    {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36'},
    {'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 26_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.5.2 Safari/605.1.15'},
    {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:152.0) Gecko/20100101 Firefox/152.0'},
    {'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36'},
    {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36 Edg/150.0.0.0'},
]
def random_agent():
    return random.choice(AGENTS)
#####################
def session(proxies,headers,cookie):
    r=requests.Session()
    if proxies:
        try:
            raw = json.loads(proxies)
            if isinstance(raw, dict):
                r.proxies = {k: v for k, v in raw.items() if k in ("http", "https")}
        except (json.JSONDecodeError, ValueError):
            pass
    if headers:
        r.headers.update(headers)  # update() au lieu de = 
    if cookie and cookie.strip():
        try:
            r.cookies.update(json.loads(cookie))
        except (json.JSONDecodeError, ValueError):
            pass
    return r

logo=G+r"""__  ______ ____                         
\ \/ / ___/ ___|_      _____  ___ _ __  
 \  /\___ \___ \ \ /\ / / _ \/ _ \ '_ \ 
 /  \ ___) |__) \ V  V /  __/  __/ |_) |
/_/\_\____/____/ \_/\_/ \___|\___| .__/ 
                                 |_|    
<<<<<<< XSSweep v1.0 >>>>>>>
"""