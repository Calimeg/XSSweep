from collections import deque
from concurrent.futures import ThreadPoolExecutor

from lib.helper.Log import *
from lib.helper.helper import *
from lib.core import *
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, urlunparse


CRAWL_WORKERS = 5


def _normalize_url(url):
    p = urlparse(url)
    scheme = p.scheme.lower()
    netloc = p.netloc.lower()
    path = p.path or "/"
    if not netloc:
        return url
    return urlunparse((scheme, netloc, path, p.params, p.query, ""))


class crawler:

    @classmethod
    def getLinks(self, base, proxy, headers, cookie, visited, conn=None, base_domain=None):
        lst = []
        try:
            if conn is None:
                conn = session(proxy, headers, cookie)
            text = conn.get(base, timeout=10, verify=False).text
            isi = BeautifulSoup(text, "html.parser")

            for obj in isi.find_all("a", href=True):
                url = obj["href"]
                absolute_url = urljoin(base, url)
                norm = _normalize_url(absolute_url)

                if norm in visited:
                    continue
                if url.startswith("mailto:") or url.startswith("javascript:"):
                    continue
                if absolute_url.startswith("http://") or absolute_url.startswith("https://"):
                    if base_domain:
                        link_domain = urlparse(absolute_url).netloc.lower()
                        if link_domain != base_domain and not link_domain.endswith("." + base_domain):
                            continue
                    lst.append(norm)
                    visited.add(norm)
        except Exception as e:
            Log.info("Crawler error for " + base + ": " + str(e))

        return lst

    @classmethod
    def crawl(self, base, depth, proxy, headers, payload, method, cookie, waf_mode=False, encoding=None):
        visited = set()
        queue = deque()
        queue.append((base, 0))
        visited.add(_normalize_url(base))

        base_domain = urlparse(base).netloc.lower()

        core.main(base, proxy, headers, payload, cookie, method, waf_mode=waf_mode, encoding=encoding)

        conn = session(proxy, headers, cookie)

        with ThreadPoolExecutor(max_workers=CRAWL_WORKERS) as executor:
            while queue:
                current_url, current_depth = queue.popleft()

                if current_depth > depth:
                    continue

                links = self.getLinks(current_url, proxy, headers, cookie, visited, conn, base_domain=base_domain)

                for url in links:
                    if url.startswith("https://") or url.startswith("http://"):
                        executor.submit(core.main, url, proxy, headers, payload, cookie, method, waf_mode=waf_mode, encoding=encoding)

                    if current_depth + 1 <= depth:
                        queue.append((url, current_depth + 1))
