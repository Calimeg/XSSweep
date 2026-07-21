from lib.helper.helper import session, N, W, R, G, Y, C
from lib.helper.Log import Log
from lib.encoder import encode_payload, WAF_BYPASS_ENCODINGS
from lib.payloads import (generate_payloads,
                          generate_payloads_for_context, get_mxss_payloads)
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, urlunparse, unquote
from datetime import datetime
from html import unescape
import requests
import json
import threading
import re
import random

REQUEST_TIMEOUT = 10
REQUEST_VERIFY = True

_findings = []
_findings_lock = threading.Lock()

NON_EXECUTABLE_PARENTS = {"textarea", "title", "noscript", "template", "style", "xmp", "script"}


def _build_test_url(base_url, param_name, param_value):
    parsed = urlparse(base_url)
    params = parse_qs(parsed.query)
    params[param_name] = [param_value]
    new_query = urlencode(params, doseq=True)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path,
                        parsed.params, new_query, parsed.fragment))


def _extract_url_params(url):
    parsed = urlparse(url)
    params = {}
    if parsed.query:
        for part in parsed.query.split("&"):
            if "=" in part:
                key = part.split("=", 1)[0]
                params.setdefault(key, [])
            else:
                params.setdefault(part, [])
    return parsed, params


class core:

    @staticmethod
    def generate_payloads(count=10, waf_mode=False, context=None):
        if context:
            return generate_payloads_for_context(context, count=count, waf_mode=waf_mode)
        return generate_payloads(count=count, waf_mode=waf_mode)

    @staticmethod
    def reset_findings():
        global _findings
        with _findings_lock:
            _findings = []

    @staticmethod
    def get_findings():
        with _findings_lock:
            return list(_findings)

    @staticmethod
    def print_summary(target):
        findings = core.get_findings()
        now = datetime.now()

        line = "=" * 50
        print("\n" + G + line + N)
        print(G + " " * 15 + "RÉCAPITULATIF DU SCAN" + N)
        print(G + line + N)
        print(" " + Y + "Cible" + N + " : " + target)
        print(" " + Y + "Date " + N + " : " + now.strftime("%d/%m/%Y %H:%M:%S"))

        if not findings:
            print(" " + R + "─" * 45 + N)
            print(" " + R + " Aucune vulnérabilité trouvée." + N)
            print(G + line + N)
            return

        print(" " + W + "─" * 45 + N)
        header = f" {'Type':<20} {'Trouvés':<8} {'Exemple':<15}"
        print(header)
        print(" " + W + "─" * 45 + N)

        by_type = {}
        for f in findings:
            t = f["type"]
            by_type.setdefault(t, [])
            by_type[t].append(f)

        type_labels = {
            "url_param": "URL paramètre",
            "form_get": "Formulaire GET",
            "form_post": "Formulaire POST",
            "stored_xss": "XSS stocké",
            "multi_payload": "Multi-payload",
            "mxss": "Mutation XSS",
            "link_param": "Lien paramètre",
        }

        total = 0
        for t, items in sorted(by_type.items()):
            label = type_labels.get(t, t)
            first_url = items[0]["url_faille"][:45] + "..." if len(items[0]["url_faille"]) > 48 else items[0]["url_faille"]
            cnt = len(items)
            total += cnt
            print(f" {label:<20} {G}{cnt:<8}{N} {first_url}")

        print(" " + W + "─" * 45 + N)
        print(f" {'TOTAL':<20} {C}{total:<8}{N}")
        print(G + line + N)

    @staticmethod
    def write_output(output_path, target):
        findings = core.get_findings()
        now = datetime.now()
        report = {
            "outil": "XSSweep",
            "version": "1.0",
            "date_scan": now.strftime("%d/%m/%Y %H:%M:%S"),
            "cible": target,
            "statut": "aucune_vuln_trouvee" if not findings else "vulns_trouvees",
            "total_trouvees": len(findings),
            "failles": findings
        }
        try:
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, ensure_ascii=False)
            if findings:
                Log.high("Report saved to " + output_path + " (" + str(len(findings)) + " vulns)")
            else:
                Log.info("Report saved to " + output_path + " (0 vulns)")
        except Exception as e:
            Log.warning("Failed to write report: " + str(e))

    def __init__(self, url, proxy, headers, payload, cookie, waf_mode=False, crawl_mode=True, encoding=None):
        self.url = url
        self.payload_obj = payload
        self.payload_str = payload["payload"]
        self.session = session(proxy, headers, cookie)
        self.body = None
        self.waf_mode = waf_mode
        self.crawl_mode = crawl_mode
        self.context = None
        self._filter_map = {}
        self.encoding = encoding

    def _combined_probe(self):
        parsed, params = _extract_url_params(self.url)

        if not params:
            self._filter_probe_form()
            self.context = "html_body"
            return

        first_param = list(params.keys())[0]

        # A single request carries both the per-class filter markers and the
        # context marker, replacing the previous 4 filter requests + 1 context request.
        probe_map = {
            "angle": ("XSSEP1", "XSSEP2", "<>"),
            "quote": ("XSSEP3", "XSSEP4", "\"'"),
            "paren": ("XSSEP5", "XSSEP6", "()"),
            "slash": ("XSSEP7", "XSSEP8", "/"),
        }
        marker = "XSSEP0" + str(random.randint(100000, 999999))
        value = "|".join(start + chars + end for start, end, chars in probe_map.values()) + "|" + marker

        test_url = _build_test_url(self.url, first_param, value)
        try:
            resp = self.session.get(test_url, timeout=REQUEST_TIMEOUT, verify=REQUEST_VERIFY)
            raw = resp.text
        except Exception:
            raw = ""

        self._filter_map = {}
        for name, (start, end, chars) in probe_map.items():
            full = start + chars + end
            if full in raw:
                self._filter_map[name] = "raw"
            elif full in unescape(raw):
                self._filter_map[name] = "entity"
            else:
                stripped = start + end
                self._filter_map[name] = "blocked" if stripped in raw else "unknown"

        Log.info("Filter probe: " + str(self._filter_map))

        if marker not in raw:
            self.context = "html_body"
            if self._filter_map.get("angle") in ("blocked", "entity"):
                self.context = "attribute"
            return

        inside_script = re.search(
            r'<script[^>]*>.*?' + re.escape(marker) + r'.*?</script>',
            raw, re.DOTALL | re.IGNORECASE
        )
        inside_comment = re.search(
            r'<!--.*?' + re.escape(marker) + r'.*?-->',
            raw, re.DOTALL
        )
        inside_attr = re.search(
            r'<[^>]*?(?:' + re.escape(marker) + r')[^>]*?>',
            raw, re.DOTALL
        )
        inside_href = re.search(
            r'<[^>]*?href\s*=\s*["\'][^"\']*?' + re.escape(marker) + r'[^"\']*?["\']',
            raw, re.DOTALL | re.IGNORECASE
        )
        inside_src = re.search(
            r'<[^>]*?src\s*=\s*["\'][^"\']*?' + re.escape(marker) + r'[^"\']*?["\']',
            raw, re.DOTALL | re.IGNORECASE
        )

        if inside_script and not inside_comment:
            self.context = "script_js"
        elif inside_href or inside_src:
            self.context = "url"
        elif inside_attr:
            self.context = "attribute"
        else:
            self.context = "html_body"

        if self.context == "html_body" and self._filter_map.get("angle") in ("blocked", "entity"):
            self.context = "attribute"

    def _filter_probe_form(self):
        try:
            bs = BeautifulSoup(self.body or "", "html.parser")
            for f in bs.find_all("form"):
                action = f.get("action", "")
                method = f.get("method", "get").lower().strip()
                inputs = f.find_all(["input", "textarea"])
                first = None
                for inp in inputs:
                    n = inp.get("name")
                    if n:
                        first = n
                        break
                if not first:
                    continue
                base = urljoin(self.url, action)
                checks = {
                    "angle": "<>",
                    "quote": "\"'",
                    "paren": "()",
                    "slash": "/",
                }
                for name, chars in checks.items():
                    probe = "Pb_" + name + "_" + chars + "_end"
                    try:
                        if method == "post":
                            resp = self.session.post(base, data={first: probe},
                                                     timeout=REQUEST_TIMEOUT, verify=REQUEST_VERIFY)
                        else:
                            sep = "&" if "?" in base else "?"
                            resp = self.session.get(base + sep + first + "=" + probe,
                                                    timeout=REQUEST_TIMEOUT, verify=REQUEST_VERIFY)
                        raw = resp.text
                        if probe in raw:
                            self._filter_map[name] = "raw"
                        elif probe in unescape(raw) and probe not in raw:
                            self._filter_map[name] = "entity"
                        else:
                            stripped = probe
                            for c in chars:
                                stripped = stripped.replace(c, "")
                            if stripped in raw:
                                self._filter_map[name] = "blocked"
                            else:
                                self._filter_map[name] = "unknown"
                    except Exception:
                        self._filter_map[name] = "error"
                Log.info("Filter probe (form): " + str(self._filter_map))
                return True
        except Exception as e:
            Log.info("Form filter probe error: " + str(e))
        return False

    def _detect_waf(self):
        parsed, params = _extract_url_params(self.url)
        if not params:
            return False
        first_param = list(params.keys())[0]

        benign = "WAF_" + str(random.randint(100000, 999999))
        test_url = _build_test_url(self.url, first_param, benign)
        try:
            resp = self.session.get(test_url, timeout=REQUEST_TIMEOUT, verify=REQUEST_VERIFY)
            if resp.status_code in (403, 406, 429, 503):
                return True
            if benign not in resp.text:
                return False
        except Exception:
            return False

        payload = "<script>alert(123456)</script>"
        test_url = _build_test_url(self.url, first_param, payload)
        try:
            resp = self.session.get(test_url, timeout=REQUEST_TIMEOUT, verify=REQUEST_VERIFY)
            if resp.status_code in (403, 406, 429, 503):
                return True
            if payload in resp.text:
                return False
            raw_decoded = unescape(resp.text)
            if payload in raw_decoded:
                return False
            for enc in ["url", "double_url", "unicode_js", "base64"]:
                encoded = encode_payload(payload, enc)
                if encoded in resp.text or encoded in raw_decoded:
                    return False
            return True
        except Exception:
            return False

    def _is_exploitable(self, resp_text, payload_str):
        if not payload_str or payload_str not in resp_text:
            return False

        has_angle = "<" in payload_str or ">" in payload_str
        is_script_breakout = payload_str.startswith("';") or payload_str.startswith('";') or "</script>" in payload_str.lower()
        has_active_tag = bool(re.search(r'<[a-zA-Z/][^>]*>', payload_str))

        for tag in NON_EXECUTABLE_PARENTS:
            if is_script_breakout and tag == "script":
                continue
            for m in re.finditer(re.escape(payload_str), resp_text):
                before = resp_text[:m.start()]
                opens = len(re.findall(r'<' + tag + r'(?:\s[^>]*)?>', before, re.IGNORECASE))
                closes = len(re.findall(r'</' + tag + r'\s*>', before, re.IGNORECASE))
                if opens > closes:
                    # mXSS / style-breaking payloads carry their own tags and may be
                    # mutated out of the non-executable context by the HTML parser,
                    # so an enclosing <style>/<script> must not auto-reject them.
                    if tag in ("style", "script") and has_active_tag:
                        continue
                    return False

        if self._filter_map.get("angle") == "entity":
            if has_angle:
                return False

        comment_pattern = r'<!--.*?' + re.escape(payload_str) + r'.*?-->'
        if re.search(comment_pattern, resp_text, re.DOTALL):
            return False

        return True

    def _save_xss(self, url, payload, method, finding_type, param=None, encoding=None):
        now = datetime.now()
        finding = {
            "severite": "haute",
            "url_faille": url,
            "payload": payload,
            "methode": method,
            "type": finding_type,
            "date": now.strftime("%d/%m/%Y"),
            "heure": now.strftime("%H:%M:%S"),
            "confirme": True,
        }
        if param:
            finding["parametre"] = param
        if encoding:
            finding["encodage"] = encoding
        with _findings_lock:
            for f in _findings:
                if (f["url_faille"] == url and f.get("parametre") == param
                        and f["type"] == finding_type):
                    return
            finding["id"] = len(_findings) + 1
            _findings.append(finding)
        Log.high("Detected XSS (" + method + ") at " + url)
        if encoding and encoding != "none":
            Log.info("  Encoding: " + encoding)

    def _test_payload(self, test_url, payload_str, method, finding_type, param_name=None):
        if method != "get" and not param_name:
            return False
        try:
            if method == "get":
                resp = self.session.get(test_url, timeout=REQUEST_TIMEOUT, verify=REQUEST_VERIFY)
            else:
                resp = self.session.post(test_url, data={param_name: payload_str},
                                         timeout=REQUEST_TIMEOUT, verify=REQUEST_VERIFY)
        except Exception as e:
            Log.warning("Request failed for " + test_url + ": " + str(e))
            return False

        raw = resp.text

        if payload_str in raw:
            url_decoded = unquote(payload_str)
            if url_decoded != payload_str and url_decoded in raw:
                payload_str = url_decoded

        if self._is_exploitable(raw, payload_str):
            self._save_xss(resp.url, payload_str, method.upper(), finding_type, param_name)
            return True

        return False

    def _maybe_encode(self, s):
        enc = self.encoding
        if not enc or enc == "none":
            return s
        if enc == "auto":
            fm = self._filter_map
            if fm.get("angle") in ("entity", "blocked"):
                return encode_payload(s, "html_entity")
            return s
        return encode_payload(s, enc)

    def _waf_payloads(self, base=None):
        raw = base or self.payload_str
        variants = [self._maybe_encode(raw)]
        if not self.waf_mode:
            return variants
        for enc in WAF_BYPASS_ENCODINGS:
            if enc == "fromcharcode":
                continue
            variants.append(encode_payload(raw, enc))
        return variants

    def _process_form(self, method):
        bsObj = BeautifulSoup(self.body or "", "html.parser")
        forms = bsObj.find_all("form")

        if not forms:
            return

        for form in forms:
            try:
                action = form["action"]
            except KeyError:
                action = self.url

            form_method = form.get("method", "get").lower().strip()
            if form_method != method:
                continue

            method_label = "POST" if method == "post" else "GET"
            Log.warning("Target have form with " + method_label + " method: " + C + urljoin(self.url, action))
            Log.info("Collecting form input key.....")

            keys = {}
            for key in form.find_all(["input", "textarea"]):
                try:
                    if key["type"] == "submit":
                        keys.update({key["name"]: key["name"]})
                    else:
                        try_name = key["name"]
                        keys.update({try_name: self.payload_str})
                        Log.info("Form key name: " + G + try_name + N + " value: " + G + self.payload_str)
                except Exception:
                    pass

            if not keys:
                continue

            Log.info("Sending payloads (" + method_label + ") method...")
            for p in self._waf_payloads():
                data = {k: p for k in keys}
                finding_type = "form_" + method

                try:
                    if method == "post":
                        req = self.session.post(urljoin(self.url, action), data=data,
                                                timeout=REQUEST_TIMEOUT, verify=REQUEST_VERIFY)
                    else:
                        req = self.session.get(urljoin(self.url, action), params=data,
                                               timeout=REQUEST_TIMEOUT, verify=REQUEST_VERIFY)
                except Exception as e:
                    Log.warning("Form request failed: " + str(e))
                    continue

                if self._is_exploitable(req.text, p):
                    self._save_xss(urljoin(self.url, req.url), p, method_label, finding_type)
                if method == "post":
                    Log.info("POST sent, checking for stored XSS on GET pages...")
                    self._check_stored_xss(p, finding_type)

    def _check_stored_xss(self, payload, finding_type):
        check_urls = [self.url]
        try:
            bs = BeautifulSoup(self.body or "", "html.parser")
            for f in bs.find_all("form", action=True):
                check_urls.append(urljoin(self.url, f["action"]))
            target_domain = urlparse(self.url).netloc.lower()
            link_count = 0
            for a in bs.find_all("a", href=True):
                if link_count >= 20:
                    break
                abs_url = urljoin(self.url, a["href"])
                pd = urlparse(abs_url)
                if pd.scheme not in ("http", "https", ""):
                    continue
                ld = pd.netloc.lower()
                if ld and ld != target_domain and not ld.endswith("." + target_domain):
                    continue
                if abs_url not in check_urls:
                    check_urls.append(abs_url)
                    link_count += 1
        except Exception as e:
            Log.info("Stored XSS link crawl error: " + str(e))
        seen = set()
        for page in check_urls:
            if page in seen:
                continue
            seen.add(page)
            try:
                resp = self.session.get(page, timeout=REQUEST_TIMEOUT, verify=REQUEST_VERIFY)
                if payload not in resp.text:
                    continue
                if self._is_exploitable(resp.text, payload):
                    self._save_xss(resp.url, payload, "POST", "stored_xss")
                    return
            except Exception:
                continue

    def _scan_get_links(self):
        bsObj = BeautifulSoup(self.body or "", "html.parser")
        links = bsObj.find_all("a", href=True)
        target_domain = urlparse(self.url).netloc.lower()
        link_count = 0
        for a in links:
            if link_count >= 25:
                break
            url = a["href"]
            parsed = urlparse(url)
            if parsed.scheme not in ("http", "https", ""):
                continue

            base = urljoin(self.url, a["href"])
            parsed_base = urlparse(base)
            link_domain = parsed_base.netloc.lower()
            if link_domain != target_domain and not link_domain.endswith("." + target_domain):
                continue
            query = parsed_base.query
            if query == "":
                continue

            link_count += 1
            Log.warning("Found link with query: " + G + query + N + " Maybe a vuln XSS point")

            link_params = parse_qs(query)
            param_names = list(link_params.keys())

            for p in self._waf_payloads():
                for param_name in param_names:
                    test_url = _build_test_url(base, param_name, p)
                    Log.info("Query (GET) : " + test_url)
                    if self._test_payload(test_url, p, "get", "link_param", param_name):
                        break
                else:
                    continue
                break

    def _scan_current_url(self):
        parsed, params = _extract_url_params(self.url)
        if not params:
            return

        Log.warning("Target URL has query: " + G + parsed.query + N + " Testing parameters")

        for param in params:
            for p in self._waf_payloads():
                test_url = _build_test_url(self.url, param, p)
                Log.info("Query (GET) : " + test_url)
                if self._test_payload(test_url, p, "get", "url_param", param):
                    break

    def _scan_multi_payload(self):
        parsed, params = _extract_url_params(self.url)
        if not params:
            return
        for level in range(2):
            payloads = core.generate_payloads(count=5, waf_mode=self.waf_mode, context=self.context)
            matched = False
            for p_obj in payloads:
                p = self._maybe_encode(p_obj["payload"])

                for param in params:
                    test_url = _build_test_url(self.url, param, p)
                    Log.info("Trying payload [" + str(p_obj["tag"]) + "][" + str(p_obj.get("event", "")) + "]")
                    if self._test_payload(test_url, p, "get", "multi_payload", param):
                        matched = True
                        break
                if matched:
                    break
            if matched:
                Log.info("Multi-payload match found")
                return True
            Log.info("Round " + str(level + 1) + ": no match, trying more variants...")
        return False

    def _scan_mxss(self):
        parsed, params = _extract_url_params(self.url)
        if not params:
            return

        mxss_payloads = get_mxss_payloads(count=5)
        Log.info("Scanning with " + str(len(mxss_payloads)) + " mXSS payloads...")

        for p_obj in mxss_payloads:
            p = p_obj["payload"]
            for param in params:
                test_url = _build_test_url(self.url, param, p)
                try:
                    resp = self.session.get(test_url, timeout=REQUEST_TIMEOUT, verify=REQUEST_VERIFY)
                except Exception as e:
                    Log.warning("mXSS request failed: " + str(e))
                    continue

                if p in resp.text and self._is_exploitable(resp.text, p):
                    self._save_xss(resp.url, p, "GET", "mxss", param)
                    Log.info("  mXSS reflected - potential mutation XSS")
                    break

    def run(self, method=2):
        print(W + "*" * 15)
        Log.info("Checking connection to: " + Y + self.url)
        try:
            ctr = self.session.get(self.url, timeout=REQUEST_TIMEOUT, verify=REQUEST_VERIFY)
            self.body = ctr.text
            self.url = ctr.url
        except Exception as e:
            Log.info("Connection error: " + str(e))
            return

        if ctr.status_code >= 400:
            Log.warning("HTTP " + str(ctr.status_code) + " — continuing scan (XSS may still be present)")

        Log.info("Connection established " + G + str(ctr.status_code))

        if self.waf_mode:
            Log.info("WAF bypass mode enabled")

        self._combined_probe()
        Log.info("Filter probe complete")

        Log.info("Detected reflection context: " + C + self.context + N)

        waf_detected = self._detect_waf()
        if waf_detected:
            Log.warning("WAF detected! Enabling advanced bypass techniques")
            self.waf_mode = True
        elif self._filter_map.get("angle") in ("entity", "blocked"):
            Log.warning("Filter detected (" + self._filter_map["angle"] + "), auto-enabling bypass techniques")
            self.waf_mode = True

        if method >= 2:
            self._process_form("post")
            self._scan_current_url()
            if self.crawl_mode:
                self._scan_get_links()
            self._process_form("get")
            self._scan_multi_payload()
        elif method == 1:
            self._process_form("post")
        elif method == 0:
            self._scan_current_url()
            if self.crawl_mode:
                self._scan_get_links()
            self._process_form("get")
            self._scan_multi_payload()

        if method != 1:
            self._scan_mxss()

        Log.info("Scan complete for " + Y + self.url)

    @staticmethod
    def main(url, proxy, headers, payload, cookie, method=2, waf_mode=False, crawl_mode=True, encoding=None):
        scanner = core(url, proxy, headers, payload, cookie, waf_mode=waf_mode, crawl_mode=crawl_mode, encoding=encoding)
        scanner.run(method)

    @staticmethod
    def finish(target):
        core.print_summary(target)
