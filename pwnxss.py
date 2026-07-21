'''
XSSweep - Modern XSS Scanner
'''
import argparse
import lib.core as _core
from lib.helper.helper import *
from lib.helper.Log import *
from lib.core import *
from lib.encoder import ENCODINGS
from lib.payloads import TAGS, EVENTS, FUNCTIONS, generate_payloads, generate_single
from lib.crawler.crawler import *

epilog = """
Examples:
  pwnxss -u http://target.com/page?name=test
  pwnxss -u http://target.com/page?name=test --waf
  pwnxss -u http://target.com/page?name=test --waf --bypass 3
  pwnxss --single http://target.com/page?name=test -o results.json
"""


def resolve_payload(getopt, waf_mode=False):
    if getopt.payload is not None:
        return {"payload": getopt.payload, "tag": "custom", "event": None,
                "js": getopt.payload, "autofire": True, "pattern": "custom"}
    return generate_single(waf_mode=waf_mode)


def show_banner():
    print(logo)
    Log.info("Starting XSSweep (Modern Mode)")


def start():
    parse = argparse.ArgumentParser(
        formatter_class=argparse.RawTextHelpFormatter,
        usage="pwnxss -u <target> [options]",
        epilog=epilog,
        add_help=False
    )

    pos_opt = parse.add_argument_group("Options")
    pos_opt.add_argument("--help", action="store_true", default=False, help="Show usage and help parameters")
    pos_opt.add_argument("-u", metavar="", help="Target URL (crawl mode)")
    pos_opt.add_argument("--depth", metavar="", help="Crawl depth. Default: 2", default=2)
    pos_opt.add_argument("--payload", metavar="", help="Custom payload", default=None)
    pos_opt.add_argument("--method", metavar="", type=int, default=2, choices=[0, 1, 2],
                         help="Method: 0=GET, 1=POST, 2=GET+POST (default)")
    pos_opt.add_argument("--single", metavar="", help="Single URL scan (no crawl)")
    pos_opt.add_argument("--proxy", default=None, metavar="", help='Proxy JSON (e.g. {"https":"https://10.10.1.10:1080"})')
    pos_opt.add_argument("--about", action="store_true", help="Print about XSSweep")
    pos_opt.add_argument("--cookie", metavar="", default='{"ID":"1094200543"}', help="Cookies JSON")
    pos_opt.add_argument("-o", "--output", metavar="", default=None, help="Export results to JSON")

    bypass_opt = parse.add_argument_group("WAF Bypass & Evasion")
    bypass_opt.add_argument("--waf", action="store_true", help="Enable WAF bypass mode (auto-detected if WAF present)")
    bypass_opt.add_argument("--bypass", metavar="", type=int, default=1, choices=[1, 2, 3],
                            help="Bypass level: 1=basic, 2=aggressive, 3=extreme (default: 1)")
    bypass_opt.add_argument("--encoding", metavar="", default="none",
                            choices=ENCODINGS + ["auto"],
                            help="Force encoding: none, url, double_url, html_entity, hex_entity (default: none)")
    bypass_opt.add_argument("--no-verify", action="store_true", help="Disable TLS certificate verification")

    payload_opt = parse.add_argument_group("Payload Control")
    payload_opt.add_argument("--list-payloads", action="store_true", help="Show sample payloads and exit")
    payload_opt.add_argument("--list-tags", action="store_true", help="Show available HTML tags")
    payload_opt.add_argument("--list-events", action="store_true", help="Show available event handlers")

    getopt = parse.parse_args()

    if getopt.list_tags:
        print(G + "Available tags (" + str(len(TAGS)) + "):" + N)
        for t in sorted(TAGS):
            print("  " + C + t + N)
        return

    if getopt.list_events:
        print(G + "Available events (" + str(len(EVENTS)) + "):" + N)
        for e in sorted(EVENTS):
            print("  " + C + e + N)
        return

    if getopt.list_payloads:
        print(G + "Sample payloads (auto-fire only, add --waf for interaction-based):" + N)
        samples = generate_payloads(count=20, waf_mode=False)
        for i, s in enumerate(samples, 1):
            line = "  [" + str(i) + "] "
            line += Y + s["payload"] + N
            line += "  (" + s["tag"]
            if s["event"]:
                line += ", " + s["event"]
            line += ")"
            print(line)
        return

    show_banner()

    if getopt.no_verify:
        _core.REQUEST_VERIFY = False
        Log.warning("TLS certificate verification disabled (--no-verify)")

    user_agent = random_agent()

    waf_mode = getopt.waf or (getopt.bypass > 1)

    payload_obj = resolve_payload(getopt, waf_mode=waf_mode)

    encoding = getopt.encoding if getopt.encoding != "none" else None

    core.reset_findings()

    if getopt.u:
        target = getopt.u
        Log.info("Target: " + Y + target + N)
        Log.info("Mode: " + C + "Crawl (depth=" + str(getopt.depth) + ")" + N)
        Log.info("WAF bypass: " + (G + "enabled" + N if waf_mode else R + "disabled" + N))
        Log.info("Primary payload: " + Y + payload_obj["payload"][:80] + N)

        crawler.crawl(target, int(getopt.depth), getopt.proxy, user_agent,
                      payload_obj, getopt.method, getopt.cookie,
                      waf_mode=waf_mode, encoding=encoding)
        core.finish(target)

    elif getopt.single:
        target = getopt.single
        Log.info("Target: " + Y + target + N)
        Log.info("Mode: " + C + "Single scan" + N)
        Log.info("WAF bypass: " + (G + "enabled" + N if waf_mode else R + "disabled" + N))
        Log.info("Primary payload: " + Y + payload_obj["payload"][:80] + N)

        core.main(target, getopt.proxy, user_agent, payload_obj,
                  getopt.cookie, getopt.method, waf_mode=waf_mode, crawl_mode=False, encoding=encoding)
        core.finish(target)

    elif getopt.about:
        print("""
***************
Project: XSSweep
License: MIT
Last updates: 2026
Note: Take your own RISK
****************
""" + epilog)
        return
    else:
        parse.print_help()
        return

    if getopt.output:
        core.write_output(getopt.output, target)


if __name__ == "__main__":
    start()
