#!/usr/bin/env python3
"""Regex-validated IOC extraction from a text/JSON file (stdin or path).

The LLM never invents IOCs to enrich: it dumps evidence here, and only
values that pass strict validation come out.

Usage: extract_iocs.py [file]   (reads stdin if no file)
Output: {"ips": [], "domains": [], "hashes": [], "urls": []}
"""
import ipaddress
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from soc import settings  # noqa: E402

RE_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RE_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
RE_SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")
RE_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
RE_DOMAIN = re.compile(
    r"\b(?=.{4,253}\b)((?!-)[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,24}\b")
RE_URL = re.compile(r"\bhttps?://[^\s\"'<>]{4,300}", re.I)

SKIP_DOMAIN_SUFFIX = (".local", ".internal", ".arpa", ".lan")

# last-label values that are file extensions, not TLDs
FILE_EXTS = {"php", "exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "jsx",
             "py", "sh", "txt", "log", "json", "xml", "yml", "yaml", "html",
             "htm", "css", "zip", "rar", "tar", "gz", "iso", "img", "bin",
             "dat", "tmp", "ini", "cfg", "conf", "csv", "md", "pdf", "doc",
             "docx", "xls", "xlsx", "lnk", "sys", "msi", "jar", "class",
             "dmp", "pcap", "evtx"}


def main() -> None:
    text = Path(sys.argv[1]).read_text(errors="ignore") if len(sys.argv) > 1 \
        else sys.stdin.read()
    cfg = settings.indices_cfg()
    own_domains = tuple(cfg.get("own_domains", []))

    ips = set()
    for m in RE_IP.findall(text):
        try:
            ip = ipaddress.ip_address(m)
            if not (ip.is_private or ip.is_loopback or ip.is_multicast
                    or ip.is_reserved or ip.is_link_local):
                ips.add(m)
        except ValueError:
            pass

    hashes = set(RE_SHA256.findall(text)) | set(RE_SHA1.findall(text)) \
        | set(RE_MD5.findall(text))

    domains = set()
    for m in RE_DOMAIN.finditer(text):
        d = m.group(0).lower()
        if d.endswith(SKIP_DOMAIN_SUFFIX) or (own_domains and d.endswith(own_domains)):
            continue
        if re.fullmatch(r"[\d.]+", d):
            continue
        if d.rsplit(".", 1)[-1] in FILE_EXTS:
            continue
        domains.add(d)

    urls = {u.rstrip(".,)>]") for u in RE_URL.findall(text)}

    print(json.dumps({"ips": sorted(ips)[:50], "domains": sorted(domains)[:50],
                      "hashes": sorted(hashes)[:50], "urls": sorted(urls)[:25]},
                     indent=2))


if __name__ == "__main__":
    main()
