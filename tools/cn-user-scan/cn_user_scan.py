#!/usr/bin/env python3
"""cn-user-scan: Sherlock-style username existence checks for Chinese platforms.

Only probes publicly reachable profile/search endpoints. Results mean "username
appears present", not verified identity. Use lawfully and ethically.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Callable, Optional

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/122.0.0.0 Safari/537.36"
)

# Soft signals that the request was challenged / blocked rather than answered.
BLOCK_MARKERS = (
    "百度安全验证",
    "访问被拦截",
    "Just a moment",
    "cf-browser-verification",
    "request was banned",
    "EO_Bot_Ssid",
    "Sina Visitor System",
    "验证码",
    "人机验证",
    "security check",
    "captcha",
    "_$jsvmprt",  # common CN anti-bot JS shell
)

FOUND = "found"
ABSENT = "absent"
BLOCKED = "blocked"
UNKNOWN = "unknown"

COLOR = {
    FOUND: "\033[32m",
    ABSENT: "\033[90m",
    BLOCKED: "\033[33m",
    UNKNOWN: "\033[33m",
}
RESET = "\033[0m"
BOLD = "\033[1m"


@dataclass
class Response:
    status: int
    text: str
    url: str


@dataclass
class Site:
    name: str
    category: str
    profile_url: str
    check: Callable[["Site", str, float], "Result"]
    check_url: Optional[str] = None


@dataclass
class Result:
    site: str
    category: str
    state: str
    url: str
    note: str = ""
    http: int = 0


def fetch(url: str, timeout: float, headers: Optional[dict] = None) -> Response:
    hdrs = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
    }
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read(200_000)
            charset = resp.headers.get_content_charset() or "utf-8"
            try:
                text = raw.decode(charset, errors="replace")
            except LookupError:
                text = raw.decode("utf-8", errors="replace")
            return Response(status=getattr(resp, "status", 200), text=text, url=resp.geturl())
    except urllib.error.HTTPError as e:
        raw = e.read(200_000) if e.fp else b""
        text = raw.decode("utf-8", errors="replace")
        return Response(status=e.code, text=text, url=url)
    except Exception as e:  # noqa: BLE001 - network variability is expected
        return Response(status=0, text=str(e), url=url)


def looks_blocked(resp: Response) -> bool:
    if resp.status in {412, 418, 429, 503, 521, 522, 523, 525, 567}:
        return True
    lowered = resp.text[:4000].lower()
    return any(marker.lower() in lowered for marker in BLOCK_MARKERS) or (
        resp.status == 403 and ("just a moment" in lowered or "zh-zse-ck" in lowered or "访问被拦截" in lowered)
    )


def check_status(site: Site, username: str, timeout: float) -> Result:
    url = site.profile_url.format(username=urllib.parse.quote(username))
    probe = (site.check_url or site.profile_url).format(username=urllib.parse.quote(username))
    resp = fetch(probe, timeout)
    if resp.status == 0:
        return Result(site.name, site.category, UNKNOWN, url, resp.text[:80] or "网络错误", resp.status)
    if looks_blocked(resp):
        return Result(site.name, site.category, BLOCKED, url, "WAF/验证码/限流", resp.status)
    if resp.status == 404:
        return Result(site.name, site.category, ABSENT, url, http=resp.status)
    if 200 <= resp.status < 300:
        return Result(site.name, site.category, FOUND, url, http=resp.status)
    if resp.status in {401, 403}:
        # Some platforms gate profiles but still confirm the route exists.
        return Result(site.name, site.category, UNKNOWN, url, "需登录或权限不足", resp.status)
    return Result(site.name, site.category, UNKNOWN, url, f"HTTP {resp.status}", resp.status)


def check_soft_spa(site: Site, username: str, timeout: float) -> Result:
    """Platforms that usually need browser rendering; avoid false positives."""
    url = site.profile_url.format(username=urllib.parse.quote(username))
    resp = fetch(url, timeout)
    if looks_blocked(resp):
        return Result(site.name, site.category, BLOCKED, url, "WAF/验证码/限流", resp.status)
    if resp.status == 404:
        return Result(site.name, site.category, ABSENT, url, http=resp.status)
    if resp.status == 0:
        return Result(site.name, site.category, UNKNOWN, url, resp.text[:80], resp.status)
    return Result(
        site.name,
        site.category,
        UNKNOWN,
        url,
        "页面为前端渲染/访客墙，无法仅凭 HTTP 可靠判定",
        resp.status,
    )


def check_status_or_error_text(
    error_texts: tuple[str, ...],
) -> Callable[[Site, str, float], Result]:
    def _check(site: Site, username: str, timeout: float) -> Result:
        url = site.profile_url.format(username=urllib.parse.quote(username))
        probe = (site.check_url or site.profile_url).format(
            username=urllib.parse.quote(username)
        )
        resp = fetch(probe, timeout)
        if looks_blocked(resp):
            return Result(site.name, site.category, BLOCKED, url, "WAF/验证码/限流", resp.status)
        if resp.status == 404:
            return Result(site.name, site.category, ABSENT, url, http=resp.status)
        body = resp.text
        if any(err in body for err in error_texts):
            return Result(site.name, site.category, ABSENT, url, http=resp.status)
        if 200 <= resp.status < 300:
            return Result(site.name, site.category, FOUND, url, http=resp.status)
        return Result(site.name, site.category, UNKNOWN, url, f"HTTP {resp.status}", resp.status)

    return _check


def check_zhihu(site: Site, username: str, timeout: float) -> Result:
    url = site.profile_url.format(username=urllib.parse.quote(username))
    api = f"https://www.zhihu.com/api/v4/members/{urllib.parse.quote(username)}"
    resp = fetch(
        api,
        timeout,
        headers={"Referer": "https://www.zhihu.com/", "x-requested-with": "fetch"},
    )
    if looks_blocked(resp) or resp.status == 403:
        return Result(site.name, site.category, BLOCKED, url, "知乎反爬拦截", resp.status)
    if resp.status == 404:
        return Result(site.name, site.category, ABSENT, url, http=resp.status)
    if resp.status == 200 and '"url_token"' in resp.text:
        return Result(site.name, site.category, FOUND, url, http=resp.status)
    return Result(site.name, site.category, UNKNOWN, url, f"HTTP {resp.status}", resp.status)


def check_bilibili(site: Site, username: str, timeout: float) -> Result:
    # Bilibili public spaces are numeric UIDs; use search to resolve display names.
    q = urllib.parse.quote(username)
    api = (
        "https://api.bilibili.com/x/web-interface/search/type"
        f"?search_type=bili_user&keyword={q}&page=1"
    )
    resp = fetch(api, timeout, headers={"Referer": "https://search.bilibili.com/"})
    profile = f"https://search.bilibili.com/upuser?keyword={q}"
    if looks_blocked(resp) or resp.status in {412, 403}:
        return Result(site.name, site.category, BLOCKED, profile, "B站接口被拦截", resp.status)
    if resp.status != 200:
        return Result(site.name, site.category, UNKNOWN, profile, f"HTTP {resp.status}", resp.status)
    try:
        data = json.loads(resp.text)
    except json.JSONDecodeError:
        return Result(site.name, site.category, UNKNOWN, profile, "响应非 JSON", resp.status)
    if data.get("code") not in (0, "0"):
        return Result(
            site.name,
            site.category,
            BLOCKED if data.get("code") in (-412, -401, -509) else UNKNOWN,
            profile,
            str(data.get("message") or data.get("code")),
            resp.status,
        )
    result = data.get("data", {}).get("result") or []
    exact = [
        item
        for item in result
        if str(item.get("uname", "")).lower() == username.lower()
    ]
    if exact:
        mid = exact[0].get("mid")
        space = f"https://space.bilibili.com/{mid}" if mid else profile
        return Result(site.name, site.category, FOUND, space, "昵称精确匹配", resp.status)
    if result:
        mid = result[0].get("mid")
        space = f"https://space.bilibili.com/{mid}" if mid else profile
        return Result(
            site.name,
            site.category,
            FOUND,
            space,
            f"搜索命中近似昵称: {result[0].get('uname')}",
            resp.status,
        )
    return Result(site.name, site.category, ABSENT, profile, "搜索无结果", resp.status)


def check_oschina(site: Site, username: str, timeout: float) -> Result:
    url = site.profile_url.format(username=urllib.parse.quote(username))
    resp = fetch(url, timeout)
    if looks_blocked(resp):
        return Result(site.name, site.category, BLOCKED, url, "WAF/验证码/限流", resp.status)
    if resp.status == 404:
        return Result(site.name, site.category, ABSENT, url, http=resp.status)
    title = ""
    m = re.search(r"<title>(.*?)</title>", resp.text, re.I | re.S)
    if m:
        title = re.sub(r"\s+", " ", m.group(1)).strip()
    # Missing users often fall back to the generic community homepage title.
    if title.startswith("OSCHINA") and "的个人空间" not in title and username.lower() not in title.lower():
        return Result(site.name, site.category, ABSENT, url, f"标题: {title[:40]}", resp.status)
    if 200 <= resp.status < 300:
        return Result(site.name, site.category, FOUND, url, title[:60], resp.status)
    return Result(site.name, site.category, UNKNOWN, url, f"HTTP {resp.status}", resp.status)


def check_tieba(site: Site, username: str, timeout: float) -> Result:
    q = urllib.parse.quote(username)
    url = f"https://tieba.baidu.com/home/main?un={q}"
    resp = fetch(url, timeout)
    if looks_blocked(resp) or "百度安全验证" in resp.text:
        return Result(site.name, site.category, BLOCKED, url, "百度安全验证", resp.status)
    if resp.status == 404 or "抱歉，你访问的用户不存在" in resp.text:
        return Result(site.name, site.category, ABSENT, url, http=resp.status)
    if 200 <= resp.status < 300 and ("的贴吧" in resp.text or "userhome" in resp.text.lower()):
        return Result(site.name, site.category, FOUND, url, http=resp.status)
    return Result(site.name, site.category, UNKNOWN, url, f"HTTP {resp.status}", resp.status)


SITES: list[Site] = [
    Site("Gitee", "代码托管", "https://gitee.com/{username}", check_status),
    Site("GitCode", "代码托管", "https://gitcode.com/{username}", check_status),
    Site("CSDN", "技术社区", "https://blog.csdn.net/{username}", check_status),
    Site("博客园", "技术社区", "https://www.cnblogs.com/{username}/", check_status),
    Site("SegmentFault 思否", "技术社区", "https://segmentfault.com/u/{username}", check_status),
    Site("V2EX", "技术社区", "https://www.v2ex.com/member/{username}", check_status),
    Site("开源中国", "技术社区", "https://my.oschina.net/{username}", check_oschina),
    Site("51CTO博客", "技术社区", "https://blog.51cto.com/{username}", check_soft_spa),
    Site("掘金", "技术社区", "https://juejin.cn/user/{username}", check_soft_spa),
    Site(
        "知乎",
        "社交问答",
        "https://www.zhihu.com/people/{username}",
        check_zhihu,
    ),
    Site("豆瓣", "社交", "https://www.douban.com/people/{username}/", check_status),
    Site("简书", "内容", "https://www.jianshu.com/u/{username}", check_status),
    Site("百度贴吧", "社交", "https://tieba.baidu.com/home/main?un={username}", check_tieba),
    Site(
        "Bilibili",
        "视频",
        "https://search.bilibili.com/upuser?keyword={username}",
        check_bilibili,
    ),
    Site("酷安", "社区", "https://www.coolapk.com/u/{username}", check_status),
    Site("Linux.do", "社区", "https://linux.do/u/{username}", check_status),
    Site(
        "LeetCode 中国",
        "算法",
        "https://leetcode.cn/u/{username}/",
        check_soft_spa,
    ),
    Site("牛客网", "求职", "https://www.nowcoder.com/users/{username}", check_soft_spa),
    Site(
        "洛谷",
        "算法",
        "https://www.luogu.com.cn/user/{username}",
        check_status,
    ),
    Site(
        "微博",
        "社交",
        "https://weibo.com/n/{username}",
        check_soft_spa,
    ),
]


def run_scan(username: str, timeout: float, workers: int, only: Optional[set[str]]) -> list[Result]:
    targets = [s for s in SITES if not only or s.name.lower() in only]
    results: list[Result] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(site.check, site, username, timeout): site for site in targets}
        for fut in concurrent.futures.as_completed(futs):
            site = futs[fut]
            try:
                results.append(fut.result())
            except Exception as e:  # noqa: BLE001
                results.append(
                    Result(site.name, site.category, UNKNOWN, site.profile_url.format(username=username), str(e))
                )
    order = {s.name: i for i, s in enumerate(SITES)}
    results.sort(key=lambda r: order.get(r.site, 999))
    return results


def print_human(username: str, results: list[Result], print_all: bool, use_color: bool) -> None:
    print(f"{BOLD + '[*] ' if use_color else '[*] '}Checking username {username} on Chinese platforms:\n")
    counts = {FOUND: 0, ABSENT: 0, BLOCKED: 0, UNKNOWN: 0}
    for r in results:
        counts[r.state] = counts.get(r.state, 0) + 1
        if not print_all and r.state != FOUND:
            continue
        marker = {
            FOUND: "[+]",
            ABSENT: "[-]",
            BLOCKED: "[!]",
            UNKNOWN: "[?]",
        }[r.state]
        color = COLOR[r.state] if use_color else ""
        reset = RESET if use_color else ""
        note = f" ({r.note})" if r.note else ""
        print(f"{color}{marker}{reset} {r.site}: {r.url}{note}")
    print(
        f"\n[*] Done: found={counts[FOUND]} absent={counts[ABSENT]} "
        f"blocked={counts[BLOCKED]} unknown={counts[UNKNOWN]}"
    )
    if counts[BLOCKED] or counts[UNKNOWN]:
        print("[*] Tip: [!] / [?] often means WAF/captcha from this network; retry from a CN residential/VPS line.")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan Chinese platforms for a public username (Sherlock-style)."
    )
    parser.add_argument("username", help="Username / nickname to check")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout seconds")
    parser.add_argument("--workers", type=int, default=8, help="Concurrent workers")
    parser.add_argument("--print-all", action="store_true", help="Also print absent/blocked/unknown")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument(
        "--site",
        action="append",
        default=[],
        help="Only check this site name (repeatable), e.g. --site Gitee --site 知乎",
    )
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors")
    args = parser.parse_args(argv)

    username = args.username.strip()
    if not username:
        print("username is empty", file=sys.stderr)
        return 2

    only = {s.lower() for s in args.site} if args.site else None
    results = run_scan(username, args.timeout, args.workers, only)

    if args.json:
        payload = [
            {
                "site": r.site,
                "category": r.category,
                "state": r.state,
                "url": r.url,
                "note": r.note,
                "http": r.http,
            }
            for r in results
        ]
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        use_color = (not args.no_color) and sys.stdout.isatty()
        print_human(username, results, args.print_all, use_color)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
