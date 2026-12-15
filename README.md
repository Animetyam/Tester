# Tester
Вот бы все заработало. 
Эх, щас бы, щас бы.


nmap -v -sn -n 10.0-255.0-255.1,10,100,254 --open -oA nmap_10.0.0.0_address_space_subnets_discovery -PO

nmap -v -sn -n 172.16-31.0-255.1,10,100,254 --open -oA nmap_172.16.0.0_address_space_subnets_discovery -PO

nmap -v -sn -n 192.168.0-255.1,10,100,254 --open -oA nmap_192.168.0.0_address_space_subnets_discovery -PO

cat *address_space_subnets_discovery.gnmap | grep 'Status: Up' | cut -f 2 -d ' ' | sed -E "s/[0-9]+$/0\/24/g" | sort -u > subnets.txt

nmap -v -sn -n -iL givenSubnets.txt -oA hosts_discovery -PO

cat *.gnmap | grep 'Status: Up' | cut -f 2 -d ' ' | sort -u > hosts.txt

nmap -sT --top-ports 1000 -Pn -v --open -iL hosts.txt -oA nmap_in_scope_TCP_top1k
nmap -sU --top-ports 100 -Pn -v --open -iL hosts.txt -oA nmap_in_scope_UDP_top100

nmap -sT -sU -sV -p T:<tcp_ports_list>,U:<udp_ports_list> -Pn -v --open -iL hosts.txt -oA nmap_in_scope_SVC_detect


cat nmap_in_scope_TCP_top1k.gnmap | grep -o -E "[0-9]+/open/tcp/" | cut -f 1 -d '/' | sort -un | tr '\n' ',' > tcp-ports-list.txt
cat nmap_in_scope_UDP_top100.gnmap | grep -o -E "[0-9]+/open/udp/" | cut -f 1 -d '/' | sort -un | tr '\n' ',' > udp-ports-list.txt

nmap -iL hosts.txt -pT:$(cat tcp-ports-list.txt)U:$(cat udp-ports-list.txt) -sT -sU -vv --open -Pn -sV -oA nmap-srv

nmap -v -sn -iL hosts.txt -Pn -oN dns_hostnames.txt -R --dns-servers

parser
#!/usr/bin/env python3
"""Извлечение http/https URL из файла nmap -oG."""
import re
import sys

HOST_RE = re.compile(r"^Host:\s+(\S+)")
# open|filtered тоже стоит принимать: так бывает при отсутствии ответов на SYN
PORT_RE = re.compile(r"(\d+)/open(?:\|filtered)?/tcp//([^/]*)/")

DEFAULT_PORT = {"http": 80, "https": 443}
TLS_PORTS = {443, 8443, 9443}


def scheme_for(service: str, port: int):
    """Определить схему по имени сервиса nmap и номеру порта."""
    # nmap в -oG заменяет '/' внутри имени на '|': ssl|http, ssl|unknown
    parts = [p for p in service.lower().split("|") if p]

    if "https" in parts or ("ssl" in parts and "http" in parts):
        return "https"
    if "http" in parts:
        # http на 443 без ssl-маркера — почти всегда TLS, который nmap не раскрыл
        return "https" if port == 443 else "http"
    if "ssl" in parts and port in TLS_PORTS:
        return "https"
    if not parts:                      # вид 443/open/tcp//// — имя пустое
        if port in TLS_PORTS:
            return "https"
        return "http" if port == 80 else None
    return None


def format_url(scheme: str, host: str, port: int) -> str:
    host = f"[{host}]" if ":" in host else host      # IPv6 требует скобок
    if port == DEFAULT_PORT[scheme]:
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def parse_gnmap(filename: str):
    found = {}                                        # (host, port) -> scheme
    with open(filename, "r", errors="replace") as f:
        for line in f:
            if not line.startswith("Host:"):
                continue
            m = HOST_RE.match(line)
            if not m:
                continue
            host = m.group(1)
            for port_s, service in PORT_RE.findall(line):
                port = int(port_s)
                scheme = scheme_for(service, port)
                if scheme is None:
                    continue
                key = (host, port)
                if found.get(key) == "https":         # https приоритетнее http
                    continue
                found[key] = scheme

    return sorted(format_url(s, h, p) for (h, p), s in found.items())


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 gnmap2sites.py <gnmap_file>")
        sys.exit(1)
    for site in parse_gnmap(sys.argv[1]):
        print(site)


screenSh
#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import csv
import json
import time
import argparse
import asyncio
import signal
import logging
import re
import gc
from asyncio import InvalidStateError as AIInvalidStateError
from urllib.parse import urlparse
from dataclasses import dataclass
from typing import Optional, List, Tuple

from playwright.async_api import async_playwright, Browser, BrowserContext, Page, Route
from playwright._impl._errors import TargetClosedError, Error as PWError, TimeoutError as PWTimeout
from tqdm import tqdm

# ------------------------------ Defaults ------------------------------

OUTPUT_DIR_DEFAULT = "screenshots"
REPORT_FILE_DEFAULT = "report.html"
CSV_LOG_DEFAULT = "results.csv"
NDJSON_LOG_DEFAULT = "results.ndjson"
LOG_FILE_DEFAULT = "run.log"

SKIP_ERROR_SIGNATURES = [
    "net::ERR_SSL_VERSION_OR_CIPHER_MISMATCH",
    "net::ERR_CONNECTION_REFUSED",
    "net::ERR_CERT_AUTHORITY_INVALID",
    "net::ERR_CONNECTION_RESET",
    "net::ERR_EMPTY_RESPONSE",
]

BLOCK_RESOURCE_TYPES = set()
BLOCK_RESOURCE_REGEX = re.compile(r"$^")  # заведомо не матчится

# ------------------------------ Helpers ------------------------------

class TqdmLoggingHandler(logging.Handler):
    def emit(self, record):
        try:
            msg = self.format(record)
            tqdm.write(msg, file=sys.stdout)
        except Exception:
            pass

def setup_logging(verbosity: int, log_file: str) -> None:
    level = logging.INFO if verbosity == 1 else logging.DEBUG if verbosity >= 2 else logging.WARNING
    fmt = "[%(asctime)s] %(levelname)s %(name)s: %(message)s"
    datefmt = "%H:%M:%S"

    root = logging.getLogger()
    root.setLevel(level)
    root.handlers.clear()

    h = TqdmLoggingHandler()
    h.setLevel(level)
    h.setFormatter(logging.Formatter(fmt, datefmt))
    root.addHandler(h)

    if log_file:
        os.makedirs(os.path.dirname(log_file), exist_ok=True)
        fh = logging.FileHandler(log_file, encoding="utf-8")
        fh.setLevel(level)
        fh.setFormatter(logging.Formatter(fmt, datefmt))
        root.addHandler(fh)

def normalized_filename(url: str, viewport: Tuple[int, int], proto_host_port: str) -> str:
    return f"{proto_host_port}__{viewport[0]}x{viewport[1]}.png"

def get_proto_host_port(url: str) -> str:
    parsed = urlparse(url)
    proto = parsed.scheme or "http"
    host = (parsed.hostname or "unknown").replace(":", "_")
    port = parsed.port or (443 if proto == "https" else 80)
    return f"{proto}__{host}__{port}"

def strip_status_from_title(title: str) -> str:
    if title.endswith(")") and "(Status " in title:
        return title[: title.rfind(" (Status ")]
    return title or "Без заголовка"

def mkdir_p(path: str) -> None:
    os.makedirs(path, exist_ok=True)

def host_subdir(base_dir: str, url: str) -> str:
    host = urlparse(url).hostname or "unknown"
    shard = host[:2].lower() if len(host) >= 2 else "xx"
    d = os.path.join(base_dir, shard, host)
    mkdir_p(d)
    return d

# ------------------------------ HTML parts ------------------------------

def html_head_start() -> str:
    return """<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<title>URL Screenshot Report</title>
<style>
html, body { height: 100%; }
body{
  margin:0; display:flex; min-height:100vh; height:100vh;
  font-family:system-ui,-apple-system,Segoe UI,Roboto,Ubuntu,"Helvetica Neue",Arial,"Noto Sans","Liberation Sans","Apple Color Emoji","Segoe UI Emoji";
}
.sidebar{
  width: 240px;
  background: #f7f7f7;
  border-right: 1px solid #ddd;
  padding: 12px 10px;
  overflow-y: auto;
}
.sidebar h1 { font-size: 16px; margin: 0 0 10px 0; }
.sidebar .nav a{
  display:block; margin:6px 0; font-size:14px; text-decoration:none; color:#0a65cc;
  overflow: hidden; white-space: nowrap; text-overflow: ellipsis;
}
.sidebar .nav a:hover{ text-decoration: underline; }
.container{
  flex:1; min-width:0;
  padding:16px;
  overflow-y:auto;
}
.card{border:1px solid #eee;border-radius:8px;padding:12px;margin:10px 0}
.card h3{margin:0 0 8px 0;font-size:16px}
img{max-width:100%;height:auto;border:1px solid #ddd;border-radius:6px;display:block}
.url{font-family:ui-monospace,Menlo,Monaco,"Cascadia Mono",monospace;font-size:12px;word-break:break-all}
.status{font-size:12px;color:#666}
.group{margin-top:24px}
small.mono{font-family:ui-monospace,monospace}
</style>
</head><body>
<div class="sidebar">
  <h1>Навигация</h1>
  <div class="nav" id="nav"></div>
</div>
<div class="container">
<h1>URL Screenshot Report</h1>
<div id="content"></div>
</div>
"""

def html_script_after_ndjson(ndjson_rel_path: str) -> str:
    return f"""
<script>
window.NDJSON_URL = {json.dumps(ndjson_rel_path)};

function parseNdjsonToGroups(text) {{
  const groupMap = new Map();
  for (const raw of text.split("\\n")) {{
    const line = raw.trim();
    if (!line || line[0] !== "{{") continue;
    try {{
      const row = JSON.parse(line);
      if (String(row.status).toLowerCase() === "timeout") continue;
      const g = row.title || "Без заголовка";
      if (!groupMap.has(g)) groupMap.set(g, []);
      groupMap.get(g).push(row);
    }} catch (e) {{
      console.warn("Bad NDJSON line:", e, raw);
    }}
  }}
  return groupMap;
}}

function render(groupMap) {{
  const nav = document.getElementById('nav');
  const content = document.getElementById('content');
  nav.innerHTML = ''; content.innerHTML = '';
  let i=0;
  for (const [title, items] of groupMap.entries()) {{
    const anchor = 'sec'+(i++);
    const a = document.createElement('a');
    a.href = '#'+anchor;
    a.textContent = title;
    nav.appendChild(a);

    const g = document.createElement('div');
    g.className = 'group'; g.id = anchor;
    const h = document.createElement('h2'); h.textContent = title; g.appendChild(h);

    for (const it of items) {{
      const card = document.createElement('div'); card.className = 'card';
      const h3 = document.createElement('h3'); h3.textContent = it.title; card.appendChild(h3);
      const meta = document.createElement('div'); meta.className = 'status';
      meta.textContent = `Status: ${'{'}it.status{'}'} · Time: ${'{'}it.ms{'}'} ms`; card.appendChild(meta);
      const u = document.createElement('div'); u.className = 'url'; u.textContent = it.url; card.appendChild(u);
      const img = document.createElement('img'); img.loading='lazy'; img.src = it.screenshot_rel; card.appendChild(img);
      g.appendChild(card);
    }}
    content.appendChild(g);
  }}
}}

async function loadData() {{
  const inline = document.getElementById('ndjson');
  const inlineText = inline && inline.textContent ? inline.textContent.trim() : "";
  if (inlineText) {{
    const groups = parseNdjsonToGroups(inlineText);
    render(groups);
    return;
  }}
  try {{
    const resp = await fetch(window.NDJSON_URL);
    if (!resp.ok) throw new Error("HTTP " + resp.status);
    const text = await resp.text();
    const groups = parseNdjsonToGroups(text);
    render(groups);
  }} catch (e) {{
    document.getElementById('content').innerHTML =
      '<p style="color:#a00">Не удалось загрузить данные отчёта: ' + (e.message||e) +
      '<br><small>Если отчёт открыт как file:// — используйте встроенный NDJSON (он уже вставляется этим инструментом) или откройте HTML через http://localhost…</small></p>';
  }}
}}

window.addEventListener('DOMContentLoaded', loadData);
</script>
"""

def html_footer() -> str:
    return "</body></html>"

# ------------------------------ Args & state ------------------------------

@dataclass
class Args:
    url_file: str
    output_dir: str = OUTPUT_DIR_DEFAULT
    report_file: str = REPORT_FILE_DEFAULT
    csv_log: str = CSV_LOG_DEFAULT
    ndjson_log: str = NDJSON_LOG_DEFAULT
    threads: int = 8
    delay_ms: int = 3000            # ← изменено: межзапросная задержка, мс (анти-RateLimit)
    total_timeout_ms: int = 45000   # общий таймаут на URL
    retries: int = 1
    restart_every: int = 200
    restart_browser_every: int = 0
    viewport: Tuple[int, int] = (1366, 768)
    full_page: bool = True
    verbose: int = 1

@dataclass
class WorkerState:
    idx: int
    processed: int = 0
    context: Optional[BrowserContext] = None

# ------------------------------ Core ------------------------------

class Screenshotter:
    def __init__(self, args: Args):
        self.args = args
        self.log = logging.getLogger("shot")
        self.queue: asyncio.Queue[str] = asyncio.Queue()
        self.stop_event = asyncio.Event()
        self.browser: Optional[Browser] = None
        self.csv_fp = None
        self.csv_writer = None
        self.ndjson_fp = None
        self.tqdm_bar = None
        self.total = 0
        self.start_time = time.time()
        self.page_sem = asyncio.Semaphore(max(1, args.threads))
        self.p = None  # playwright instance

    async def __aenter__(self):
        mkdir_p(self.args.output_dir)
        self.csv_fp = open(self.args.csv_log, "w", newline="", encoding="utf-8")
        self.csv_writer = csv.writer(self.csv_fp)
        self.csv_writer.writerow(["title", "url", "screenshot", "status", "ms"])
        self.ndjson_fp = open(self.args.ndjson_log, "w", encoding="utf-8")
        return self

    async def __aexit__(self, exc_type, exc, tb):
        if self.browser:
            try:
                await self.browser.close()
            except Exception:
                pass
        if self.csv_fp:
            self.csv_fp.close()
        if self.ndjson_fp:
            self.ndjson_fp.close()

    async def launch_browser(self):
        self.browser = await self.p.chromium.launch(headless=True)
        self.log.info("Chromium запущен")

    async def ensure_browser_alive(self, processed_total: int):
        if self.args.restart_browser_every and processed_total and processed_total % self.args.restart_browser_every == 0:
            self.log.warning("Перезапускаю весь браузер (защита от утечек)")
            try:
                await self.browser.close()
            except Exception:
                pass
            await self.launch_browser()

    async def create_context(self) -> BrowserContext:
        assert self.browser is not None
        ctx = await self.browser.new_context(
            ignore_https_errors=True,
            viewport={"width": self.args.viewport[0], "height": self.args.viewport[1]},
        )
        await ctx.route("**/*", self._route_filter)
        return ctx

    async def _route_filter(self, route: Route):
        req = route.request
        url = req.url
        if req.resource_type in BLOCK_RESOURCE_TYPES or BLOCK_RESOURCE_REGEX.search(url):
            return await route.abort()
        return await route.continue_()

    async def worker(self, st: WorkerState):
        st.context = await self.create_context()
        processed_total = 0

        while not self.stop_event.is_set():
            try:
                url = await asyncio.wait_for(self.queue.get(), timeout=1.0)
            except asyncio.TimeoutError:
                if self.queue.empty():
                    break
                continue
            except asyncio.CancelledError:
                break

            t0 = time.time()
            status = "n/a"
            title = ""
            proto_host = get_proto_host_port(url)
            out_dir = host_subdir(self.args.output_dir, url)
            fname = normalized_filename(url, self.args.viewport, proto_host)
            screenshot_path = os.path.join(out_dir, fname)
            screenshot_rel = os.path.relpath(screenshot_path, start=os.path.dirname(self.args.report_file) or ".")

            attempt = 0
            nav_err_text = ""
            while attempt <= self.args.retries:
                attempt += 1
                try:
                    # общий колпак = --timeout
                    res = await asyncio.wait_for(
                        self.process_one(st.context, url, screenshot_path),
                        timeout=self.args.total_timeout_ms / 1000.0
                    )
                    title, status = res
                    break
                except asyncio.TimeoutError:
                    nav_err_text = f"overall timeout {self.args.total_timeout_ms}ms"
                    status = "timeout"  # общий колпак
                except (TargetClosedError, PWError) as e:
                    status = "skip"
                    nav_err_text = str(e)
                    break
                except Exception as e:
                    nav_err_text = str(e)
                    if any(sig in nav_err_text for sig in SKIP_ERROR_SIGNATURES):
                        status = "skip"
                        break

                if attempt <= self.args.retries:
                    backoff = min(2 ** (attempt - 1), 8)
                    self.log.debug(f"[w{st.idx}] повтор {attempt}/{self.args.retries} после ошибки: {nav_err_text}; пауза {backoff}s")
                    await asyncio.sleep(backoff)  # backoff между ретраями

            if status == "skip":
                self._progress_update()
                self.queue.task_done()
                # межзапросная задержка даже если пропустили URL
                await asyncio.sleep(self.args.delay_ms / 1000.0)  # ← изменено
                continue

            t1 = time.time()
            ms = int((t1 - t0) * 1000)

            title_clean = strip_status_from_title(title)
            self.csv_writer.writerow([title_clean, url, screenshot_path, status, ms])
            self.csv_fp.flush()

            if str(status).lower() != "timeout":
                self.ndjson_fp.write(json.dumps({
                    "title": title_clean,
                    "url": url,
                    "screenshot": screenshot_path,
                    "screenshot_rel": screenshot_rel,
                    "status": status,
                    "ms": ms
                }, ensure_ascii=False) + "\n")
                self.ndjson_fp.flush()

            if status not in (200, 204, 301, 302, 303, 307, 308):
                self.log.debug(f"[w{st.idx}] {url} -> status={status} title='{title_clean}' ms={ms}")
            else:
                self.log.debug(f"[w{st.idx}] OK {url} ({ms} ms)")

            st.processed += 1
            processed_total += 1
            self._progress_update()
            self.queue.task_done()

            # межзапросная задержка после каждого URL
            await asyncio.sleep(self.args.delay_ms / 1000.0)  # ← изменено

            if self.args.restart_every and st.processed % self.args.restart_every == 0:
                try:
                    await st.context.close()
                except Exception:
                    pass
                st.context = await self.create_context()
                self.log.info(f"[w{st.idx}] Контекст перезапущен после {st.processed} URL")

            await self.ensure_browser_alive(processed_total)

        try:
            if st.context:
                await st.context.close()
        except Exception:
            pass

    async def process_one(self, context: BrowserContext, url: str, screenshot_path: str) -> Tuple[str, int]:
        page: Optional[Page] = None
        title = ""
        status = "n/a"
        async with self.page_sem:
            try:
                page = await context.new_page()
                resp = None
                nav_error = None
                try:
                    # навигация ограничена тем же общим таймаутом
                    resp = await page.goto(url, timeout=self.args.total_timeout_ms, wait_until="domcontentloaded")  # ← изменено
                except TargetClosedError:
                    return title, "browser_closed"
                except PWTimeout as te:
                    nav_error = te
                    status = "nav_timeout"  # специфичный таймаут goto
                except Exception as nav_err:
                    nav_error = nav_err

                if resp and status == "n/a":
                    status = resp.status
                elif status == "n/a":  # был нав.эксепшн, но не timeout
                    err_str = str(nav_error) if nav_error else ""
                    if "net::ERR_INVALID_AUTH_CREDENTIALS" in err_str:
                        status = 401
                    elif any(sig in err_str for sig in SKIP_ERROR_SIGNATURES):
                        raise RuntimeError(err_str)
                    else:
                        status = "navigation_error"

                try:
                    title = await page.title()
                except (TargetClosedError, PWError):
                    title = ""

                mkdir_p(os.path.dirname(screenshot_path))
                try:
                    await page.screenshot(path=screenshot_path, full_page=True)
                except (TargetClosedError, PWError):
                    return title or "Без заголовка", "browser_closed"

                return title, status
            finally:
                if page:
                    try:
                        await page.close()
                    except Exception:
                        pass

    def _progress_update(self):
        if self.tqdm_bar:
            self.tqdm_bar.update(1)

    async def generate_report(self):
        report_dir = os.path.dirname(self.args.report_file) or "."
        ndjson_rel = os.path.relpath(self.args.ndjson_log, start=report_dir)

        try:
            with open(self.args.ndjson_log, "r", encoding="utf-8") as fp:
                ndjson_text = fp.read()
        except Exception:
            ndjson_text = ""

        with open(self.args.report_file, "w", encoding="utf-8") as f:
            f.write(html_head_start())
            safe_text = ndjson_text.replace("</script>", "<\\/script>")
            f.write("<script id='ndjson' type='application/x-ndjson'>\n")
            f.write(safe_text)
            f.write("\n</script>\n")
            f.write(html_script_after_ndjson(ndjson_rel))
            f.write(html_footer())
        logging.getLogger("shot").info(f"HTML-отчёт сгенерирован: {self.args.report_file}")

    async def run(self, urls: List[str]):
        self.total = len(urls)
        for u in urls:
            self.queue.put_nowait(u)

        self.tqdm_bar = tqdm(
            total=self.total, ncols=80, desc="Screenshots",
            mininterval=0.5, dynamic_ncols=True, leave=True,
            position=0, file=sys.stdout
        )

        # Приглушаем шумный handler asyncio
        loop = asyncio.get_running_loop()

        def _asyncio_handler(loop, context):
            msg = context.get("message", "")
            exc = context.get("exception")
            text = str(exc) if exc else msg or ""
            noisy = (
                "Future exception was never retrieved" in msg
                or isinstance(exc, (TargetClosedError, PWError, AIInvalidStateError))
                or any(s in text for s in (
                    "Execution context was destroyed",
                    "Target page, context or browser has been closed",
                    "net::ERR_ABORTED",
                    "net::ERR_CONNECTION_RESET",
                    "invalid state",
                ))
            )
            if noisy:
                logging.getLogger("shot").debug("[asyncio-suppressed] %s", text)
                return
            loop.default_exception_handler(context)

        loop.set_exception_handler(_asyncio_handler)

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, self.stop_event.set)
            except NotImplementedError:
                pass

        p = await async_playwright().start()
        self.p = p
        workers = []
        try:
            await self.launch_browser()

            for i in range(self.args.threads):
                st = WorkerState(idx=i)
                task = asyncio.create_task(self.worker(st))
                task.add_done_callback(lambda t: t.exception() if not t.cancelled() else None)
                workers.append(task)

            await self.queue.join()
            self.stop_event.set()
            await asyncio.sleep(0.05)

            for w in workers:
                try:
                    w.cancel()
                except Exception:
                    pass
            await asyncio.gather(*workers, return_exceptions=True)

            try:
                if self.browser:
                    await self.browser.close()
            except Exception:
                pass

            await asyncio.sleep(0.05)
            gc.collect()

        finally:
            try:
                await p.stop()
            except (AIInvalidStateError, PWError, RuntimeError) as e:
                logging.getLogger("shot").debug("[playwright.stop suppressed] %r", e)
            except Exception:
                pass

        await self.generate_report()
        self.tqdm_bar.close()
        elapsed = time.time() - self.start_time
        self.log.info(f"Готово: {self.total} URL за {elapsed:.1f}s")

# ------------------------------ CLI ------------------------------

def parse_args() -> Args:
    ap = argparse.ArgumentParser(
        description="Массовый скриншоттер с левым меню и встроенным NDJSON-отчётом",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )
    ap.add_argument("url_file", help="Путь к файлу со списком URL (по одному на строку)")
    ap.add_argument(
        "--out", "-o",
        default=OUTPUT_DIR_DEFAULT,
        help="Папка для сохранения ВСЕХ артефактов: скриншоты, report.html, results.csv, results.ndjson, run.log"
    )
    ap.add_argument(
        "-t", "--thread",
        dest="threads",
        type=int, default=8,
        help="Число параллельных воркеров (одновременно обрабатываемых URL)"
    )
    ap.add_argument(
        "-d", "--delay",
        dest="delay_ms",
        type=int, default=3000,
        help="Задержка МЕЖДУ обработками URL (мс). Помогает обходить блокировки/Rate Limit."
    )  # ← изменено
    ap.add_argument(
        "--timeout",
        dest="total_timeout_ms",
        type=int, default=45000,
        help="Общий таймаут обработки одного URL (goto+title+скриншот) в миллисекундах"
    )
    ap.add_argument(
        "--retries",
        type=int, default=1,
        help="Повторы при ошибках навигации (количество дополнительных попыток)"
    )
    ap.add_argument(
        "--restart-every",
        type=int, default=200,
        help="Периодический перезапуск контекста браузера после N обработанных URL (0 — не перезапускать). Полезно при долгом прогоне для освобождения ресурсов."
    )
    ap.add_argument(
        "--restart-browser-every",
        type=int, default=0,
        help="Периодический полный перезапуск экземпляра браузера после N обработанных URL (0 — не перезапускать). Используйте при подозрении на утечки."
    )
    ap.add_argument(
        "-v", "--verbose",
        action="count", default=1,
        help="Уровень подробности логов: без -v — предупреждения; -v — INFO; -vv — DEBUG"
    )

    ns = ap.parse_args()

    # sanity: общий таймаут не меньше 1с
    ns.total_timeout_ms = max(1000, ns.total_timeout_ms)
    ns.delay_ms = max(0, ns.delay_ms)

    out_dir = ns.out
    mkdir_p(out_dir)

    report_path = os.path.join(out_dir, REPORT_FILE_DEFAULT)
    csv_path = os.path.join(out_dir, CSV_LOG_DEFAULT)
    ndjson_path = os.path.join(out_dir, NDJSON_LOG_DEFAULT)
    log_path = os.path.join(out_dir, LOG_FILE_DEFAULT)

    args = Args(
        url_file=ns.url_file,
        output_dir=out_dir,
        report_file=report_path,
        csv_log=csv_path,
        ndjson_log=ndjson_path,
        threads=max(1, ns.threads),
        delay_ms=ns.delay_ms,
        total_timeout_ms=ns.total_timeout_ms,
        retries=max(0, ns.retries),
        restart_every=max(0, ns.restart_every),
        restart_browser_every=max(0, ns.restart_browser_every),
        viewport=(1366, 768),
        full_page=True,
        verbose=ns.verbose,
    )
    setup_logging(args.verbose, log_path)
    return args

async def main_async(a: Args):
    with open(a.url_file, "r", encoding="utf-8") as f:
        urls = [ln.strip() for ln in f if ln.strip()]
    mkdir_p(a.output_dir)
    async with Screenshotter(a) as s:
        await s.run(urls)

def main():
    a = parse_args()
    try:
        asyncio.run(main_async(a))
    except KeyboardInterrupt:
        print("\n[!] Прерывание по Ctrl+C", file=sys.stdout)

if __name__ == "__main__":
    main()
