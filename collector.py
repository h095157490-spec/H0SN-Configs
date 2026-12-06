#!/usr/bin/env python3
"""H0SN Config Engine — collect, dedupe, TCP-test and Xray-verify free configs."""
import argparse
import base64
import ipaddress
import json
import os
import re
import subprocess
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

OUT_DIR = os.environ.get("H0SN_OUT", "/home/z/my-project/download/H0SN-Configs-repo")
XRAY = os.environ.get("H0SN_XRAY", "/home/z/my-project/scripts/xraybin/xray")

SOURCES = [
    # real-request tested top list (Radikal)
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt",
    # hourly validated (ALIILAPRO)
    "https://raw.githubusercontent.com/ALIILAPRO/v2rayNG-Config/main/server.txt",
    # hourly collected/tested/filtered (mahdibland)
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    # 2-hourly collector (Freedom-V2Ray)
    "https://raw.githubusercontent.com/MahanKenway/Freedom-V2Ray/main/configs/mix.txt",
]
UA = {"User-Agent": "H0SN-ConfigEngine/1.0"}

SCHEME_RE = re.compile(r"^(vmess|vless|trojan|ss)://", re.I)


def fetch(url, timeout=45):
    try:
        req = urllib.request.Request(url, headers=UA)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", "ignore")
    except Exception as e:
        print(f"  [fetch-fail] {url}: {e}")
        return ""


def try_b64(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s).decode("utf-8", "ignore")
    except Exception:
        return ""


def extract_links(text):
    links = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "//")):
            continue
        if SCHEME_RE.match(line):
            links.append(line)
        elif len(line) > 80 and SCHEME_RE.match("") is None and "://" not in line:
            dec = try_b64(line)
            if dec:
                links.extend(l.strip() for l in dec.splitlines() if SCHEME_RE.match(l.strip()))
    return links


def parse_endpoint(link):
    """Return (scheme, host, port) or None — for TCP testing."""
    try:
        scheme = link.split("://", 1)[0].lower()
        rest = link.split("://", 1)[1]
        if scheme == "vmess":
            payload = try_b64(rest.split("#", 1)[0])
            if not payload:
                return None
            j = json.loads(payload)
            return ("vmess", str(j.get("add", "")).strip(), int(j.get("port", 0)))
        # urlsplit handles userinfo@host:port
        u = urllib.parse.urlsplit(link)
        host = u.hostname
        port = u.port
        if scheme == "ss" and (host is None):
            # legacy ss://BASE64(method:pass@host:port)#tag
            main = rest.split("#", 1)[0].split("?", 1)[0]
            dec = try_b64(main)
            if dec and "@" in dec:
                up = urllib.parse.urlsplit("ss://" + dec)
                host, port = up.hostname, up.port
        if not host or not port:
            return None
        return (scheme, host, int(port))
    except Exception:
        return None


def parse_full(link):
    """Full parse for Xray verification; returns dict or None."""
    try:
        scheme = link.split("://", 1)[0].lower()
        if scheme == "vmess":
            rest = link.split("://", 1)[1]
            payload = try_b64(rest.split("#", 1)[0])
            if not payload:
                return None
            j = json.loads(payload)
            p = {
                "proto": "vmess",
                "add": str(j.get("add", "")).strip(),
                "port": int(j.get("port", 0)),
                "id": j.get("id", ""),
                "aid": j.get("aid", 0) or j.get("alterId", 0) or 0,
                "scy": j.get("scy") or j.get("security") or "auto",
                "net": j.get("net", "tcp") or "tcp",
                "tls": j.get("tls", ""),
                "sni": j.get("sni", "") or "",
                "fp": j.get("fp", "") or "",
                "alpn": j.get("alpn", "") or "",
                "host": j.get("host", "") or "",
                "path": j.get("path", "") or "",
                "tag": link,
            }
            return p if p["add"] and p["port"] and p["id"] else None

        u = urllib.parse.urlsplit(link)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        tag = urllib.parse.unquote(u.fragment) if u.fragment else ""
        host, port = u.hostname, u.port
        userinfo = urllib.parse.unquote(u.username or "")

        if scheme == "vless":
            p = {
                "proto": "vless", "add": host, "port": port, "id": userinfo,
                "flow": q.get("flow", ""), "net": q.get("type", "tcp") or "tcp",
                "sec": q.get("security", "") or "", "sni": q.get("sni", "") or "",
                "fp": q.get("fp", "") or "", "pbk": q.get("pbk", "") or "",
                "sid": q.get("sid", "") or "", "alpn": q.get("alpn", "") or "",
                "host": q.get("host", "") or "", "path": q.get("path", "") or "",
                "serviceName": q.get("serviceName", "") or "",
                "tag": link,
            }
            return p if p["id"] else None
        if scheme == "trojan":
            p = {
                "proto": "trojan", "add": host, "port": port, "pass": userinfo,
                "net": q.get("type", "tcp") or "tcp",
                "sec": q.get("security", "tls") or "tls",
                "sni": q.get("sni", "") or "", "fp": q.get("fp", "") or "",
                "alpn": q.get("alpn", "") or "",
                "host": q.get("host", "") or "", "path": q.get("path", "") or "",
                "serviceName": q.get("serviceName", "") or "",
                "tag": link,
            }
            return p if p["pass"] else None
        if scheme == "ss":
            main = rest.split("#", 1)[0].split("?", 1)[0]
            if "@" in main:
                cred, hostport = main.rsplit("@", 1)
                method_pass = try_b64(cred) or urllib.parse.unquote(cred)
                up = urllib.parse.urlsplit("ss://" + (method_pass + "@" + hostport if ":" in method_pass else cred + "@" + hostport))
                method, _, password = (up.username or "").partition(":")
                p = {
                    "proto": "ss", "add": up.hostname or host, "port": up.port or port,
                    "method": method, "pass": urllib.parse.unquote(password), "tag": link,
                }
                return p if p["method"] and p["pass"] else None
            dec = try_b64(main)
            if dec and "@" in dec:
                up = urllib.parse.urlsplit("ss://" + dec)
                method, _, password = (up.username or "").partition(":")
                p = {"proto": "ss", "add": up.hostname, "port": up.port,
                     "method": method, "pass": urllib.parse.unquote(password), "tag": link}
                return p if p["add"] and p["port"] and p["method"] and p["pass"] else None
        return None
    except Exception:
        return None


def build_xray_config(p, socks_port):
    out = None
    if p["proto"] == "vless":
        user = {"id": p["id"], "encryption": "none"}
        if p.get("flow"):
            user["flow"] = p["flow"]
        out = {"protocol": "vless",
               "settings": {"vnext": [{"address": p["add"], "port": p["port"], "users": [user]}]}}
    elif p["proto"] == "vmess":
        out = {"protocol": "vmess",
               "settings": {"vnext": [{"address": p["add"], "port": p["port"],
                                        "users": [{"id": p["id"], "alterId": int(p.get("aid") or 0),
                                                   "security": p.get("scy") or "auto"}]}]}}
    elif p["proto"] == "trojan":
        out = {"protocol": "trojan",
               "settings": {"servers": [{"address": p["add"], "port": p["port"], "password": p["pass"]}]}}
    elif p["proto"] == "ss":
        out = {"protocol": "shadowsocks",
               "settings": {"servers": [{"address": p["add"], "port": p["port"],
                                          "method": p["method"], "password": p["pass"]}]}}
    if out is None:
        return None

    net = (p.get("net") or "tcp").lower()
    if net == "h2":
        net = "http"
    sec = (p.get("sec") or p.get("security") or "").lower()
    if not sec and (p.get("tls") or "").lower() == "tls":
        sec = "tls"
    if not sec and p["proto"] == "trojan":
        sec = "tls"

    stream = {"network": net, "security": sec or "none"}
    sni = p.get("sni") or p.get("host") or p["add"]
    if sec == "tls":
        tls = {"serverName": sni, "allowInsecure": False}
        if p.get("fp"):
            tls["fingerprint"] = p["fp"]
        if p.get("alpn"):
            tls["alpn"] = [a for a in p["alpn"].split(",") if a]
        stream["tlsSettings"] = tls
    elif sec == "reality":
        stream["realitySettings"] = {"serverName": p.get("sni") or p["add"],
                                     "fingerprint": p.get("fp") or "chrome",
                                     "publicKey": p.get("pbk") or "",
                                     "shortId": p.get("sid") or "",
                                     "spiderX": "/"}
        if not p.get("pbk"):
            return None
    if net == "ws":
        path = p.get("path") or "/"
        if not path.startswith("/"):
            path = "/" + path
        ws = {"path": path}
        if p.get("host"):
            ws["headers"] = {"Host": p["host"]}
        stream["wsSettings"] = ws
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": p.get("serviceName") or (p.get("path") or "").strip("/")}
    elif net == "http":
        stream["httpSettings"] = {"host": [p.get("host") or p["add"]], "path": p.get("path") or "/"}

    out["streamSettings"] = stream
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{"port": socks_port, "listen": "127.0.0.1", "protocol": "socks",
                       "settings": {"auth": "noauth", "udp": False}}],
        "outbounds": [out, {"protocol": "freedom"}],
    }
    return cfg


def tcp_test(endpoints, timeout=4.0, concurrency=400):
    """Return dict {(host,port): rtt_ms} for reachable endpoints."""
    import socket
    results = {}

    def probe(ep):
        host, port = ep
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
            addr = infos[0][4]
            ip = ipaddress.ip_address(addr[0])
            if (ip.is_private or ip.is_loopback or ip.is_link_local
                    or ip.is_reserved or ip.is_multicast or ip.is_unspecified):
                return ep, None  # junk endpoint pointing at local/private space
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            t0 = time.time()
            s.connect(addr)
            rtt = (time.time() - t0) * 1000
            s.close()
            return ep, round(rtt, 1)
        except Exception:
            return ep, None

    with ThreadPoolExecutor(max_workers=concurrency) as ex:
        futs = [ex.submit(probe, ep) for ep in endpoints]
        for i, f in enumerate(as_completed(futs)):
            ep, rtt = f.result()
            if rtt is not None:
                results[ep] = rtt
            if (i + 1) % 500 == 0:
                print(f"  tcp-tested {i+1}/{len(endpoints)} alive={len(results)}")
    return results


def xray_verify(cands, workers=10, port_base=24000):
    """candidates: list of parse_full dicts. Returns list of (p, result dict)."""
    tmpdir = "/tmp/h0sn_verify"
    os.makedirs(tmpdir, exist_ok=True)
    out = []

    def run(idx_p):
        idx, p = idx_p
        port = port_base + (idx % 8000)
        cfg = build_xray_config(p, port)
        if cfg is None:
            return p, {"ok": False, "err": "unbuildable"}
        cpath = os.path.join(tmpdir, f"cfg{idx}.json")
        with open(cpath, "w") as f:
            json.dump(cfg, f)
        proc = None
        try:
            proc = subprocess.Popen([XRAY, "run", "-c", cpath],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(1.0)
            socks_args = ["--socks5-hostname", f"127.0.0.1:{port}"]
            r = subprocess.run(["curl", *socks_args, "-s", "-o", "/dev/null",
                                "-w", "%{http_code} %{time_total}", "--max-time", "10",
                                "https://cp.cloudflare.com/generate_204"],
                               capture_output=True, text=True, timeout=14)
            try:
                code, ttotal = r.stdout.split()
                ttotal = float(ttotal)
            except Exception:
                code, ttotal = "000", 99.0
            if code == "000":
                # xray may still be starting under CPU pressure — one retry
                time.sleep(1.5)
                r = subprocess.run(["curl", *socks_args, "-s", "-o", "/dev/null",
                                    "-w", "%{http_code} %{time_total}", "--max-time", "10",
                                    "https://cp.cloudflare.com/generate_204"],
                                   capture_output=True, text=True, timeout=14)
                try:
                    code, ttotal = r.stdout.split()
                    ttotal = float(ttotal)
                except Exception:
                    code, ttotal = "000", 99.0
            if code != "204":
                return p, {"ok": False, "err": f"http_{code}"}
            sp = subprocess.run(["curl", *socks_args, "-s", "-o", "/dev/null",
                                 "-w", "%{size_download} %{time_total}", "--max-time", "14",
                                 "https://speed.cloudflare.com/__down?bytes=3000000"],
                                capture_output=True, text=True, timeout=18)
            try:
                nbytes, stime = sp.stdout.split()
                nbytes, stime = int(nbytes), float(stime)
                kbps = round(nbytes / 1024 / max(stime, 0.01), 1) if stime > 0 else 0.0
            except Exception:
                nbytes, stime, kbps = 0, 99.0, 0.0
            return p, {"ok": True, "latency": round(ttotal, 2), "kbps": kbps}
        except Exception as e:
            return p, {"ok": False, "err": str(e)[:60]}
        finally:
            if proc:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                os.remove(cpath)
            except Exception:
                pass

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(run, ip) for ip in enumerate(cands)]
        for i, f in enumerate(as_completed(futs)):
            p, res = f.result()
            out.append((p, res))
            if (i + 1) % 20 == 0:
                ok = sum(1 for _, r in out if r.get("ok"))
                print(f"  verified {i+1}/{len(cands)} ok={ok}")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify", type=int, default=0, help="how many top candidates to Xray-verify")
    ap.add_argument("--tcp-only", action="store_true")
    ap.add_argument("--use-cache", action="store_true", help="reuse cached alive endpoints")
    ap.add_argument("--max-out", type=int, default=400)
    args = ap.parse_args()

    os.makedirs(os.path.join(OUT_DIR, "sub"), exist_ok=True)
    cache_path = os.path.join(OUT_DIR, "cache_alive.json")

    alive_links = None
    if args.use_cache and os.path.exists(cache_path):
        with open(cache_path) as f:
            alive_links = [(l, rtt) for l, rtt in json.load(f)]
        print(f"[cache] loaded {len(alive_links)} alive endpoints")

    per_source = {}
    alive = {}
    links = []
    if alive_links is None:
        print("[1/4] fetching sources ...")
        all_links = []
        for url in SOURCES:
            txt = fetch(url)
            n_src = len(extract_links(txt))
            per_source[url] = n_src
            print(f"  {n_src:5d} links  <- {url.split('/')[2]}/{url.split('/')[-1]}")
            all_links.extend(extract_links(txt))

        # dedupe exact + per endpoint
        seen = set()
        for l in all_links:
            key = l.strip()
            if key in seen:
                continue
            seen.add(key)
            links.append(key)
        print(f"[2/4] total raw={len(all_links)} unique-links={len(links)}")

        endmap = {}
        for l in links:
            ep = parse_endpoint(l)
            if ep and ep[1] and ep[2]:
                endmap.setdefault((ep[1], ep[2]), l)
        print(f"  unique endpoints={len(endmap)}")

        print("[3/4] TCP testing ...")
        alive = tcp_test(list(endmap.keys()))
        print(f"  alive endpoints={len(alive)}")

        alive_links = []
        for ep, rtt in sorted(alive.items(), key=lambda kv: kv[1]):
            alive_links.append((endmap[ep], rtt))
        try:
            with open(cache_path, "w") as f:
                json.dump(alive_links, f)
        except Exception:
            pass

    verified = []
    if args.verify and not args.tcp_only:
        print(f"[3.5/4] Xray real-connection verification of top {args.verify} ...")
        cands = []
        for l, _ in alive_links[: args.verify]:
            fp = parse_full(l)
            if fp:
                cands.append(fp)
        print(f"  parsed-for-verify={len(cands)}/{args.verify}")
        results = xray_verify(cands)
        for p, r in results:
            if r.get("ok"):
                verified.append((p["tag"], r["latency"], r["kbps"]))
        # best first: fastest download speed, then lowest latency
        verified.sort(key=lambda x: (-x[2], x[1]))
        print(f"  verified-ok={len(verified)}")

    print("[4/4] writing outputs ...")
    sub = os.path.join(OUT_DIR, "sub")
    os.makedirs(sub, exist_ok=True)

    ver_links = [v[0] for v in verified]
    rest = [l for l, _ in alive_links[: args.max_out] if l not in set(ver_links)]
    final = ver_links + rest[: max(0, args.max_out - len(ver_links))]
    final = list(dict.fromkeys(final))

    with open(os.path.join(sub, "all.txt"), "w") as f:
        f.write("\n".join(final) + "\n")
    with open(os.path.join(sub, "all_b64.txt"), "w") as f:
        f.write(base64.b64encode("\n".join(final).encode()).decode() + "\n")

    for proto in ("vless", "vmess", "trojan", "ss"):
        pl = [l for l in final if l.lower().startswith(proto + "://")]
        if pl:
            with open(os.path.join(sub, f"{proto}.txt"), "w") as f:
                f.write("\n".join(pl) + "\n")

    if verified:
        with open(os.path.join(sub, "verified.txt"), "w") as f:
            f.write("\n".join(ver_links) + "\n")

    stats = {
        "generated": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
        "sources": per_source,
        "unique_links": len(links),
        "alive_endpoints": len(alive),
        "verified_ok": len(verified),
        "final_count": len(final),
    }
    with open(os.path.join(OUT_DIR, "stats.json"), "w") as f:
        json.dump(stats, f, indent=2)
    print(json.dumps(stats, indent=2))
    print("DONE ->", sub)


if __name__ == "__main__":
    main()
