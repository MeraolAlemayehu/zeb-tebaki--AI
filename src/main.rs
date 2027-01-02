mod logic;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex, atomic::{AtomicUsize, Ordering}};
use std::{thread, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

#[derive(Default)]
struct Window { n: u64, errors: u64, limited: u64, latency: f64, clients: HashMap<String, u64>, paths: HashSet<String> }
#[derive(Default)]
struct State { win: Window, limiter: logic::Limiter, active: bool, capacity: f64, seen: HashMap<String, u8>, key: [u8; 32], status: String, history: VecDeque<String> }

fn env(k: &str, d: &str) -> String { std::env::var(k).unwrap_or_else(|_| d.into()) }

fn unix() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() }

// crypto.subtle needs HTTPS or localhost.
fn challenge(s: &mut TcpStream, token: &str) {
    let page = include_str!("../web/challenge.html").replace("TOKEN", token).replace("BITS", &logic::BITS.to_string());
    respond(s, "429 Too Many Requests", "text/html", &page);
}

fn respond(s: &mut TcpStream, code: &str, kind: &str, body: &str) {
    let _ = write!(s, "HTTP/1.1 {code}\r\nContent-Type: {kind}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
}

fn read_head(s: &mut TcpStream) -> Option<String> {
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let (mut buf, mut c, start) = (Vec::new(), [0u8; 1024], Instant::now());
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = s.read(&mut c).ok()?;
        if n == 0 || buf.len() > 8192 || start.elapsed().as_secs() > 5 { return None; }
        buf.extend_from_slice(&c[..n]);
    }
    String::from_utf8(buf).ok()
}

fn call(addr: &str, req: &str) -> Option<Vec<u8>> {
    let mut s = TcpStream::connect_timeout(&addr.parse().ok()?, Duration::from_secs(1)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    s.write_all(req.as_bytes()).ok()?;
    let mut out = Vec::new();
    s.take(2_000_000).read_to_end(&mut out).ok()?;
    Some(out)
}

// This version forwards GET and HEAD only.
fn proxy(mut s: TcpStream, st: Arc<Mutex<State>>, up: String, enforce: bool) {
    let Some(head) = read_head(&mut s) else { return };
    let mut parts = head.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or("/"));
    if method != "GET" && method != "HEAD" { return respond(&mut s, "405 Method Not Allowed", "text/plain", "GET and HEAD only\n"); }
    let ip = s.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
    let cookie = head.lines().filter_map(|l| l.split_once(':'))
        .filter(|(n, _)| n.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, v)| v.split(';'))
        .find_map(|p| p.trim().strip_prefix("zeb=")).unwrap_or("").to_string();
    let (limited, fresh) = {
        let mut g = st.lock().unwrap();
        g.win.n += 1;
        *g.win.clients.entry(ip.clone()).or_default() += 1;
        if g.win.paths.len() < 1000 { g.win.paths.insert(path.split('?').next().unwrap_or("/").into()); }
        let trusted = g.seen.get(&ip).map_or(false, |&c| c >= 2) || logic::passes(&g.key, &ip, &cookie, unix());
        let capacity = g.capacity;
        let over = g.active && !logic::admit(&mut g.limiter, &ip, trusted, capacity, Instant::now());
        if over { g.win.limited += 1; }
        (over && enforce && !std::path::Path::new("DISABLE").exists(), (!trusted).then(|| logic::token(&g.key, &ip, unix())))
    };
    if limited {
        // A client with a pending or trusted cookie keeps it; only others get a new one.
        return match fresh {
            Some(t) => challenge(&mut s, &t),
            None => respond(&mut s, "429 Too Many Requests", "text/plain", "slow down\n"),
        };
    }
    let t = Instant::now();
    let res = call(&up, &format!("{method} {path} HTTP/1.0\r\nHost: {up}\r\nConnection: close\r\n\r\n"));
    let bad = res.as_ref().map_or(true, |r| r.get(9) == Some(&b'5'));
    match res { Some(r) => { let _ = s.write_all(&r); } None => respond(&mut s, "502 Bad Gateway", "text/plain", "upstream down\n") }
    let mut g = st.lock().unwrap();
    g.win.latency += t.elapsed().as_secs_f64() * 1000.0;
    if bad { g.win.errors += 1; }
}

fn analyse(st: &Mutex<State>, ml: &str, capacity: f64, enforce: bool, hot: &mut u32) {
    let w = std::mem::take(&mut st.lock().unwrap().win);
    let n = w.n.max(1) as f64;
    let served = w.n.saturating_sub(w.limited).max(1) as f64;
    let (rps, latency, errors) = (w.n as f64 / 5.0, w.latency / served, w.errors as f64 / served);
    let top = *w.clients.values().max().unwrap_or(&0) as f64 / n;
    let body = format!("{rps},{},{top},{latency},{errors},{}", w.clients.len(), w.paths.len() as f64 / n);
    let score = if w.n == 0 { Some(0.0) } else {
        call(ml, &format!("POST /score HTTP/1.0\r\nContent-Length: {}\r\n\r\n{body}", body.len()))
            .and_then(|r| String::from_utf8(r).ok())
            .and_then(|r| r.split("\r\n\r\n").nth(1)?.trim().parse::<f64>().ok())
            .filter(|p| (0.0..=1.0).contains(p))
    };
    let r = logic::risk(score, rps, capacity, latency, errors);
    // Two hot windows switch limiting on; one calm window switches it off.
    let overload = r >= 0.65 || rps > capacity;
    *hot = if overload { *hot + 1 } else { 0 };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let mut g = st.lock().unwrap();
    g.active = *hot >= 2;
    // Trust is earned only in calm windows, by modest clients. Memory is bounded.
    if !overload {
        for (ip, count) in &w.clients {
            if *count <= 50 && (g.seen.len() < 10_000 || g.seen.contains_key(ip)) {
                let c = g.seen.entry(ip.clone()).or_default();
                *c = c.saturating_add(1);
            }
        }
    }
    let ml_json = score.map_or("null".into(), |p| format!("{p:.2}"));
    g.status = format!("{{\"time\":{now},\"rps\":{rps:.1},\"clients\":{},\"latency_ms\":{latency:.1},\"errors\":{errors:.2},\"ml\":{ml_json},\"risk\":{r:.2},\"severity\":\"{}\",\"limiting\":{},\"over_limit\":{},\"enforce\":{enforce}}}", w.clients.len(), logic::severity(r), g.active, w.limited);
    if r >= 0.45 || g.active {
        let line = g.status.clone();
        println!("AUDIT {line}");
        g.history.push_front(line);
        g.history.truncate(50);
    }
}

fn main() -> std::io::Result<()> {
    let up = env("UPSTREAM", "127.0.0.1:9000");
    let ml = env("ML_ADDR", "127.0.0.1:8500");
    let capacity: f64 = env("CAPACITY_RPS", "100").parse().unwrap_or(100.0);
    let enforce = env("ENFORCE", "0") == "1";
    let mut key = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut key)?;
    let st = Arc::new(Mutex::new(State { status: "{}".into(), capacity, key, ..Default::default() }));
    let s2 = st.clone();
    thread::spawn(move || { let mut hot = 0; loop { thread::sleep(Duration::from_secs(5)); analyse(&s2, &ml, capacity, enforce, &mut hot); } });
    // The dashboard listens on loopback only.
    let admin = TcpListener::bind("127.0.0.1:8081")?;
    let s3 = st.clone();
    let admin_user = env("DASHBOARD_USER", "admin");
    let admin_pass = env("DASHBOARD_PASS", "zeb-ai");
    let session_tok: String = key.iter().take(16).map(|b| format!("{b:02x}")).collect();
    thread::spawn(move || for mut c in admin.incoming().flatten() {
        let Some(head) = read_head(&mut c) else { continue };
        let authed = head.lines()
            .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
            .is_some_and(|l| l.contains(&format!("zeb_session={session_tok}")));
        if head.starts_with("POST /api/login ") {
            let len = head.lines()
                .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                .and_then(|l| l.split(':').nth(1)?.trim().parse::<usize>().ok())
                .unwrap_or(0).min(1024);
            let mut body_bytes = head.split_once("\r\n\r\n").map(|(_, b)| b.as_bytes().to_vec()).unwrap_or_default();
            if body_bytes.len() < len {
                let mut rest = vec![0u8; len - body_bytes.len()];
                if c.read_exact(&mut rest).is_ok() { body_bytes.extend_from_slice(&rest); }
            }
            let body = String::from_utf8_lossy(&body_bytes);
            let u = body.split("\"user\":\"").nth(1).and_then(|s| s.split('"').next()).unwrap_or("");
            let p = body.split("\"pass\":\"").nth(1).and_then(|s| s.split('"').next()).unwrap_or("");
            let ok = u == admin_user && p == admin_pass;
            if ok {
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: zeb_session={session_tok}; Path=/; HttpOnly; SameSite=Lax\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{{\"ok\":true}}"
                );
                let _ = c.write_all(hdr.as_bytes());
            } else {
                respond(&mut c, "401 Unauthorized", "application/json", "{\"ok\":false,\"error\":\"Invalid username or password\"}");
            }
        } else if head.starts_with("POST /api/logout ") {
            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: zeb_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
            let _ = c.write_all(hdr.as_bytes());
        } else if head.starts_with("GET /api/status ") {
            if !authed {
                respond(&mut c, "401 Unauthorized", "application/json", "{\"error\":\"Unauthorized\"}");
                continue;
            }
            let g = s3.lock().unwrap();
            let body = format!("{{\"now\":{},\"history\":[{}]}}", g.status, g.history.iter().cloned().collect::<Vec<_>>().join(","));
            drop(g);
            respond(&mut c, "200 OK", "application/json", &body);
        } else {
            respond(&mut c, "200 OK", "text/html", include_str!("../web/index.html"));
        }
    });
    let front = TcpListener::bind(env("LISTEN", "127.0.0.1:8080"))?;
    println!("ዘብ-AI listening, enforce={enforce}");
    let open = Arc::new(AtomicUsize::new(0));
    for c in front.incoming().flatten() {
        if open.load(Ordering::SeqCst) >= 256 { continue; }
        open.fetch_add(1, Ordering::SeqCst);
        let (st, up, open) = (st.clone(), up.clone(), open.clone());
        thread::spawn(move || { proxy(c, st, up, enforce); open.fetch_sub(1, Ordering::SeqCst); });
    }
    Ok(())
}
