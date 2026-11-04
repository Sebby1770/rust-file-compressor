//! Tiny HTTP server for browsing a pack archive on localhost.

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
};

use anyhow::{bail, Context, Result};

use crate::pack::{extract_pack_member, inspect_pack};
use crate::util::{display_bytes, html_escape, percent_decode, safe_join};

/// Bind `addr` and serve `archive` until the listener is dropped.
///
/// Only `GET /` (HTML member list) and `GET /raw/<path>` (decompressed member)
/// are implemented. Bound to 127.0.0.1 by default from the CLI.
pub fn serve_archive(archive: &Path, listener: TcpListener) -> Result<()> {
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if let Err(err) = handle_client(stream, archive) {
                    eprintln!("serve: {err:#}");
                }
            }
            Err(err) => eprintln!("serve accept: {err}"),
        }
    }
    Ok(())
}

/// Handle a single HTTP client connection.
pub fn handle_client(mut stream: TcpStream, archive: &Path) -> Result<()> {
    let Some((method, path)) = read_request(&mut stream)? else {
        return Ok(());
    };
    let response = match route(&path, archive) {
        Ok(resp) => resp,
        Err(err) => HttpResponse {
            status: 400,
            content_type: "text/plain; charset=utf-8",
            body: format!("{err:#}").into_bytes(),
        },
    };
    send(&mut stream, &method, response)
}

/// Serve the product website until the listener is dropped.
pub fn serve_site(listener: TcpListener) -> Result<()> {
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if let Err(err) = handle_site_client(stream) {
                    eprintln!("site: {err:#}");
                }
            }
            Err(err) => eprintln!("site accept: {err}"),
        }
    }
    Ok(())
}

/// One request for the product website.
pub fn handle_site_client(mut stream: TcpStream) -> Result<()> {
    let Some((method, path)) = read_request(&mut stream)? else {
        return Ok(());
    };
    let response = if path == "/" {
        HttpResponse {
            status: 200,
            content_type: "text/html; charset=utf-8",
            body: include_str!("site.html").as_bytes().to_vec(),
        }
    } else {
        HttpResponse {
            status: 404,
            content_type: "text/plain; charset=utf-8",
            body: b"not found".to_vec(),
        }
    };
    send(&mut stream, &method, response)
}

fn read_request(stream: &mut TcpStream) -> Result<Option<(String, String)>> {
    let mut buf = Vec::new();
    let mut tmp = [0_u8; 1024];
    loop {
        if buf.len() > 64 * 1024 {
            let _ = write_response(stream, 413, "text/plain", b"header too large");
            return Ok(None);
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    let header_text = String::from_utf8_lossy(&buf);
    let request_line = header_text.lines().next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/");
    if method != "GET" && method != "HEAD" {
        write_response(stream, 405, "text/plain", b"method not allowed")?;
        return Ok(None);
    }
    let path = target.split('?').next().unwrap_or("/").to_string();
    Ok(Some((method, path)))
}

fn send(stream: &mut TcpStream, method: &str, response: HttpResponse) -> Result<()> {
    if method == "HEAD" {
        write_headers(
            stream,
            response.status,
            response.content_type,
            response.body.len(),
        )?;
    } else {
        write_response(
            stream,
            response.status,
            response.content_type,
            &response.body,
        )?;
    }
    Ok(())
}

struct HttpResponse {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

fn route(path: &str, archive: &Path) -> Result<HttpResponse> {
    if path == "/" {
        return list_html(archive);
    }
    if let Some(rest) = path.strip_prefix("/raw/") {
        return raw_member(archive, rest);
    }
    if path == "/raw" || path == "/raw/" {
        bail!("missing member path");
    }
    Ok(HttpResponse {
        status: 404,
        content_type: "text/plain; charset=utf-8",
        body: b"not found".to_vec(),
    })
}

fn list_html(archive: &Path) -> Result<HttpResponse> {
    let info = inspect_pack(archive).with_context(|| {
        format!(
            "serve requires a pack archive; {} is not v3/v4",
            archive.display()
        )
    })?;
    let full_path = html_escape(&archive.display().to_string());
    let file_name = archive
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("archive");
    let title = html_escape(file_name);
    let original = display_bytes(info.total_original_len());
    let stored = display_bytes(info.archive_size);
    let ratio = format!("{:.1}", info.ratio_percent());
    let mut rows = String::new();
    if info.members.is_empty() {
        rows.push_str(
            "<tr><td class=\"empty\" colspan=\"4\">This archive has no members.</td></tr>",
        );
    }
    for member in &info.members {
        let escaped = html_escape(&member.path);
        let href = html_escape(&format!("/raw/{}", member.path));
        let kind = html_escape(member_kind(&member.path));
        rows.push_str(&format!(
            "<tr><td><a href=\"{href}\"><span class=\"kind\" data-kind=\"{kind}\"></span>{escaped}</a></td><td>{orig}</td><td>{comp}</td><td>{ratio:.1}%</td></tr>",
            orig = html_escape(&display_bytes(member.original_len)),
            comp = html_escape(&display_bytes(member.compressed_len)),
            ratio = member.ratio_percent(),
        ));
    }
    let body = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
:root {{
  color-scheme: light;
  --ink: #161513;
  --paper: #f4f0e8;
  --brass: #d6452e;
  --line: rgba(22, 21, 19, 0.12);
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0;
  min-height: 100vh;
  color: var(--ink);
  background: linear-gradient(180deg, #f7f4ee, var(--paper) 40%, #e9e2d6);
  font-family: "Avenir Next", "Segoe UI", ui-sans-serif, system-ui, sans-serif;
}}
main {{
  width: min(980px, calc(100% - 32px));
  margin: 0 auto;
  padding: 36px 0 64px;
}}
.kicker {{
  margin: 0 0 8px;
  color: var(--brass);
  font-size: 0.72rem;
  font-weight: 700;
  letter-spacing: 0.18em;
  text-transform: uppercase;
}}
h1 {{
  margin: 0;
  font-family: "Iowan Old Style", Palatino, Georgia, serif;
  font-size: clamp(2.2rem, 5vw, 3.4rem);
  font-weight: 600;
  letter-spacing: -0.04em;
  line-height: 0.95;
}}
.path {{
  margin: 12px 0 0;
  color: #6d675f;
  font-family: ui-monospace, "SF Mono", Menlo, Consolas, monospace;
  font-size: 0.82rem;
  overflow-wrap: anywhere;
}}
.stats {{
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  margin: 28px 0 22px;
}}
.stat {{
  border: 1px solid var(--line);
  border-radius: 16px;
  padding: 14px 16px;
  background: #fffdf8;
}}
.stat span {{
  display: block;
  color: #6d675f;
  font-size: 0.68rem;
  font-weight: 700;
  letter-spacing: 0.14em;
  text-transform: uppercase;
}}
.stat strong {{
  display: block;
  margin-top: 6px;
  font-family: "Iowan Old Style", Palatino, Georgia, serif;
  font-size: 1.55rem;
  font-weight: 600;
}}
table {{
  width: 100%;
  border-collapse: collapse;
  overflow: hidden;
  border: 1px solid var(--line);
  border-radius: 18px;
  background: #fffdf8;
}}
th, td {{
  padding: 13px 16px;
  text-align: left;
  border-bottom: 1px solid var(--line);
}}
th {{
  color: #6d675f;
  font-size: 0.68rem;
  letter-spacing: 0.14em;
  text-transform: uppercase;
}}
td:not(:first-child), th:not(:first-child) {{
  text-align: right;
  font-variant-numeric: tabular-nums;
}}
tr:last-child td {{ border-bottom: 0; }}
tr:hover td {{ background: rgba(214, 69, 46, 0.06); }}
a {{
  display: inline-flex;
  align-items: center;
  gap: 10px;
  color: inherit;
  text-decoration: none;
}}
a:hover {{ color: var(--brass); }}
.kind {{
  width: 0.55rem;
  height: 0.55rem;
  border-radius: 99px;
  background: var(--brass);
  box-shadow: 0 0 0 4px rgba(226, 177, 90, 0.12);
}}
.kind[data-kind="text"] {{ background: #9dcea8; }}
.kind[data-kind="code"] {{ background: #8eb7dd; }}
.kind[data-kind="image"] {{ background: #e07a5f; }}
.empty {{ text-align: left; color: #6d675f; }}
.filter {{
  display: block;
  width: min(420px, 100%);
  margin: 0 0 16px;
}}
.filter input {{
  width: 100%;
  border: 1px solid var(--line);
  border-radius: 12px;
  padding: 12px 14px;
  color: var(--ink);
  background: #fffdf8;
  font: inherit;
}}
@media (max-width: 720px) {{
  .stats {{ grid-template-columns: 1fr 1fr; }}
  th:nth-child(3), td:nth-child(3) {{ display: none; }}
}}
</style>
</head>
<body>
<main>
  <p class="kicker">rzc pack · v{version}</p>
  <h1>{title}</h1>
  <p class="path">{full_path}</p>
  <section class="stats" aria-label="Archive summary">
    <div class="stat"><span>Members</span><strong>{count}</strong></div>
    <div class="stat"><span>Original</span><strong>{original}</strong></div>
    <div class="stat"><span>Archive</span><strong>{stored}</strong></div>
    <div class="stat"><span>Ratio</span><strong>{ratio}%</strong></div>
  </section>
  <label class="filter">
    <input id="member-filter" type="search" placeholder="Filter members" aria-label="Filter members">
  </label>
  <table>
    <thead><tr><th>Path</th><th>Original</th><th>Stored</th><th>Ratio</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</main>
<script>
(function () {{
  var box = document.getElementById("member-filter");
  box.addEventListener("input", function () {{
    var query = box.value.toLowerCase();
    var rows = document.querySelectorAll("tbody tr");
    for (var i = 0; i < rows.length; i++) {{
      var text = rows[i].textContent.toLowerCase();
      rows[i].hidden = query !== "" && text.indexOf(query) === -1;
    }}
  }});
}})();
</script>
</body>
</html>"#,
        version = info.version,
        count = info.file_count,
    );
    Ok(HttpResponse {
        status: 200,
        content_type: "text/html; charset=utf-8",
        body: body.into_bytes(),
    })
}

fn member_kind(path: &str) -> &'static str {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "txt" | "md" | "markdown" | "rst" => "text",
        "rs" | "py" | "js" | "ts" | "tsx" | "jsx" | "json" | "toml" | "yml" | "yaml" | "html"
        | "css" => "code",
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" => "image",
        _ => "file",
    }
}

fn raw_member(archive: &Path, encoded: &str) -> Result<HttpResponse> {
    let decoded = percent_decode(encoded)?;
    // Reuse unpack traversal rules against a dummy base.
    let dummy = Path::new("/rzc-serve");
    let _ = safe_join(dummy, &decoded)?;
    match extract_pack_member(archive, &decoded) {
        Ok(bytes) => Ok(HttpResponse {
            status: 200,
            content_type: "application/octet-stream",
            body: bytes,
        }),
        Err(err) => {
            let msg = format!("{err:#}");
            if msg.contains("member not found") {
                Ok(HttpResponse {
                    status: 404,
                    content_type: "text/plain; charset=utf-8",
                    body: b"not found".to_vec(),
                })
            } else {
                Err(err)
            }
        }
    }
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        _ => "Error",
    }
}

fn write_headers(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    len: usize,
) -> Result<()> {
    let header = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n",
        status_text(status)
    );
    stream.write_all(header.as_bytes())?;
    Ok(())
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    write_headers(stream, status, content_type, body.len())?;
    stream.write_all(body)?;
    stream.flush()?;
    Ok(())
}
