//! Tiny HTTP server for browsing a pack archive on localhost.

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
};

use anyhow::{bail, Context, Result};

use crate::pack::{extract_pack_member, inspect_pack};
use crate::util::{html_escape, percent_decode, safe_join};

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
    let mut buf = vec![0_u8; 0];
    let mut tmp = [0_u8; 1024];
    loop {
        if buf.len() > 64 * 1024 {
            let _ = write_response(&mut stream, 413, "text/plain", b"header too large");
            return Ok(());
        }
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let header_text = String::from_utf8_lossy(&buf);
    let request_line = header_text.lines().next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/");

    if method != "GET" && method != "HEAD" {
        write_response(&mut stream, 405, "text/plain", b"method not allowed")?;
        return Ok(());
    }

    let path = target.split('?').next().unwrap_or("/");
    let response = match route(path, archive) {
        Ok(resp) => resp,
        Err(err) => HttpResponse {
            status: 400,
            content_type: "text/plain; charset=utf-8",
            body: format!("{err:#}").into_bytes(),
        },
    };

    if method == "HEAD" {
        write_headers(
            &mut stream,
            response.status,
            response.content_type,
            response.body.len(),
        )?;
    } else {
        write_response(
            &mut stream,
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
    let title = html_escape(&archive.display().to_string());
    let mut body = format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{title}</title></head><body>"
    );
    body.push_str(&format!("<h1>{title}</h1><ul>"));
    for member in &info.members {
        let escaped = html_escape(&member.path);
        let href = html_escape(&format!("/raw/{}", member.path));
        body.push_str(&format!(
            "<li><a href=\"{href}\">{escaped}</a> ({} bytes)</li>",
            member.original_len
        ));
    }
    body.push_str("</ul></body></html>");
    Ok(HttpResponse {
        status: 200,
        content_type: "text/html; charset=utf-8",
        body: body.into_bytes(),
    })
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
