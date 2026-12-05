//! A SCEP server over HTTP on 127.0.0.1 with one fixed challenge, for interop tests with real SCEP clients
//! (tests/interop/scepclient.sh). It is the use-case layer in miniature: check the challenge, issue, answer.
//!
//!   scep_server --port 8080 --challenge SECRET --ca-dir /tmp/ca [--dump-dir /tmp/requests]
//!
//! Prints `READY <port>` on stdout once it listens. Writes `ca.der` and `ca.pem` to --ca-dir.

use fc_pki::*;
use time::OffsetDateTime;
use tiny_http::{Header, Method, Request, Response, Server};

fn percent_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn query(url: &str, key: &str) -> Option<String> {
    let q = url.split_once('?')?.1;
    q.split('&').filter_map(|kv| kv.split_once('=')).find(|(k, _)| *k == key).map(|(_, v)| String::from_utf8_lossy(&percent_decode(v)).into_owned())
}

fn header(name: &str, value: &str) -> Header {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).unwrap()
}

fn handle(ca: &CertificateAuthority, challenge: &str, dump: Option<&str>, n: &mut u32, mut req: Request) {
    let url = req.url().to_string();
    let op = query(&url, "operation").unwrap_or_default();
    eprintln!("{} {} (operation {op})", req.method(), url.chars().take(80).collect::<String>());
    let respond = |req: Request, status: u16, ct: &str, body: Vec<u8>| {
        let _ = req.respond(Response::from_data(body).with_status_code(status).with_header(header("Content-Type", ct)));
    };
    match op.as_str() {
        "GetCACaps" => respond(req, 200, "text/plain", ca_caps().as_bytes().to_vec()),
        "GetCACert" => {
            let (ct, body) = ca_cert_response(ca);
            respond(req, 200, ct, body)
        }
        "PKIOperation" => {
            let message = if *req.method() == Method::Post {
                let mut b = Vec::new();
                let _ = req.as_reader().read_to_end(&mut b);
                b
            } else {
                use base64::{engine::general_purpose::STANDARD, Engine};
                match query(&url, "message").and_then(|m| STANDARD.decode(m.replace(' ', "+")).ok()) {
                    Some(m) => m,
                    None => return respond(req, 400, "text/plain", b"no message".to_vec()),
                }
            };
            if let Some(dir) = dump {
                *n += 1;
                let _ = std::fs::write(format!("{dir}/pkioperation-{n}.der"), &message);
            }
            let now = OffsetDateTime::now_utc();
            let reply = match scep_open(ca, &message) {
                Err(e) => {
                    eprintln!("refused: {e}");
                    scep_failure_for_message(ca, &message, e.fail_info())
                }
                Ok(r) => {
                    eprintln!("{:?} {} cipher {:?} for {}", r.message_type, r.transaction_id, r.cipher, r.csr.subject);
                    let allowed = match r.message_type {
                        MessageType::PkcsReq => r.challenge.as_deref() == Some(challenge),
                        MessageType::RenewalReq => issued_by(ca.cert_der(), &r.signer_cert_der, now).is_ok(),
                    };
                    if !allowed {
                        eprintln!("refused: challenge or renewal certificate not accepted");
                        scep_failure(ca, &r, FailInfo::BadRequest)
                    } else {
                        match issue_from_csr(ca, &r.csr_der, &IssueParams::valid_for_days(now, 365)) {
                            Ok(cert) => {
                                eprintln!("issued serial {} to {}", cert.serial_hex, cert.subject);
                                scep_success(ca, &r, &cert)
                            }
                            Err(e) => {
                                eprintln!("not issued: {e}");
                                scep_failure(ca, &r, FailInfo::BadRequest)
                            }
                        }
                    }
                }
            };
            match reply {
                Ok(body) => respond(req, 200, PKI_MESSAGE_CONTENT_TYPE, body),
                Err(e) => respond(req, 400, "text/plain", e.to_string().into_bytes()),
            }
        }
        _ => respond(req, 400, "text/plain", b"unknown operation".to_vec()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |name: &str| args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned();
    let port = arg("--port").unwrap_or_else(|| "0".into());
    let challenge = arg("--challenge").expect("--challenge");
    let ca_dir = arg("--ca-dir").expect("--ca-dir");
    let dump = arg("--dump-dir");

    let id = generate_ca("Interop SCEP CA", "fc-pki", 10, OffsetDateTime::now_utc()).expect("generate the CA");
    std::fs::create_dir_all(&ca_dir).unwrap();
    std::fs::write(format!("{ca_dir}/ca.der"), &id.cert_der).unwrap();
    {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let b64 = STANDARD.encode(&id.cert_der);
        let body: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
        std::fs::write(format!("{ca_dir}/ca.pem"), format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", body.join("\n"))).unwrap();
    }
    let ca = id.open().expect("open the CA");
    let server = Server::http(format!("127.0.0.1:{port}")).expect("listen");
    let bound = server.server_addr().to_ip().expect("ip address").port();
    println!("READY {bound}");
    use std::io::Write;
    std::io::stdout().flush().unwrap();
    let mut n = 0;
    for req in server.incoming_requests() {
        handle(&ca, &challenge, dump.as_deref(), &mut n, req);
    }
}
