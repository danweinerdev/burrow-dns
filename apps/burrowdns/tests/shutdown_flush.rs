//! A partial Elasticsearch batch that is nowhere near due (`batch_interval`
//! far away, `batch_size` large) is still delivered when SIGTERM arrives.

#![cfg(target_os = "linux")]

mod common;

use std::time::Duration;

use common::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sigterm_flushes_a_partial_elasticsearch_batch() {
    let upstream = fake_upstream(Duration::ZERO).await;
    let http = fake_http("").await;
    let dir = temp_dir("shutdown-flush");
    std::fs::write(dir.join("es.key"), "es-key\n").unwrap();
    let dns = free_udp_port();
    let cfg = format!(
        r#"
[server]
instance = "test-s"
listen_udp = ["127.0.0.1:{dns}"]
listen_tcp = []
allow_clients = ["127.0.0.0/8"]

[upstreams.default]
servers = [{{ url = "udp://{up}" }}]

[export.elasticsearch]
url = "http://{http}"
batch_size = 1000
batch_interval = "1h"
queue = 100
api_key_file = "{dir}/es.key"
"#,
        up = upstream.addr,
        http = http.addr,
        dir = dir.display(),
    );
    let cfg_path = dir.join("config.toml");
    std::fs::write(&cfg_path, cfg).unwrap();
    let server: std::net::SocketAddr = ([127, 0, 0, 1], dns).into();
    let mut proc = Proc::spawn(&dir, &cfg_path, None);
    wait_serving(server, "q0.example.").await;

    for i in 1..=4 {
        ask(server, &format!("q{i}.example."), Duration::from_secs(2))
            .await
            .unwrap();
    }
    assert!(
        http.requests().iter().all(|r| !r.target.contains("/_bulk")),
        "nothing may be sent before shutdown"
    );
    proc.signal("TERM");
    let status = proc.wait_exit(Duration::from_secs(10)).await;
    assert!(status.success(), "unclean exit: {status:?}\n{}", proc.log());

    let names: Vec<String> = http
        .requests()
        .iter()
        .filter(|r| r.target.contains("/_bulk"))
        .flat_map(|r| {
            r.body_text()
                .lines()
                .filter(|l| !l.starts_with("{\"create\""))
                .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                .map(|d| d["query"]["name"].as_str().unwrap_or_default().to_owned())
                .collect::<Vec<_>>()
        })
        .collect();
    for i in 0..=4 {
        let n = format!("q{i}.example");
        assert!(names.contains(&n), "{n} not delivered: {names:?}");
    }
}
