// A request to this machine is never handed to a proxy the environment names.
//
// The transport reads the proxy variables when it builds its HTTP client, and
// a test must not change the environment of a process that runs other tests
// beside it. So the requests are made by a second run of this test in a child
// process that is started with the variables set, while this process plays
// the gateway and the proxy and looks at what reached each of them.

mod loopback_proxy {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, TcpListener};
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use cardanowall::client::{ClientTransport, RequestBody, ReqwestClientTransport};
    use cardanowall::verifier::fetch::HttpMethod;

    const VECTORS: &str = include_str!("../fixtures/client/loopback-hosts.json");

    /// Set for the child: the port the gateway of the parent listens on.
    const GATEWAY_PORT: &str = "LABEL309_TEST_LOOPBACK_GATEWAY_PORT";

    const THIS_TEST: &str =
        "loopback_proxy::this_machine_is_contacted_directly_whatever_proxy_the_environment_names";

    /// The vector hosts, each with whether it is to be contacted directly.
    fn hosts() -> Vec<(String, bool)> {
        let document: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        document["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|vector| {
                (
                    vector["host"].as_str().unwrap().to_string(),
                    vector["direct"].as_bool().unwrap(),
                )
            })
            .collect()
    }

    /// A listener on 127.0.0.1 that answers every request with an empty JSON
    /// object and keeps each request's first line.
    struct Listener {
        port: u16,
        stop: Arc<AtomicBool>,
        seen: Arc<Mutex<Vec<String>>>,
        thread: JoinHandle<()>,
    }

    impl Listener {
        fn start() -> Self {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            let stop = Arc::new(AtomicBool::new(false));
            let seen = Arc::new(Mutex::new(Vec::new()));
            let thread = thread::spawn({
                let (stop, seen) = (Arc::clone(&stop), Arc::clone(&seen));
                move || loop {
                    // Read the flag first: a connection that arrived before
                    // the stop is still taken on this last round.
                    let stopping = stop.load(Ordering::SeqCst);
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            stream.set_nonblocking(false).unwrap();
                            stream
                                .set_read_timeout(Some(Duration::from_secs(2)))
                                .unwrap();
                            let mut head = Vec::new();
                            let mut buffer = [0u8; 1024];
                            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                                match stream.read(&mut buffer) {
                                    Ok(read) if read > 0 => head.extend_from_slice(&buffer[..read]),
                                    _ => break,
                                }
                            }
                            let head = String::from_utf8_lossy(&head);
                            if let Some(line) = head.lines().next() {
                                seen.lock().unwrap().push(line.to_string());
                            }
                            // The client may have given up already.
                            let _ = stream.write_all(
                                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                                  content-length: 2\r\nconnection: close\r\n\r\n{}",
                            );
                        }
                        Err(_) if stopping => break,
                        Err(_) => thread::sleep(Duration::from_millis(2)),
                    }
                }
            });
            Self {
                port,
                stop,
                seen,
                thread,
            }
        }

        /// Stop listening and hand back the first line of every request.
        fn finish(self) -> Vec<String> {
            self.stop.store(true, Ordering::SeqCst);
            self.thread.join().unwrap();
            let seen = self.seen.lock().unwrap();
            seen.clone()
        }
    }

    /// The time a request gets when somebody answers it. It is ample: on a
    /// busy machine an answer can be slow, and a request that was given up
    /// before it arrived would look like one that went the wrong way.
    const ANSWERED: Duration = Duration::from_secs(30);

    /// The time a request gets when nobody answers it.
    const UNANSWERED: Duration = Duration::from_millis(200);

    /// Whether a request to `host` is answered in this test. A host that is
    /// not this machine is handed to the proxy, and the proxy answers. Of the
    /// hosts that are this machine, the gateway hears those that lead to the
    /// one address it listens on, 127.0.0.1; at the other addresses of the
    /// machine nobody listens.
    fn is_answered(host: &str, direct: bool) -> bool {
        if !direct {
            return true;
        }
        let Ok(url) = url::Url::parse(&format!("http://{host}/")) else {
            return false;
        };
        match url.host() {
            Some(url::Host::Ipv4(address)) => address == Ipv4Addr::LOCALHOST,
            Some(url::Host::Domain(name)) => name == "localhost",
            _ => false,
        }
    }

    /// The child's part: one request per vector host through the transport a
    /// client uses by default. How a request ends is not looked at here (some
    /// of the hosts answer nowhere); the parent sees where each one arrived.
    fn request_every_host(gateway_port: &str) {
        let transport = ReqwestClientTransport::new();
        for (index, (host, direct)) in hosts().iter().enumerate() {
            let limit = if is_answered(host, *direct) {
                ANSWERED
            } else {
                UNANSWERED
            };
            let _ = transport.send(
                &format!("http://{host}:{gateway_port}/api/v1/host/{index}"),
                HttpMethod::Get,
                &[("authorization".to_string(), "Bearer opaque".to_string())],
                &RequestBody::None,
                limit,
            );
        }
    }

    #[test]
    fn this_machine_is_contacted_directly_whatever_proxy_the_environment_names() {
        if let Ok(gateway_port) = std::env::var(GATEWAY_PORT) {
            request_every_host(&gateway_port);
            return;
        }

        let gateway = Listener::start();
        let proxy = Listener::start();
        let gateway_port = gateway.port;
        let proxy_url = format!("http://127.0.0.1:{}", proxy.port);
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", THIS_TEST, "--nocapture"])
            .env(GATEWAY_PORT, gateway_port.to_string());
        for name in ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
            child.env(name, &proxy_url);
        }
        for name in ["NO_PROXY", "no_proxy", "REQUEST_METHOD"] {
            child.env_remove(name);
        }
        assert!(child.status().unwrap().success());

        let at_gateway = gateway.finish();
        let at_proxy = proxy.finish();

        // A proxy is asked for the whole URL, so its lines name the hosts:
        // exactly those that are not this machine, each once, in order.
        let through_proxy: Vec<String> = hosts()
            .iter()
            .enumerate()
            .filter(|(_, (_, direct))| !direct)
            .map(|(index, (host, _))| {
                format!("GET http://{host}:{gateway_port}/api/v1/host/{index} HTTP/1.1")
            })
            .collect();
        assert_eq!(at_proxy, through_proxy);

        // And the gateway was reached under the spellings that lead to the
        // address it listens on.
        for reached in ["127.0.0.1", "localhost"] {
            let index = hosts().iter().position(|(host, _)| host == reached).unwrap();
            let line = format!("GET /api/v1/host/{index} HTTP/1.1");
            assert!(at_gateway.contains(&line), "{reached}: {at_gateway:?}");
        }
    }
}
