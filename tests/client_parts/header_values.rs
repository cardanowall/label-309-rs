// Values the caller supplies for a request header: the API key, an
// idempotency key, the event id a stream resumes from. The shared vectors say
// which of them a client lets through. One that a header cannot carry is
// turned down before a request is built, by an error that never contains the
// value, since the value may be a credential.

const HEADER_VALUE_VECTORS: &str = include_str!("../fixtures/client/header-values.json");

/// The vector values, those a client accepts or those it refuses.
fn header_values(accepted: bool) -> Vec<(String, String)> {
    let document: serde_json::Value = serde_json::from_str(HEADER_VALUE_VECTORS).unwrap();
    document["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|vector| vector["accepted"].as_bool() == Some(accepted))
        .map(|vector| {
            (
                vector["name"].as_str().unwrap().to_string(),
                vector["value"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// Every form in which an error is printed or passed on.
fn shown_by(error: &dyn std::error::Error) -> String {
    format!("{error}\n{error:?}")
}

fn publish_with_key(key: &str) -> PublishInput {
    PublishInput {
        record: vec![0xaa],
        quote_id: QUOTE_ID.to_string(),
        idempotency_key: Some(key.to_string()),
    }
}

#[test]
fn an_api_key_a_header_cannot_carry_is_refused_without_quoting_it() {
    for (name, value) in header_values(false) {
        let error = Label309Client::with_transport(
            client_config(VECTORS_GW, Some(&value)),
            Box::new(MockTransport::new(vec![])),
        )
        .expect_err(&name);
        assert!(!shown_by(&error).contains(&value), "{name}");
    }
}

#[test]
fn an_idempotency_key_a_header_cannot_carry_is_refused_before_anything_is_sent() {
    for (name, value) in header_values(false) {
        let (client, mock) = client_with(VECTORS_GW, Some(&bearer_key()), MockTransport::new(vec![]));

        let on_publish = client.poe().publish(&publish_with_key(&value)).unwrap_err();
        assert!(
            matches!(
                on_publish,
                ClientError::Outbound(OutboundError::Configuration { .. })
            ),
            "{name}: {on_publish:?}"
        );
        assert!(!on_publish.is_transient(), "{name}");
        assert!(!shown_by(&on_publish).contains(&value), "{name}");

        // A chunked upload would send the key last, after every chunk.
        let mut upload = chunked_input(content_250());
        upload.idempotency_key = Some(value.clone());
        let on_upload = client.poe().upload_resumable(&upload).unwrap_err();
        assert!(
            matches!(
                on_upload.kind,
                ResumableUploadErrorKind::Http(ClientError::Outbound(
                    OutboundError::Configuration { .. }
                ))
            ),
            "{name}: {on_upload:?}"
        );
        assert!(!shown_by(&on_upload).contains(&value), "{name}");

        assert_eq!(mock.call_count(), 0, "{name}");
    }
}

#[test]
fn an_event_id_a_header_cannot_carry_opens_no_stream() {
    for (name, value) in header_values(false) {
        let (client, stream) = streaming_client(vec![]);
        let poe = client.poe();
        let error = poe
            .events(
                POE_ID,
                PoeEventsOptions {
                    last_event_id: Some(value.clone()),
                    ..PoeEventsOptions::default()
                },
            )
            .err()
            .unwrap_or_else(|| panic!("{name}: the stream opened"));
        assert!(
            matches!(
                error,
                PoeEventsError::Outbound(OutboundError::Configuration { .. })
            ),
            "{name}: {error:?}"
        );
        assert!(!shown_by(&error).contains(&value), "{name}");
        assert_eq!(stream.open_count(), 0, "{name}");
    }
}

#[test]
fn a_key_of_visible_ascii_is_sent_as_given() {
    for (name, value) in header_values(true) {
        let (client, mock) = client_with(
            VECTORS_GW,
            Some(&value),
            MockTransport::single(StubResponse::json(202, publish_success_body())),
        );
        client.poe().publish(&publish_with_key(&value)).unwrap();

        let request = mock.first();
        assert_eq!(
            header(&request, "authorization"),
            Some(format!("Bearer {value}")),
            "{name}"
        );
        assert_eq!(header(&request, "idempotency-key"), Some(value), "{name}");
    }
}
