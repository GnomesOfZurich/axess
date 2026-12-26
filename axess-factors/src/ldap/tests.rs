use super::escape::ldap_filter_escape;
use super::*;
use std::num::NonZeroU32;

#[tokio::test]
async fn mock_accepts_correct_password() {
    let provider = MockLdapProvider::new("uid={user},ou=people,dc=example,dc=com").with_user(
        "alice",
        "Sample2+",
        vec!["engineers", "admins"],
    );

    let dn = provider.build_bind_dn("alice");
    assert_eq!(dn, "uid=alice,ou=people,dc=example,dc=com");

    let result = provider
        .verify_bind("alice", &dn, "Sample2+")
        .await
        .unwrap();
    assert_eq!(result.bind_dn, dn);
    assert_eq!(result.groups, vec!["engineers", "admins"]);
}

#[tokio::test]
async fn mock_rejects_wrong_password() {
    let provider =
        MockLdapProvider::new("{user}@corp.example.com").with_user("bob", "correct", vec![]);

    let dn = provider.build_bind_dn("bob");
    let err = provider.verify_bind("bob", &dn, "wrong").await.unwrap_err();
    assert!(matches!(err, LdapError::InvalidCredentials));
}

/// An empty password is an unauthenticated bind (RFC 4513 §5.1.2), which a
/// permissive directory answers with rc=0 for any known DN; the mock refuses
/// it, as the provider does.
#[tokio::test]
async fn empty_password_is_refused_as_an_unauthenticated_bind() {
    let provider = MockLdapProvider::new("{user}@corp.example.com").with_user("alice", "", vec![]);
    let dn = provider.build_bind_dn("alice");
    let err = provider.verify_bind("alice", &dn, "").await.unwrap_err();
    assert!(matches!(err, LdapError::InvalidCredentials));
}

/// The provider refuses an empty password before it connects. The directory
/// here answers one bind, with success, whatever the password: the refused
/// one leaves it for the bind that follows.
#[tokio::test]
async fn the_provider_refuses_an_empty_password_before_it_connects() {
    let provider = LdapProviderConfig::new(directory_answering(0).await, "uid={user},dc=example")
        .with_timeout(Duration::from_secs(5));
    let dn = provider.build_bind_dn("alice");

    let refused = provider.verify_bind("alice", &dn, "").await;
    assert!(
        matches!(refused, Err(LdapError::InvalidCredentials)),
        "{refused:?}"
    );

    let bound = provider.verify_bind("alice", &dn, "secret").await;
    assert!(
        matches!(&bound, Ok(result) if result.bind_dn == dn),
        "{bound:?}"
    );
}

/// A directory that accepts the socket and then never answers the bind
/// ends in `Timeout` after the configured bound, and does not hold the
/// login open for as long as the peer cares to stay silent.
#[tokio::test]
async fn a_directory_that_goes_quiet_after_connecting_times_out() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ldap://{}", listener.local_addr().unwrap());
    // Accept and hold the socket open without ever replying.
    let quiet = tokio::spawn(async move {
        let held = listener.accept().await;
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop(held);
    });
    let provider = LdapProviderConfig::new(url, "uid={user},dc=example")
        .with_timeout(Duration::from_millis(300));

    let outcome = tokio::time::timeout(
        Duration::from_secs(10),
        provider.verify_bind("alice", "uid=alice,dc=example", "secret"),
    )
    .await
    .expect("verify_bind must give up by itself, not hang");
    assert!(matches!(outcome, Err(LdapError::Timeout)), "{outcome:?}");
    // The silent peer's task is left to run out: dropping its handle
    // detaches it, here at the end of the test as before.
    drop(quiet);
}

#[tokio::test]
async fn mock_rejects_unknown_user() {
    let provider = MockLdapProvider::new("{user}@corp.example.com");

    let dn = provider.build_bind_dn("nobody");
    let err = provider
        .verify_bind("nobody", &dn, "anything")
        .await
        .unwrap_err();
    assert!(matches!(err, LdapError::InvalidCredentials));
}

#[test]
fn loopback_test_is_an_exact_host_match() {
    for ok in [
        "ldap://localhost",
        "ldap://localhost:389",
        "ldap://127.0.0.1:389/",
        "ldap://[::1]:389",
    ] {
        assert!(is_loopback_url(ok), "{ok}");
    }
    for bad in [
        "ldap://localhost.evil.example",
        "ldap://127.0.0.1.evil.example",
        "ldap://evil.example/localhost",
        "ldap://localhost@evil.example",
        "ldap://ad.example.com://localhost",
        "ldap://evil.example?x=://127.0.0.1",
    ] {
        assert!(!is_loopback_url(bad), "{bad}");
    }
}

#[tokio::test]
async fn cleartext_bind_to_a_remote_host_is_refused_before_connecting() {
    let p = LdapProviderConfig::new("ldap://localhost.evil.example:389", "uid={user}");
    let err = p.verify_bind("a", "uid=a", "pw").await.unwrap_err();
    assert!(matches!(err, LdapError::Config(_)), "{err:?}");
    assert!(p.refuses_cleartext());
    let opted = LdapProviderConfig::new("ldap://ad.example.com", "uid={user}").allow_cleartext();
    assert!(!opted.refuses_cleartext());
    let tls = LdapProviderConfig::new("ldap://ad.example.com", "uid={user}").with_starttls();
    assert!(!tls.refuses_cleartext());
    let ldaps = LdapProviderConfig::new("LDAPS://ad.example.com", "uid={user}");
    assert!(!ldaps.refuses_cleartext());
}

#[test]
fn ad_upn_template() {
    let provider = MockLdapProvider::new("{user}@corp.example.com");
    assert_eq!(provider.build_bind_dn("alice"), "alice@corp.example.com");
}

#[test]
fn openldap_dn_template() {
    let provider = MockLdapProvider::new("uid={user},ou=people,dc=example,dc=com");
    assert_eq!(
        provider.build_bind_dn("bob"),
        "uid=bob,ou=people,dc=example,dc=com"
    );
}

#[test]
fn ldap_dn_escape_passes_through_plain_ascii() {
    assert_eq!(ldap_dn_escape("alice"), "alice");
    assert_eq!(ldap_dn_escape("user.name_99"), "user.name_99");
}

#[test]
fn ldap_dn_escape_handles_null_byte() {
    assert_eq!(ldap_dn_escape("a\0b"), "a\\00b");
}

/// A control character is written as the hex pair of each of its bytes, and
/// a letter outside ASCII is left as it is: escaped, it would name another
/// entry.
#[test]
fn ldap_dn_escape_writes_control_characters_in_hex() {
    for (input, expected) in [
        ("a\nb", "a\\0ab"),
        ("a\tb", "a\\09b"),
        ("a\u{7f}b", "a\\7fb"),
        ("a\u{85}b", "a\\c2\\85b"),
        ("\u{fc}ber", "\u{fc}ber"),
    ] {
        assert_eq!(ldap_dn_escape(input), expected, "input={input:?}");
    }
}

#[test]
fn ldap_dn_escape_handles_dn_special_chars() {
    for (input, expected) in [
        ("a\"b", "a\\\"b"),
        ("a+b", "a\\+b"),
        ("a,b", "a\\,b"),
        ("a;b", "a\\;b"),
        ("a<b", "a\\<b"),
        ("a>b", "a\\>b"),
        ("a\\b", "a\\\\b"),
    ] {
        assert_eq!(ldap_dn_escape(input), expected, "input={input:?}");
    }
}

#[test]
fn ldap_dn_escape_hash_only_at_start_of_dn() {
    assert_eq!(ldap_dn_escape("#alice"), "\\#alice");
    assert_eq!(ldap_dn_escape("a#b"), "a#b");
    assert_eq!(ldap_dn_escape("alice#"), "alice#");
}

#[test]
fn ldap_dn_escape_space_at_dn_boundary() {
    // Leading/trailing spaces use the `\ ` form (its own match arm).
    assert_eq!(ldap_dn_escape(" alice"), "\\ alice");
    assert_eq!(ldap_dn_escape("alice "), "alice\\ ");
    assert_eq!(ldap_dn_escape(" "), "\\ ");
    assert_eq!(ldap_dn_escape("a b"), "a b");
}

#[test]
fn ldap_provider_config_build_bind_dn_substitutes_user() {
    let cfg = LdapProviderConfig::new(
        "ldap://localhost:389",
        "uid={user},ou=people,dc=example,dc=com",
    );
    assert_eq!(
        cfg.build_bind_dn("alice"),
        "uid=alice,ou=people,dc=example,dc=com"
    );
}

#[test]
fn ldap_provider_config_build_bind_dn_escapes_user() {
    let cfg = LdapProviderConfig::new("ldap://localhost:389", "uid={user},ou=people");
    assert_eq!(cfg.build_bind_dn("a,b"), "uid=a\\,b,ou=people");
}

#[test]
fn ldap_filter_escape_special_chars() {
    assert_eq!(ldap_filter_escape("alice"), "alice");
    assert_eq!(ldap_filter_escape("*)(|(*)"), "\\2a\\29\\28|\\28\\2a\\29");
    assert_eq!(ldap_filter_escape("user\\name"), "user\\5cname");
    assert_eq!(ldap_filter_escape("a\0b"), "a\\00b");
    // Control characters must be escaped.
    assert_eq!(ldap_filter_escape("a\tb"), "a\\09b");
    assert_eq!(ldap_filter_escape("a\nb"), "a\\0ab");
    assert_eq!(ldap_filter_escape("a\rb"), "a\\0db");
    // High-bit bytes (UTF-8 multi-byte) must be escaped.
    assert_eq!(ldap_filter_escape("ü"), "\\c3\\bc");
}

// ── Result codes that are not a verdict on the credential ─────────────────

/// The LDAPMessage of a BindResponse: `SEQUENCE { messageID, [APPLICATION 1]
/// { resultCode ENUMERATED, matchedDN "", diagnosticMessage "" } }`.
fn bind_response(message_id: u8, rc: u8) -> Vec<u8> {
    bind_response_saying(message_id, rc, "")
}

/// One BER element: `tag`, the length of `content` in short or long form,
/// then `content`.
fn ber(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n @ 0..=0x7f => out.push(n as u8),
        n @ 0x80..=0xff => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(content);
    out
}

/// As [`bind_response`], with `diagnostic` as the diagnosticMessage.
fn bind_response_saying(message_id: u8, rc: u8, diagnostic: &str) -> Vec<u8> {
    let mut result = vec![0x0a, 0x01, rc];
    result.extend(ber(0x04, b""));
    result.extend(ber(0x04, diagnostic.as_bytes()));
    let mut message = vec![0x02, 0x01, message_id];
    message.extend(ber(0x61, &result));
    ber(0x30, &message)
}

/// The messageID of an LDAPMessage: the INTEGER after the outer SEQUENCE
/// header, whose length is in short or long form.
fn ber_message_id(message: &[u8]) -> Option<u8> {
    let length = *message.get(1)?;
    let mut at = 2;
    if length & 0x80 != 0 {
        at += usize::from(length & 0x7f);
    }
    (message.get(at) == Some(&0x02) && message.get(at + 1) == Some(&0x01))
        .then(|| message.get(at + 2).copied())
        .flatten()
}

/// A directory that answers the first bind with `rc` and then waits for
/// the client to go. Returns the URL to reach it on.
async fn directory_answering(rc: u8) -> String {
    directory_saying(rc, String::new()).await
}

/// As [`directory_answering`], with `diagnostic` as the answer's
/// diagnostic message.
async fn directory_saying(rc: u8, diagnostic: String) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ldap://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 512];
        let n = socket.read(&mut buf).await.unwrap_or(0);
        let id = ber_message_id(&buf[..n]).unwrap_or(1);
        let _ = socket
            .write_all(&bind_response_saying(id, rc, &diagnostic))
            .await;
        let _ = socket.read(&mut buf).await;
    });
    url
}

async fn bind_against(rc: u8) -> Result<LdapBindResult, LdapError> {
    bind_at(directory_answering(rc).await).await
}

async fn bind_at(url: String) -> Result<LdapBindResult, LdapError> {
    let provider =
        LdapProviderConfig::new(url, "uid={user},dc=example").with_timeout(Duration::from_secs(5));
    tokio::time::timeout(
        Duration::from_secs(10),
        provider.verify_bind("alice", "uid=alice,dc=example", "secret"),
    )
    .await
    .expect("the bind answers")
}

/// `busy`, `unavailable`, `unwillingToPerform`, `operationsError` and
/// `other` say the directory could not judge the password. Answered as
/// `InvalidCredentials`, which the orchestrator counts towards the lockout,
/// they would let a directory outage lock every user out.
#[tokio::test]
async fn a_directory_that_cannot_answer_is_not_a_credential_verdict() {
    for rc in [1u8, 51, 52, 53, 80] {
        let outcome = bind_against(rc).await;
        assert!(
            matches!(&outcome, Err(LdapError::Directory { rc: got, .. }) if *got == u32::from(rc)),
            "rc {rc}: {outcome:?}"
        );
    }
}

/// The empty diagnostic the encoder writes is the fixed form the other
/// tests have always sent.
#[test]
fn the_encoded_bind_response_with_no_diagnostic_is_the_fixed_form() {
    assert_eq!(
        bind_response(7, 51),
        [
            0x30, 0x0c, 0x02, 0x01, 7, 0x61, 0x07, 0x0a, 0x01, 51, 0x04, 0x00, 0x04, 0x00
        ]
    );
}

/// The diagnostic message is the directory's text: the error carries it
/// with control characters escaped and cut at 256 bytes, so a directory
/// can neither forge a log line nor fill one.
#[tokio::test]
async fn a_directory_diagnostic_is_carried_cut_and_escaped() {
    let diagnostic = format!(
        "busy\nWARN forged line\r\u{1b}[31m\u{2028}{}",
        "A".repeat(3000)
    );
    let outcome = bind_at(directory_saying(51, diagnostic).await).await;
    let Err(LdapError::Directory { rc: 51, text }) = &outcome else {
        panic!("expected the directory's refusal, got {outcome:?}");
    };
    assert!(text.len() <= 256, "{} bytes", text.len());
    assert!(text.ends_with("..."), "the cut is marked: {text}");
    assert!(
        !text
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
        "{text:?}"
    );
    assert!(text.starts_with("busy\\nWARN forged line\\r"), "{text}");
}

/// `invalidCredentials`, `inappropriateAuthentication` and `noSuchObject`
/// are verdicts on the DN and password the user gave.
#[tokio::test]
async fn a_verdict_on_the_credential_is_still_invalid_credentials() {
    for rc in [49u8, 48, 32] {
        let outcome = bind_against(rc).await;
        assert!(
            matches!(outcome, Err(LdapError::InvalidCredentials)),
            "rc {rc}: {outcome:?}"
        );
    }
}

/// `ldapi://` is a Unix domain socket on this host: nothing crosses a
/// network, so it is as local as loopback.
#[test]
fn a_unix_socket_url_is_local_not_cleartext() {
    for url in [
        "ldapi://%2Fvar%2Frun%2Fslapd%2Fldapi",
        "LDAPI://%2Fvar%2Frun%2Fldapi",
        "ldapi:///",
    ] {
        let p = LdapProviderConfig::new(url, "uid={user}");
        assert!(!p.refuses_cleartext(), "{url}");
    }
    let remote = LdapProviderConfig::new("ldap://ldapi.example.com", "uid={user}");
    assert!(
        remote.refuses_cleartext(),
        "a host named ldapi is still remote"
    );
}

#[test]
fn ldap_dn_escape_keeps_interior_spaces_and_non_ascii() {
    assert_eq!(ldap_dn_escape("a b"), "a b");
    assert_eq!(ldap_dn_escape("ü"), "ü");
    assert_eq!(ldap_dn_escape("Zoë Müller"), "Zoë Müller");
}

#[test]
fn group_filter_does_not_rewrite_user_placeholder_inside_dn() {
    let filter = expand_group_filter("(member={dn})", "uid={user}x,ou=p", "alice");
    assert_eq!(filter, "(member=uid={user}x,ou=p)");
}

// ── The group search's limits and the connection's driver ─────────────────

/// The group search the tests below configure: groups listing the bound
/// DN in `member`, named by `cn`.
fn group_search() -> LdapGroupSearch {
    LdapGroupSearch::new("ou=groups,dc=example", "(member={dn})", "cn")
}

/// Reads one whole LDAPMessage: the outer element's tag and length, then
/// as many bytes as the length says. `None` when the peer closes first.
async fn read_message(socket: &mut tokio::net::TcpStream) -> Option<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut head = [0u8; 2];
    socket.read_exact(&mut head).await.ok()?;
    let mut message = head.to_vec();
    let mut length = usize::from(head[1]);
    if head[1] & 0x80 != 0 {
        let mut long = vec![0u8; usize::from(head[1] & 0x7f)];
        socket.read_exact(&mut long).await.ok()?;
        length = long.iter().fold(0, |n, b| (n << 8) | usize::from(*b));
        message.extend_from_slice(&long);
    }
    let mut body = vec![0u8; length];
    socket.read_exact(&mut body).await.ok()?;
    message.extend(body);
    Some(message)
}

/// The elements a BER content holds, in order, as (tag, content) pairs.
fn ber_elements(mut content: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    while content.len() >= 2 {
        let (length, header) = if content[1] & 0x80 == 0 {
            (usize::from(content[1]), 2)
        } else {
            let width = usize::from(content[1] & 0x7f);
            let length = content[2..2 + width]
                .iter()
                .fold(0, |n, b| (n << 8) | usize::from(*b));
            (length, 2 + width)
        };
        out.push((content[0], &content[header..header + length]));
        content = &content[header + length..];
    }
    out
}

/// A BER INTEGER's value: big-endian two's complement.
fn ber_integer(content: &[u8]) -> i64 {
    let sign = if content.first().is_some_and(|b| b & 0x80 != 0) {
        -1
    } else {
        0
    };
    content.iter().fold(sign, |n, b| (n << 8) | i64::from(*b))
}

/// The sizeLimit and timeLimit a SearchRequest carries (RFC 4511 4.5.1):
/// the fourth and fifth elements of the `[APPLICATION 3]` operation.
fn search_limits(message: &[u8]) -> Option<(i64, i64)> {
    let (_, outer) = *ber_elements(message).first()?;
    let (_, request) = ber_elements(outer)
        .into_iter()
        .find(|(tag, _)| *tag == 0x63)?;
    let fields = ber_elements(request);
    Some((ber_integer(fields.get(3)?.1), ber_integer(fields.get(4)?.1)))
}

/// A SearchResultEntry naming one group: its DN, and `cn` holding `name`.
fn search_entry(message_id: u8, name: &str) -> Vec<u8> {
    search_entry_with(message_id, "cn", name)
}

/// As [`search_entry`], the attribute spelt as `attr`.
fn search_entry_with(message_id: u8, attr: &str, name: &str) -> Vec<u8> {
    let dn = format!("cn={name},ou=groups,dc=example");
    let values = ber(0x31, &ber(0x04, name.as_bytes()));
    let attribute = ber(0x30, &[ber(0x04, attr.as_bytes()), values].concat());
    let entry = [ber(0x04, dn.as_bytes()), ber(0x30, &attribute)].concat();
    let message = [vec![0x02, 0x01, message_id], ber(0x64, &entry)].concat();
    ber(0x30, &message)
}

/// The SearchResultDone that ends a search with `rc` and the diagnostic
/// message `text`.
fn search_done(message_id: u8, rc: u8, text: &[u8]) -> Vec<u8> {
    let result = [vec![0x0a, 0x01, rc], ber(0x04, b""), ber(0x04, text)].concat();
    let message = [vec![0x02, 0x01, message_id], ber(0x65, &result)].concat();
    ber(0x30, &message)
}

/// A directory that accepts one bind and answers the group search with an
/// entry for each of `groups` and then `rc`. Returns the URL to reach it
/// on, and the task, which ends with the limits the search asked for once
/// the client has gone.
async fn directory_with_groups(
    groups: Vec<&'static str>,
    rc: u8,
) -> (String, tokio::task::JoinHandle<Option<(i64, i64)>>) {
    directory_with_groups_and_text(groups, rc, b"").await
}

/// As [`directory_with_groups`], the search's result carrying the
/// diagnostic message `text`.
async fn directory_with_groups_and_text(
    groups: Vec<&'static str>,
    rc: u8,
    text: &'static [u8],
) -> (String, tokio::task::JoinHandle<Option<(i64, i64)>>) {
    let entry = |id: u8, group: &&str| search_entry(id, group);
    directory_with_entries(groups, entry, rc, text).await
}

/// A directory that accepts one bind and answers the group search with what
/// `entry` makes of each group, then `rc` and `text`.
async fn directory_with_entries<G: Send + 'static>(
    groups: Vec<G>,
    entry: impl Fn(u8, &G) -> Vec<u8> + Send + 'static,
    rc: u8,
    text: &'static [u8],
) -> (String, tokio::task::JoinHandle<Option<(i64, i64)>>) {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ldap://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.ok()?;
        let bind = read_message(&mut socket).await?;
        let id = ber_message_id(&bind).unwrap_or(1);
        socket.write_all(&bind_response(id, 0)).await.ok()?;
        let search = read_message(&mut socket).await?;
        let id = ber_message_id(&search).unwrap_or(2);
        let mut answer: Vec<u8> = groups.iter().flat_map(|g| entry(id, g)).collect();
        answer.extend(search_done(id, rc, text));
        socket.write_all(&answer).await.ok()?;
        // The unbind, or the close of a client that gave up.
        let _ = read_message(&mut socket).await;
        search_limits(&search)
    });
    (url, task)
}

/// The directory is asked to stop at the size limit, 1000 unless set, and
/// at a time limit of the connection timeout in whole seconds, rounded up:
/// a search with neither asks for every entry the directory holds and for
/// as long as it takes.
#[tokio::test]
async fn the_group_search_asks_the_directory_for_a_size_and_a_time_limit() {
    let (url, directory) = directory_with_groups(vec!["engineers", "admins"], 0).await;
    let provider = LdapProviderConfig::new(url, "uid={user},dc=example")
        .with_timeout(Duration::from_millis(2500))
        .with_group_search(group_search());

    let bound = provider
        .verify_bind("alice", "uid=alice,dc=example", "secret")
        .await
        .expect("the bind and the search pass");
    assert_eq!(bound.groups, ["engineers", "admins"]);
    let limits = directory.await.expect("the directory ran");
    assert_eq!(limits, Some((1000, 3)), "(size limit, time limit)");
}

/// An attribute's name is the same in any case (RFC 4512 section 2.5), and a
/// directory answers with the spelling of its own schema: a search that
/// names `CN` reads the `cn` it is sent.
#[tokio::test]
async fn the_group_attribute_is_read_in_whatever_case_the_directory_spells_it() {
    let (url, directory) = directory_with_groups(vec!["suspended"], 0).await;
    let mut search = group_search();
    search.group_attr = "CN".to_owned();
    let provider = LdapProviderConfig::new(url, "uid={user},dc=example")
        .with_timeout(Duration::from_secs(5))
        .with_group_search(search);

    let bound = provider
        .verify_bind("alice", "uid=alice,dc=example", "secret")
        .await
        .expect("the bind and the search pass");

    assert_eq!(bound.groups, ["suspended"]);
    drop(directory);
}

/// A directory that stops at the size limit answers `sizeLimitExceeded`
/// with the entries it sent. The groups may feed a deny decision, so a
/// partial list refuses the login, and the log names the limit sent.
#[tokio::test]
async fn a_group_search_cut_at_the_size_limit_refuses_the_login_and_logs_the_limit() {
    let (url, directory) = directory_with_groups(vec!["engineers", "admins"], 4).await;
    let provider = LdapProviderConfig::new(url, "uid={user},dc=example")
        .with_timeout(Duration::from_secs(5))
        .with_group_search(group_search());
    let capture = axess_testing::mock_tracing::TracingCapture::install();

    let outcome = provider
        .verify_bind("alice", "uid=alice,dc=example", "secret")
        .await;
    assert!(matches!(outcome, Err(LdapError::Search(_))), "{outcome:?}");
    assert!(
        capture.contains_at_level(tracing::Level::WARN, "size_limit=1000"),
        "{:?}",
        capture.events()
    );
    drop(capture);
    drop(directory);
}

/// A connection whose driver fails (here on bytes that are no LDAP
/// message) logs why at warn, so the next operation's generic failure is
/// not all an operator sees.
#[tokio::test]
async fn a_driver_that_fails_logs_its_error() {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ldap://{}", listener.local_addr().unwrap());
    let directory = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.ok()?;
        let bind = read_message(&mut socket).await?;
        let id = ber_message_id(&bind).unwrap_or(1);
        // The bind's answer, then an OCTET STRING where a message belongs.
        let answer = [bind_response(id, 0), vec![0x04, 0x01, 0x41]].concat();
        socket.write_all(&answer).await.ok()?;
        read_message(&mut socket).await
    });
    let provider = LdapProviderConfig::new(url, "uid={user},dc=example")
        .with_timeout(Duration::from_secs(5))
        .with_group_search(group_search());
    let capture = axess_testing::mock_tracing::TracingCapture::install();

    let outcome = provider
        .verify_bind("alice", "uid=alice,dc=example", "secret")
        .await;
    assert!(outcome.is_err(), "{outcome:?}");
    let logged = capture.events().into_iter().any(|e| {
        e.level == tracing::Level::WARN
            && e.target == "axess::factors::ldap"
            && e.message.contains("decoding error")
    });
    assert!(logged, "{:?}", capture.events());
    drop(capture);
    drop(directory);
}

/// A size limit set on the search is the one the directory is asked for.
#[tokio::test]
async fn the_group_search_asks_for_the_size_limit_it_was_given() {
    let (url, directory) = directory_with_groups(vec!["engineers"], 0).await;
    let search = group_search().with_size_limit(NonZeroU32::new(5).unwrap());
    let provider = LdapProviderConfig::new(url, "uid={user},dc=example")
        .with_timeout(Duration::from_millis(300))
        .with_group_search(search);

    let bound = provider
        .verify_bind("alice", "uid=alice,dc=example", "secret")
        .await
        .expect("the bind and the search pass");
    assert_eq!(bound.groups, ["engineers"]);
    let limits = directory.await.expect("the directory ran");
    assert_eq!(limits, Some((5, 1)), "(size limit, time limit)");
}

/// A user in exactly as many groups as the size limit allows signs in with
/// all of them.
#[tokio::test]
async fn as_many_entries_as_the_size_limit_allows_are_all_returned() {
    let (url, directory) = directory_with_groups(vec!["one", "two"], 0).await;
    let search = group_search().with_size_limit(NonZeroU32::new(2).unwrap());
    let provider = LdapProviderConfig::new(url, "uid={user},dc=example")
        .with_timeout(Duration::from_secs(5))
        .with_group_search(search);

    let bound = provider
        .verify_bind("alice", "uid=alice,dc=example", "secret")
        .await
        .expect("the bind and the search pass");
    assert_eq!(bound.groups, ["one", "two"]);
    drop(directory);
}

/// A directory that ignores the size limit it was sent is still held to
/// it: the entry past the limit refuses the login, and no more are read.
#[tokio::test]
async fn entries_past_the_size_limit_refuse_the_login_whatever_the_directory_does() {
    let (url, directory) = directory_with_groups(vec!["one", "two", "three"], 0).await;
    let search = group_search().with_size_limit(NonZeroU32::new(2).unwrap());
    let provider = LdapProviderConfig::new(url, "uid={user},dc=example")
        .with_timeout(Duration::from_secs(5))
        .with_group_search(search);
    let capture = axess_testing::mock_tracing::TracingCapture::install();

    let outcome = provider
        .verify_bind("alice", "uid=alice,dc=example", "secret")
        .await;
    assert!(matches!(outcome, Err(LdapError::Search(_))), "{outcome:?}");
    assert!(
        capture.contains_at_level(tracing::Level::WARN, "size_limit=2"),
        "{:?}",
        capture.events()
    );
    drop(capture);
    drop(directory);
}

/// A directory that stops the search at its time limit answers
/// `timeLimitExceeded` with what it found so far, which refuses the login
/// as a cut at the size limit does.
#[tokio::test]
async fn a_group_search_stopped_at_the_time_limit_refuses_the_login_and_logs_the_limit() {
    let (url, directory) = directory_with_groups(vec!["engineers"], 3).await;
    let provider = LdapProviderConfig::new(url, "uid={user},dc=example")
        .with_timeout(Duration::from_secs(4))
        .with_group_search(group_search());
    let capture = axess_testing::mock_tracing::TracingCapture::install();

    let outcome = provider
        .verify_bind("alice", "uid=alice,dc=example", "secret")
        .await;
    assert!(matches!(outcome, Err(LdapError::Search(_))), "{outcome:?}");
    assert!(
        capture.contains_at_level(tracing::Level::WARN, "time_limit_seconds=4"),
        "{:?}",
        capture.events()
    );
    drop(capture);
    drop(directory);
}

/// A directory answers `sizeLimitExceeded` at a limit of its own when that
/// is lower than the one it was sent, and the client cannot tell which was
/// met: the refusal carries the directory's text and does not say that the
/// limit sent was the one met.
#[tokio::test]
async fn a_size_limit_answer_keeps_the_directorys_text_and_does_not_blame_the_limit_sent() {
    let (url, directory) =
        directory_with_groups_and_text(vec!["engineers"], 4, b"administrative limit exceeded")
            .await;
    let provider = LdapProviderConfig::new(url, "uid={user},dc=example")
        .with_timeout(Duration::from_secs(5))
        .with_group_search(group_search());
    let capture = axess_testing::mock_tracing::TracingCapture::install();

    let outcome = provider
        .verify_bind("alice", "uid=alice,dc=example", "secret")
        .await;
    let Err(LdapError::Search(message)) = &outcome else {
        panic!("{outcome:?}");
    };
    assert!(
        message.contains("administrative limit exceeded"),
        "{message}"
    );
    assert!(message.contains("or a lower one of its own"), "{message}");
    let warned = capture.events().into_iter().any(|e| {
        e.level == tracing::Level::WARN
            && e.message.contains("size_limit=1000")
            && e.message.contains("administrative limit exceeded")
            && e.message.contains("or a lower one of its own")
    });
    assert!(warned, "{:?}", capture.events());
    drop(capture);
    drop(directory);
}

/// A `timeLimitExceeded` answer comes from a time limit of the directory's
/// own, the client's step timeout ending before the one it sent: the
/// refusal carries the directory's text and does not say that the limit
/// sent was the one met.
#[tokio::test]
async fn a_time_limit_answer_keeps_the_directorys_text_and_does_not_blame_the_limit_sent() {
    let (url, directory) =
        directory_with_groups_and_text(vec!["engineers"], 3, b"time limit exceeded").await;
    let provider = LdapProviderConfig::new(url, "uid={user},dc=example")
        .with_timeout(Duration::from_secs(4))
        .with_group_search(group_search());
    let capture = axess_testing::mock_tracing::TracingCapture::install();

    let outcome = provider
        .verify_bind("alice", "uid=alice,dc=example", "secret")
        .await;
    let Err(LdapError::Search(message)) = &outcome else {
        panic!("{outcome:?}");
    };
    assert!(message.contains("time limit exceeded"), "{message}");
    assert!(message.contains("or a shorter one of its own"), "{message}");
    let warned = capture.events().into_iter().any(|e| {
        e.level == tracing::Level::WARN
            && e.message.contains("time_limit_seconds=4")
            && e.message.contains("time limit exceeded")
            && e.message.contains("or a shorter one of its own")
    });
    assert!(warned, "{:?}", capture.events());
    drop(capture);
    drop(directory);
}

/// The directory's time limit is the connection timeout in whole seconds,
/// rounded up, never zero (which would ask for no limit) and never past
/// the protocol's largest.
#[test]
fn the_server_time_limit_rounds_the_timeout_up_to_a_whole_second() {
    for (timeout, seconds) in [
        (Duration::ZERO, 1),
        (Duration::from_millis(1), 1),
        (Duration::from_secs(1), 1),
        (Duration::from_millis(2500), 3),
        (Duration::from_secs(5), 5),
        (Duration::from_secs(u64::from(u32::MAX)), 2_147_483_647),
        (Duration::MAX, 2_147_483_647),
    ] {
        assert_eq!(
            group_search::server_time_limit(timeout),
            seconds,
            "{timeout:?}"
        );
    }
}

/// `new` sets the default size limit, which the struct names.
#[test]
fn a_new_group_search_has_the_default_size_limit() {
    let search = LdapGroupSearch::new("ou=groups,dc=example", "(member={dn})", "cn");
    assert_eq!(search.size_limit, LdapGroupSearch::DEFAULT_SIZE_LIMIT);
    assert_eq!(LdapGroupSearch::DEFAULT_SIZE_LIMIT.get(), 1000);
}

/// Whether two spellings name one attribute, by RFC 4512 section 2.5: an
/// attribute's short name is case-insensitive. The first is the setting, the
/// second what a directory answers with, which is often the spelling of its
/// schema and not the one it was asked with.
const SPELLINGS: [(&str, &str, bool); 7] = [
    ("cn", "cn", true),
    ("cn", "CN", true),
    ("CN", "cn", true),
    ("samaccountname", "sAMAccountName", true),
    ("sAMAccountName", "samaccountname", true),
    ("cn", "sn", false),
    ("cn", "cnx", false),
];

/// The groups may feed a deny decision, so a group read under another
/// spelling must not go missing.
#[tokio::test]
async fn a_group_is_read_however_its_attribute_is_spelt() {
    let mut wrong = Vec::new();
    for (setting, answered, same) in SPELLINGS {
        let entry = move |id, group: &&str| search_entry_with(id, answered, group);
        let (url, directory) = directory_with_entries(vec!["blocked"], entry, 0, b"").await;
        let search = LdapGroupSearch::new("ou=groups,dc=example", "(member={dn})", setting);
        let bound = LdapProviderConfig::new(url, "uid={user},dc=example")
            .with_group_search(search)
            .verify_bind("alice", "uid=alice,dc=example", "secret")
            .await
            .expect("the bind and the search pass");
        directory.await.expect("the directory ran");
        if (bound.groups == ["blocked"]) != same {
            wrong.push((setting, answered, bound.groups));
        }
    }
    assert!(wrong.is_empty(), "RFC 4512 says otherwise: {wrong:?}");
}
