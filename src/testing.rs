use crate::callback::SaslCallback;
use crate::client::SaslClient;
use crate::server::{SaslServer, SaslServerConnParams, SaslSetFlags};
use crate::traits::SaslConn;
use crate::{SaslLogLevel, SaslOutcome, SaslStatus};

fn log(context: &String, level: SaslLogLevel, message: &str) -> SaslStatus {
    eprintln!("[SASL LOG {level}] [{context}] {message}");
    SaslStatus::Ok
}

fn user(_context: &String) -> Result<Option<String>, SaslStatus> {
    Ok(Some("test".to_string()))
}

fn pass(_context: &String) -> Result<Option<String>, SaslStatus> {
    Ok(Some("pass".to_string()))
}

#[test]
fn complete_test() {
    let callbacks = vec![
        SaslCallback::Log(Some(log)),
        SaslCallback::User(Some(user)),
        SaslCallback::AuthName(Some(user)),
        SaslCallback::Pass(Some(pass)),
    ];
    let server_context = String::from("server context");
    let client_context = String::from("client context");

    let server = SaslServer::new(callbacks.clone(), server_context.clone(), "test")
        .expect("Couldn't create server");

    let client =
        SaslClient::new(callbacks.clone(), client_context.clone()).expect("Couldn't create client");

    let s_conn = server
        .new_conn(
            "test",
            SaslServerConnParams {
                realm: Some(String::from("test")),
                ..Default::default()
            },
            server_context.clone(),
            callbacks.clone(),
        )
        .expect("Couldn't create server connection");

    assert!(
        s_conn
            .set_pass("test", Some("pass"), None, SaslSetFlags::empty())
            .is_ok()
    );

    let mut c_conn = client
        .new_conn(
            "test",
            Default::default(),
            Some(callbacks.clone()),
            client_context,
        )
        .expect("Couldn't create client connection");

    let (mech, _) = s_conn
        .list_mechs(None, "", " ", "")
        .expect("Couldn't get mech");

    let start = match c_conn.start(&mech) {
        SaslOutcome::Ok(Some((d, m))) => s_conn.start(&m.unwrap(), Some(&d)),
        SaslOutcome::Continue((d, m)) => s_conn.start(&m.unwrap(), Some(&d)),
        o => panic!("Unexpected outcome: {:?}", o),
    };

    let mut c_data = match start {
        SaslOutcome::Continue(d) => d,
        SaslOutcome::Ok(Some(d)) => d,
        SaslOutcome::Ok(None) => return,
        o => panic!("Unexpected outcome: {:?}", o),
    };
    let mut s_data;
    loop {
        s_data = match c_conn.step(&c_data) {
            SaslOutcome::Continue(d) => d,
            SaslOutcome::Ok(Some(d)) => d,
            SaslOutcome::Ok(None) => break,
            o => panic!("Unexpected outcome: {:?}", o),
        };
        c_data = match s_conn.step(&s_data) {
            SaslOutcome::Continue(d) => d,
            SaslOutcome::Ok(Some(d)) => d,
            SaslOutcome::Ok(None) => break,
            o => panic!("Unexpected outcome: {:?}", o),
        };
    }
}
