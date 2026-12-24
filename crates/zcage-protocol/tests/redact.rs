//! SEC-AUD-006: which arguments are withheld, and which stay. Every secret here
//! is made up, and is put together when the test runs, so that no file holds a
//! text in the shape of a token.

use std::time::Duration;
use zcage_protocol::message::audit::{self, Argument, Event, Launched, Redacted, Said};
use zcage_protocol::message::{ARGUMENTS_MAX, Command, Label};

/// Which of `arguments`, after the program, are withheld.
fn withheld(arguments: &[&str]) -> Vec<usize> {
    let mut all = vec!["/probe".to_owned()];
    all.extend(arguments.iter().map(|a| (*a).to_owned()));
    let command = Command::new(all).unwrap();
    let redacted = Redacted::of(&command);
    assert_eq!(redacted.arguments().len(), arguments.len() + 1);
    let mut places = Vec::new();
    for (place, (kept, asked)) in redacted
        .arguments()
        .iter()
        .zip(command.arguments())
        .enumerate()
    {
        match kept {
            Argument::Given(text) => assert_eq!(text, asked),
            Argument::Withheld => places.push(place - 1),
        }
    }
    places
}

fn letters(count: usize) -> String {
    "a1B2".chars().cycle().take(count).collect()
}

#[test]
fn a_token_of_a_known_shape_is_withheld() {
    let token = |prefix: &str, count: usize| format!("{prefix}{}", letters(count));
    let capitals = "Q7".repeat(8);
    let part = letters(12);
    let shapes = [
        token("ghp_", 36),
        token("gho_", 20),
        token("ghu_", 20),
        token("ghs_", 20),
        token("ghr_", 20),
        token("github_pat_", 22),
        token("sk-", 20),
        token("xoxa-", 10),
        token("xoxb-", 10),
        token("xoxp-", 10),
        format!("AKIA{capitals}"),
        format!("ASIA{capitals}"),
        format!("eyJ{part}.{part}.{part}"),
        format!("Bearer {}", letters(8)),
        format!("bearer {}", letters(30)),
        format!("-----BEGIN OPENSSH {} KEY-----\nabc", "PRIVATE"),
    ];
    for shape in &shapes {
        // Alone, inside a script, and after punctuation.
        for argument in [
            shape.clone(),
            format!("deploy {shape} now"),
            format!("X={shape}"),
        ] {
            assert_eq!(withheld(&[&argument]), [0], "{argument}");
        }
    }
}

#[test]
fn a_secret_s_name_withholds_its_value() {
    for argument in [
        "password=x",
        "PGPASSWORD=x",
        "--db-passwd=x",
        "CLIENT_SECRET=x",
        "MY_SECRET_KEY=x",
        "GITHUB_TOKEN=x",
        "max_token=100",
        "--api-key=x",
        "AWS_SECRET_ACCESS_KEY=x",
        "private_key: x",
        "db_credential=x",
        "Credentials:x",
        "\"password\": \"x\"",
        "Authorization: Basic abc",
        "export API_KEY=abc; run",
        "curl --token abc https://host",
        "tool --password hunter2",
    ] {
        assert_eq!(withheld(&[argument]), [0], "{argument}");
    }
}

#[test]
fn the_value_after_a_secret_option_is_withheld() {
    for option in [
        "--token",
        "--password",
        "--api-key",
        "--client-secret",
        "--Access_Key",
        "-token",
        "--authorization",
    ] {
        assert_eq!(withheld(&[option, "made-up", "after"]), [1], "{option}");
    }
    // Two of them in a row: the second is the first one's value.
    assert_eq!(withheld(&["--token", "--password", "x"]), [1, 2]);
    // An option that has its value says nothing about the next argument.
    assert_eq!(withheld(&["--token=x", "after"]), [0]);
    // Even if that value ends as a secret's name does.
    assert_eq!(withheld(&["--from=password", "after"]), [0_usize; 0]);
    // With nothing after it, there is nothing to withhold.
    assert_eq!(withheld(&["--token"]), [0_usize; 0]);
}

#[test]
fn a_url_with_a_credential_is_withheld() {
    for url in [
        "https://made-up@host/repository",
        "http://made-up@host",
        "git+https://made-up@host/repository",
        "HTTPS://made-up:@host",
        "postgres://user:made-up@host/database",
        "fetch ssh://user:made-up@host now",
    ] {
        assert_eq!(withheld(&[url]), [0], "{url}");
    }
}

#[test]
fn ordinary_arguments_stay() {
    let short = |prefix: &str, count: usize| format!("{prefix}{}", letters(count));
    let ordinary = [
        "task-runner-for-the-whole-project-tree",
        "disk-usage-report-of-every-mounted-disk",
        "--token-file",
        "/home/user/.config/token",
        "--max-tokens",
        "100",
        "--password-stdin",
        "--secret-name",
        "tokens=5",
        "token=",
        "Token::new",
        "std::token::Token",
        "secret",
        "password",
        "ssh://git@host/repository",
        "git@host:org/repository.git",
        "https://host/path@version",
        "https://host:8080/",
        "user@example.org",
        "Bearer of news",
        "AKIAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "eyJ.short.parts",
        "-----BEGIN CERTIFICATE-----",
        "ghp_",
        "rg",
        "",
    ];
    for argument in ordinary {
        assert_eq!(withheld(&[argument]), [0_usize; 0], "{argument}");
    }
    // A web token with one part too short.
    let part = letters(12);
    for argument in [
        format!("eyJab.{part}.{part}"),
        format!("eyJ{part}.ab.{part}"),
        format!("eyJ{part}.{part}.ab"),
    ] {
        assert_eq!(withheld(&[&argument]), [0_usize; 0], "{argument}");
    }
    // Too short for a token.
    for argument in [short("sk-", 19), short("ghp_", 19), short("xoxb-", 9)] {
        assert_eq!(withheld(&[&argument]), [0_usize; 0], "{argument}");
    }
}

#[test]
fn the_program_is_looked_at_too() {
    let path = format!("/opt/sk-{}", letters(24));
    let command = Command::new(vec![path, "x".to_owned()]).unwrap();
    let redacted = Redacted::of(&command);
    assert_eq!(
        redacted.arguments(),
        [Argument::Withheld, Argument::Given("x".to_owned())]
    );
}

#[test]
fn a_message_s_command_is_checked_when_it_is_read() {
    let token = format!("sk-{}", letters(24));
    let command = Command::new(vec!["/probe".to_owned(), "kept".to_owned(), token]).unwrap();
    let launch = Launched {
        request_id: 1,
        caller: 1000,
        parent: Some(2),
        workload: 3,
        sandbox: 4,
        gvisor: Label::new("release-fixture").unwrap(),
        policy_revision: [5; 32],
        rules: vec![Label::new("rule-read").unwrap()],
    };
    let said = Said {
        event_id: 6,
        epoch: 7,
        sequence: 8,
        at: Duration::from_secs(9),
        event: Event::Intent {
            launch,
            profile: Label::new("explorer").unwrap(),
            decisions: vec![10],
            command: Redacted::of(&command),
            limits: zcage_protocol::message::Limits {
                cpu_thousandths: 1_000,
                memory_bytes: 1 << 28,
                processes: 64,
                scratch_bytes: 1 << 26,
                wall_ms: 60_000,
                input_bytes: 1 << 20,
                input_entries: 100,
            },
        },
    };
    let bytes = audit::encode(&said).unwrap();
    let read = |bytes: &[u8]| audit::read(&mut &bytes[..]);
    assert_eq!(read(&bytes).unwrap(), said);

    let at = |text: &[u8]| bytes.windows(text.len()).position(|w| w == text).unwrap();
    let with = |place: usize, byte: u8| {
        let mut changed = bytes.clone();
        changed[place] = byte;
        changed
    };
    // A program that is no full path, and a NUL in an argument.
    assert!(read(&with(at(b"/probe"), b'x')).is_err());
    assert!(read(&with(at(b"kept"), 0)).is_err());
    // The last argument of the command is withheld: one byte that says so. No
    // other byte means anything. The limits follow it, and end the message.
    let marker = bytes.len() - LIMITS - 1;
    assert_eq!(bytes[marker], 1);
    assert!(read(&with(marker, 2)).is_err());
}

/// The bytes of the limits in a message.
const LIMITS: usize = 4 + 8 + 4 + 8 + 4 + 8 + 4;

#[test]
fn a_long_argument_takes_little_time() {
    // Many places where each rule could begin, in one argument as long as a
    // message can hold.
    for piece in [
        "sk-",
        "eyJ-",
        "://",
        "=",
        ":\"",
        "-----BEGIN ",
        "a.",
        "--token ",
    ] {
        let argument = piece.repeat(60_000 / piece.len());
        let started = std::time::Instant::now();
        withheld(&[&argument]);
        let took = started.elapsed();
        assert!(took.as_secs() < 5, "{piece}: {took:?}");
    }
    let many = vec!["--token"; ARGUMENTS_MAX - 1];
    assert_eq!(withheld(&many).len(), ARGUMENTS_MAX - 2);
}
