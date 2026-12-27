// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.
// Integration tests for Alcyon CLI options and HAProxy 3.5 command-line compatibility.

use std::fs;
use std::process::Command;
use tempfile::tempdir;

const ALCYON_BIN: &str = env!("CARGO_BIN_EXE_alcyon");

const VALID_CONFIG: &str = r"
global
    maxconn 1000

defaults
    mode http
    timeout client 10s
    timeout server 10s
    timeout connect 10s

listen test_proxy
    bind 127.0.0.1:58080
    server s1 127.0.0.1:58081
";

const INVALID_CONFIG: &str = r"
listen broken_proxy
    invalid_syntax_directive_unknown_token
";

#[test]
fn test_version_flags() {
    // -v short version
    let out_v = Command::new(ALCYON_BIN)
        .arg("-v")
        .output()
        .expect("Failed to execute alcyon -v");
    assert!(out_v.status.success(), "-v should exit with code 0");
    let stdout_v = String::from_utf8_lossy(&out_v.stdout);
    assert!(
        stdout_v.contains("Alcyon version"),
        "stdout should contain 'Alcyon version'"
    );
    assert!(
        stdout_v.contains("HAProxy 3.5 Compatibility Layer"),
        "stdout should mention HAProxy 3.5 compatibility"
    );

    // -vv extended version and build features
    let out_vv = Command::new(ALCYON_BIN)
        .arg("-vv")
        .output()
        .expect("Failed to execute alcyon -vv");
    assert!(out_vv.status.success(), "-vv should exit with code 0");
    let stdout_vv = String::from_utf8_lossy(&out_vv.stdout);
    assert!(
        stdout_vv.contains("Build options"),
        "-vv should display build options"
    );
    assert!(
        stdout_vv.contains("Feature list"),
        "-vv should display feature list"
    );
    // The system and the poller are this build's.
    let (system, has, poller) = match std::env::consts::OS {
        "linux" => ("Linux", "+EPOLL", "epoll"),
        "macos" => ("macOS", "+KQUEUE", "kqueue"),
        "freebsd" => ("FreeBSD", "+KQUEUE", "kqueue"),
        "openbsd" => ("OpenBSD", "+KQUEUE", "kqueue"),
        os => panic!("what -vv says on {os}"),
    };
    let running = format!("Running on: {system} {}\n", std::env::consts::ARCH);
    assert!(stdout_vv.contains(&running) && stdout_v.contains(&running), "{stdout_vv}");
    assert!(stdout_vv.contains(has) && stdout_vv.contains(&format!("will use {poller}.")), "{stdout_vv}");
    assert!(
        stdout_vv.contains("Available polling systems"),
        "-vv should display available polling systems"
    );
    // The text names the two crates with unsafe code and does not claim there is none.
    assert!(
        stdout_vv.contains("except in alcyon-alloc")
            && stdout_vv.contains("alcyon-mmsg")
            && !stdout_vv.contains("100%"),
        "{stdout_vv}"
    );
}

#[test]
fn test_help_flag() {
    // -h help
    let out_h = Command::new(ALCYON_BIN)
        .arg("-h")
        .output()
        .expect("Failed to execute alcyon -h");
    assert!(out_h.status.success(), "-h should exit with code 0");
    let stdout_h = String::from_utf8_lossy(&out_h.stdout);
    assert!(
        stdout_h.contains("Usage :"),
        "-h should display usage information"
    );
    assert!(
        stdout_h.contains("-f <cfgfile|cfgdir>"),
        "-h should list -f option"
    );
    assert!(
        stdout_h.contains("-c check mode"),
        "-h should list -c option"
    );

    // --help long flag
    let out_help = Command::new(ALCYON_BIN)
        .arg("--help")
        .output()
        .expect("Failed to execute alcyon --help");
    assert!(out_help.status.success(), "--help should exit with code 0");
    let stdout_help = String::from_utf8_lossy(&out_help.stdout);
    assert!(
        stdout_help.contains("Usage :"),
        "--help should display usage information"
    );
}

#[test]
fn test_check_mode_valid_and_invalid() {
    let dir = tempdir().expect("create tempdir");
    let valid_path = dir.path().join("valid.cfg");
    fs::write(&valid_path, VALID_CONFIG).expect("write valid config");

    let invalid_path = dir.path().join("invalid.cfg");
    fs::write(&invalid_path, INVALID_CONFIG).expect("write invalid config");

    // Valid configuration check
    let out_valid = Command::new(ALCYON_BIN)
        .arg("-c")
        .arg("-f")
        .arg(&valid_path)
        .output()
        .expect("Failed to run check on valid config");
    assert!(
        out_valid.status.success(),
        "-c on valid config must exit 0"
    );
    let stdout_valid = String::from_utf8_lossy(&out_valid.stdout);
    assert!(
        stdout_valid.contains("Configuration file is valid."),
        "stdout should confirm valid config"
    );

    // Valid check in quiet mode (-q)
    let out_quiet = Command::new(ALCYON_BIN)
        .arg("-c")
        .arg("-q")
        .arg("-f")
        .arg(&valid_path)
        .output()
        .expect("Failed to run check with -q");
    assert!(out_quiet.status.success(), "-c -q must exit 0");
    assert!(
        out_quiet.stdout.is_empty(),
        "Quiet mode must produce no stdout on success"
    );

    // Invalid configuration check
    let out_invalid = Command::new(ALCYON_BIN)
        .arg("-c")
        .arg("-f")
        .arg(&invalid_path)
        .output()
        .expect("Failed to run check on invalid config");
    assert!(
        !out_invalid.status.success(),
        "-c on invalid config must exit with non-zero status"
    );
    assert_eq!(
        out_invalid.status.code(),
        Some(1),
        "Invalid configuration must exit with code 1"
    );
}

#[test]
fn test_multiple_config_files() {
    let dir = tempdir().expect("create tempdir");
    let part1_path = dir.path().join("01_global.cfg");
    let part1_content = r"
global
    maxconn 3000

defaults
    mode http
    timeout client 10s
    timeout server 10s
    timeout connect 10s
";
    fs::write(&part1_path, part1_content).expect("write part 1");

    let part2_path = dir.path().join("02_listen.cfg");
    let part2_content = r"
listen multi_f_proxy
    bind 127.0.0.1:58082
    server s1 127.0.0.1:58083
";
    fs::write(&part2_path, part2_content).expect("write part 2");

    // Run with two -f flags
    let out = Command::new(ALCYON_BIN)
        .arg("-c")
        .arg("-f")
        .arg(&part1_path)
        .arg("-f")
        .arg(&part2_path)
        .output()
        .expect("Failed to run multiple -f check");
    assert!(
        out.status.success(),
        "Multiple -f flags should parse cleanly"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Configuration file is valid."));

    // Run with trailing '--' file list
    let out_trailing = Command::new(ALCYON_BIN)
        .arg("-c")
        .arg("--")
        .arg(&part1_path)
        .arg(&part2_path)
        .output()
        .expect("Failed to run trailing -- check");
    assert!(
        out_trailing.status.success(),
        "Trailing '--' config list should parse cleanly"
    );
}

#[test]
fn test_directory_config_expansion() {
    let dir = tempdir().expect("create tempdir");
    let conf_d = dir.path().join("conf.d");
    fs::create_dir(&conf_d).expect("create conf.d");

    // 1. Global & defaults section
    fs::write(
        conf_d.join("00-global.cfg"),
        r"
global
    maxconn 4000

defaults
    mode http
    timeout client 10s
    timeout server 10s
    timeout connect 10s
",
    )
    .expect("write 00-global.cfg");

    // 2. Listen section
    fs::write(
        conf_d.join("10-frontend.cfg"),
        r"
listen dir_expanded_proxy
    bind 127.0.0.1:58084
    server s1 127.0.0.1:58085
",
    )
    .expect("write 10-frontend.cfg");

    // 3. Hidden file (must be ignored, containing syntax that would error)
    fs::write(conf_d.join(".hidden.cfg"), "INVALID SYNTAX THAT WOULD CRASH")
        .expect("write .hidden.cfg");

    // 4. Non-.cfg file (must be ignored)
    fs::write(conf_d.join("readme.txt"), "This is a documentation file")
        .expect("write readme.txt");

    // Execute check pointing -f to directory
    let out = Command::new(ALCYON_BIN)
        .arg("-c")
        .arg("-V")
        .arg("-f")
        .arg(&conf_d)
        .output()
        .expect("Failed to run directory config check");
    assert!(
        out.status.success(),
        "Directory expansion should load valid .cfg files in lexical order"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Total configuration files loaded: 2"),
        "Should load exactly 2 valid .cfg files, skipping hidden and non-.cfg files"
    );
}

#[test]
fn test_maxconn_parameter_override() {
    let dir = tempdir().expect("create tempdir");
    let cfg_path = dir.path().join("test.cfg");
    fs::write(&cfg_path, VALID_CONFIG).expect("write test.cfg");

    // Run check with -n 8888 in verbose mode (-V)
    let out = Command::new(ALCYON_BIN)
        .arg("-c")
        .arg("-V")
        .arg("-n")
        .arg("8888")
        .arg("-f")
        .arg(&cfg_path)
        .output()
        .expect("Failed to run alcyon with -n override");
    assert!(out.status.success(), "-n override check should succeed");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Global maxconn override: 8888"),
        "Verbose output should confirm global maxconn override of 8888"
    );

    // Invalid -n argument
    let out_bad = Command::new(ALCYON_BIN)
        .arg("-c")
        .arg("-n")
        .arg("invalid_not_a_number")
        .arg("-f")
        .arg(&cfg_path)
        .output()
        .expect("Failed to run alcyon with invalid -n");
    assert_eq!(
        out_bad.status.code(),
        Some(1),
        "Invalid integer for -n must exit with code 1"
    );
}

#[test]
fn test_working_directory_change() {
    let dir = tempdir().expect("create tempdir");
    let sub_dir = dir.path().join("subdir");
    fs::create_dir(&sub_dir).expect("create subdir");

    let rel_cfg = sub_dir.join("relative.cfg");
    fs::write(&rel_cfg, VALID_CONFIG).expect("write relative.cfg");

    // -C sub_dir allows referencing "relative.cfg" relatively
    let out = Command::new(ALCYON_BIN)
        .arg("-C")
        .arg(&sub_dir)
        .arg("-f")
        .arg("relative.cfg")
        .arg("-c")
        .output()
        .expect("Failed to run alcyon with -C");
    assert!(
        out.status.success(),
        "-C should change working directory before loading relative configs"
    );
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "-dL lists the libraries from /proc/self/maps; HAProxy has no -dL on a BSD")]
fn test_diagnostic_flags() {
    let dir = tempdir().expect("create tempdir");
    let cfg_path = dir.path().join("test.cfg");
    fs::write(&cfg_path, VALID_CONFIG).expect("write test.cfg");

    let out = Command::new(ALCYON_BIN)
        .arg("-c")
        .arg("-dr")
        .arg("-de")
        .arg("-dp")
        .arg("-dL")
        .arg("-f")
        .arg(&cfg_path)
        .output()
        .expect("Failed to run diagnostic flags");
    assert!(out.status.success(), "Diagnostic flags should exit cleanly");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[DIAG] Flag -dr"),
        "stderr should log -dr flag"
    );
    assert!(
        stderr.contains("[DIAG] Flag -de"),
        "stderr should log -de flag"
    );
    assert!(
        stderr.contains("[DIAG] Flag -dp"),
        "stderr should log -dp flag"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(".so"),
        "-dL should list loaded dynamic shared objects"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn test_unsupported_tcp_request_actions_are_refused() {
    // Valid control configuration should succeed
    let valid_cases = [
        "tcp-request content sc-inc-gpc0",
        "tcp-request content sc-inc-gpc0(0)",
        "tcp-request content sc-inc-gpc0(1)",
        "tcp-request content sc-inc-gpc0(2)",
        "tcp-request content sc-inc-gpc1",
        "tcp-request content sc-inc-gpc1(1)",
        "tcp-request content sc-set-gpt0 42",
        "tcp-request content sc-set-gpt0(1) 99",
        "tcp-request session sc-inc-gpc0",
        "tcp-request session sc-inc-gpc0(1)",
        "tcp-request session sc-inc-gpc1",
        "tcp-request session sc-set-gpt0 10",
        "http-request sc-inc-gpc0",
        "http-request sc-inc-gpc0(2)",
        "http-request sc-inc-gpc1",
        "http-request sc-set-gpt0 55",
    ];
    for valid_line in valid_cases {
        let dir = tempdir().expect("create tempdir");
        let cfg_path = dir.path().join("test.cfg");
        let cfg = format!(
            r"
global
    maxconn 100

defaults
    mode http
    timeout client 10s
    timeout server 10s
    timeout connect 10s

frontend fe
    bind 127.0.0.1:58080
    stick-table type ip size 100 store gpc0,gpc1,gpt0
    tcp-request content track-sc0 src
    {valid_line}
"
        );
        fs::write(&cfg_path, &cfg).expect("write test.cfg");
        let out = Command::new(ALCYON_BIN)
            .arg("-f")
            .arg(&cfg_path)
            .arg("-c")
            .output()
            .expect("Failed to execute alcyon -c");
        assert!(
            out.status.success(),
            "alcyon -c should succeed for valid line '{valid_line}', got stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Invalid / unsupported actions must be refused with descriptive messages naming the action
    let refused_cases = [
        ("tcp-request content lua.handler", "lua actions require Lua support"),
        ("tcp-request content use-service s1", "use-service"),
        ("tcp-request session attach-srv s1", "attach-srv"),
        ("tcp-request content sc-inc-gpc0(99)", "invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)"),
        ("tcp-request content sc-inc-gpc0(abc)", "invalid stick table track ID. Expects sc-inc-gpc0(abc)(<Track ID>)"),
        ("tcp-request content sc-inc-gpc0(0", "invalid stick table track ID. Expects sc-inc-gpc0(0(<Track ID>)"),
        ("tcp-request content sc-inc-gpc0foo", "invalid stick table track ID. Expects sc-inc-gpc0foo(<Track ID>)"),
        ("tcp-request session sc-inc-gpc0(99)", "invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)"),
        ("tcp-request session sc-inc-gpc0foo", "invalid stick table track ID. Expects sc-inc-gpc0foo(<Track ID>)"),
        ("http-request sc-inc-gpc0(99)", "invalid stick table track ID. The max allowed ID is 2 (tune.stick-counters)"),
        ("http-request sc-inc-gpc0foo", "invalid stick table track ID. Expects sc-inc-gpc0foo(<Track ID>)"),
    ];

    for (line, expected_msg) in refused_cases {
        let dir = tempdir().expect("create tempdir");
        let cfg_path = dir.path().join("test.cfg");
        let cfg = format!(
            r"
global
    maxconn 100

defaults
    mode tcp
    timeout client 10s
    timeout server 10s
    timeout connect 10s

frontend fe
    bind 127.0.0.1:58080
    stick-table type ip size 100 store gpc0
    tcp-request content track-sc0 src
    {line}
"
        );
        fs::write(&cfg_path, &cfg).expect("write test.cfg");
        let out = Command::new(ALCYON_BIN)
            .arg("-f")
            .arg(&cfg_path)
            .arg("-c")
            .output()
            .expect("Failed to execute alcyon -c");
        assert!(
            !out.status.success(),
            "alcyon -c should fail for refused/invalid action: {line}"
        );
        let err_output = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            err_output.contains(expected_msg),
            "Expected '{expected_msg}' in error output for '{line}', got:\n{err_output}"
        );
    }
}

#[test]
fn test_extended_version_advertises_reachable_h2() {
    let out_vv = Command::new(ALCYON_BIN)
        .arg("-vv")
        .output()
        .expect("Failed to execute alcyon -vv");
    assert!(out_vv.status.success(), "-vv should exit with code 0");
    let stdout_vv = String::from_utf8_lossy(&out_vv.stdout);
    assert!(
        stdout_vv.contains("+H2"),
        "-vv must advertise +H2 now that H2 is connected and reachable from daemon"
    );
    assert!(
        !stdout_vv.contains("-H2"),
        "-vv should not state -H2"
    );
    assert!(
        stdout_vv.contains("mux=H2"),
        "-vv must list H2 in available multiplexers when reachable"
    );
}

/// `git` in this checkout, trimmed; `None` without git (a tarball build).
fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).current_dir(env!("CARGO_MANIFEST_DIR")).output().ok()?;
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (out.status.success() && !s.is_empty()).then_some(s)
}

/// `-v` names the commit the binary was built from and `-vq` the release it descends from
/// (`git describe` of the last `alcyon-*` tag), as HAProxy's `3.5-dev8-885761-29` does: a bug
/// report's `alcyon -v` must say which build it came from.
#[test]
fn the_version_names_the_tag_and_the_commit() {
    let Some(commit) = git(&["rev-parse", "--short=8", "HEAD"]) else { return };
    let run = |arg: &str| String::from_utf8(Command::new(ALCYON_BIN).arg(arg).output().unwrap().stdout).unwrap();
    let v = run("-v");
    assert!(v.contains(&format!("(commit {commit})")), "-v: {v}");
    let vq = run("-vq");
    let vq = vq.trim();
    match git(&["describe", "--tags", "--match", "alcyon-*", "--abbrev=8"]) {
        Some(d) => assert_eq!(vq, format!("{}-{}", env!("CARGO_PKG_VERSION"), d.trim_start_matches("alcyon-")), "-vq"),
        None => assert_eq!(vq, format!("{}-g{commit}", env!("CARGO_PKG_VERSION")), "-vq"),
    }
    assert!(v.starts_with(&format!("Alcyon version {vq} ")), "-v: {v}");
}

/// Without `maxconn` it comes from the hard limit on open files; an unlimited one (macOS as
/// installed, where the kernel refuses more than `kern.maxfilesperproc`) must still start.
#[test]
fn an_unlimited_hard_limit_on_open_files_starts() {
    let dir = tempdir().expect("dir");
    let cfg = dir.path().join("a.cfg");
    let port = crate::common::reserve_port();
    std::fs::write(&cfg, format!("global\n  nbthread 1\ndefaults\n  mode http\n  timeout client 5s\n  timeout server 5s\n  timeout connect 5s\nfrontend f\n  bind 127.0.0.1:{port}\n  http-request return status 200\n")).expect("cfg");
    let log = std::fs::File::create(dir.path().join("err")).expect("err");
    let mut child = crate::common::Alcyon(Command::new(ALCYON_BIN).args(["-db", "-f"]).arg(&cfg).stderr(log).spawn().expect("start"));
    let addr = format!("127.0.0.1:{port}");
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::net::TcpStream::connect(&addr).is_err() {
        let err = std::fs::read_to_string(dir.path().join("err")).unwrap_or_default();
        assert!(child.0.try_wait().expect("wait").is_none(), "{err}");
        assert!(std::time::Instant::now() < until, "{err}");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}
