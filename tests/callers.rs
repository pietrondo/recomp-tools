mod common;

use common::{pe32, run, temp_file, Section, CODE};

#[test]
fn finds_calls_and_jumps_to_an_address() {
    let mut code = Vec::new();
    // 0x10001000: call 0x10001020
    code.extend_from_slice(&[0xe8, 0x1b, 0x00, 0x00, 0x00]);
    // 0x10001005: jmp 0x10001020
    code.extend_from_slice(&[0xe9, 0x16, 0x00, 0x00, 0x00]);
    // 0x1000100a: call 0x10001000
    code.extend_from_slice(&[0xe8, 0xf1, 0xff, 0xff, 0xff]);
    let image = pe32(&[Section {
        name: ".text",
        virtual_address: 0x1000,
        data: code,
        characteristics: CODE,
    }]);
    let path = temp_file("callers.exe", &image);
    let output = run(env!("CARGO_BIN_EXE_callers"), &[&path, "0x10001020"]);
    let _ = std::fs::remove_file(&path);
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(text, "call 0x10001000\njmp 0x10001005\n");
}
