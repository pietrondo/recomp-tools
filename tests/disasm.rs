mod common;

use common::{pe32, run, temp_file, Section, CODE};

#[test]
fn disassembles_a_range_from_a_pe_file() {
    let image = pe32(&[Section {
        name: ".text",
        virtual_address: 0x1000,
        data: vec![
            0x55, // push ebp
            0x8b, 0xec, // mov ebp, esp
            0x83, 0xec, 0x08, // sub esp, 0x8
            0x06, // not decoded
            0xc3, // ret
        ],
        characteristics: CODE,
    }]);
    let path = temp_file("disasm.exe", &image);
    let output = run(env!("CARGO_BIN_EXE_disasm"), &[&path, "10001000", "5"]);
    let _ = std::fs::remove_file(&path);
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 5);
    assert!(lines[0].contains("55") && lines[0].ends_with("push ebp"));
    assert!(lines[1].ends_with("mov ebp, esp"));
    assert!(lines[2].ends_with("sub esp, 0x8"));
    assert!(lines[3].ends_with("db 0x06"));
    assert!(lines[4].ends_with("ret"));
}
