mod common;

use common::{pe32, put_u32, run, temp_file, Section, CODE, DATA};

#[test]
fn lists_slots_and_finds_the_rtti_name() {
    let mut rdata = vec![0u8; 0x50];
    // Complete object locator at 0x10002000: the type descriptor is at +12.
    put_u32(&mut rdata, 0x0c, 0x10002020);
    // Type descriptor at 0x10002020: the name starts eight bytes in.
    rdata[0x28..0x28 + 13].copy_from_slice(b".?AVWidget@@\0");
    // Pointer to the locator just before the table at 0x10002044.
    put_u32(&mut rdata, 0x40, 0x10002000);
    // Two slots, then a zero that ends the table.
    put_u32(&mut rdata, 0x44, 0x10001000);
    put_u32(&mut rdata, 0x48, 0x10001004);
    let image = pe32(&[
        Section {
            name: ".text",
            virtual_address: 0x1000,
            data: vec![0u8; 16],
            characteristics: CODE,
        },
        Section {
            name: ".rdata",
            virtual_address: 0x2000,
            data: rdata,
            characteristics: DATA,
        },
    ]);
    let path = temp_file("vtable.exe", &image);
    // Start from the second slot: the tool walks back to the first.
    let output = run(env!("CARGO_BIN_EXE_vtable"), &[&path, "0x10002048"]);
    let _ = std::fs::remove_file(&path);
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "vtable 0x10002044  .?AVWidget@@");
    assert!(lines[1].contains("slot 0") && lines[1].ends_with("0x10001000"));
    assert!(lines[2].contains("slot 1") && lines[2].ends_with("0x10001004"));
    assert_eq!(lines.len(), 3);
}
