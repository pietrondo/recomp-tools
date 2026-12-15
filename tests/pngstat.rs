mod common;

use common::{run, temp_file};
use png::{BitDepth, ColorType, Encoder};
use std::fs::File;
use std::io::BufWriter;

#[test]
fn counts_pixels_non_black_and_colours() {
    let path = temp_file("pngstat.png", &[]);
    let file = File::create(&path).unwrap();
    let mut encoder = Encoder::new(BufWriter::new(file), 2, 2);
    encoder.set_color(ColorType::Rgb);
    encoder.set_depth(BitDepth::Eight);
    let mut writer = encoder.write_header().unwrap();
    writer
        .write_image_data(&[0, 0, 0, 0, 0, 0, 255, 0, 0, 255, 255, 255])
        .unwrap();
    writer.finish().unwrap();
    let output = run(env!("CARGO_BIN_EXE_pngstat"), &[&path]);
    let _ = std::fs::remove_file(&path);
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        text,
        "pixels: 4\nnon-black: 2 (50.00%)\ncolours: 3\n"
    );
}
