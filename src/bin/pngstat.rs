//! Counts the pixels and colours of a PNG image.
//!
//! Usage: pngstat <file.png>
//!
//! Prints the total number of pixels, how many are not black (count and
//! percentage) and how many distinct RGB colours the image contains.

use std::collections::HashSet;
use std::env;
use std::fs::File;
use std::process::ExitCode;

use png::{ColorType, Decoder, Transformations};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() != 1 {
        eprintln!("usage: pngstat <file.png>");
        return ExitCode::from(2);
    }
    match run(&args[0]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("pngstat: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(path: &str) -> Result<(), String> {
    let file = File::open(path).map_err(|error| format!("cannot read {path}: {error}"))?;
    let mut decoder = Decoder::new(file);
    decoder.set_transformations(Transformations::EXPAND | Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|error| format!("cannot read PNG header: {error}"))?;
    let mut buffer = vec![0; reader.output_buffer_size()];
    let info = reader
        .next_frame(&mut buffer)
        .map_err(|error| format!("cannot decode PNG: {error}"))?;
    let pixels = &buffer[..info.buffer_size()];
    let channels = match info.color_type {
        ColorType::Rgb => 3,
        ColorType::Rgba => 4,
        ColorType::Grayscale => 1,
        ColorType::GrayscaleAlpha => 2,
        ColorType::Indexed => return Err("indexed PNG was not expanded".into()),
    };
    let total = (info.width as usize) * (info.height as usize);
    if pixels.len() < total * channels {
        return Err("PNG data is truncated".into());
    }
    let mut non_black = 0usize;
    let mut colors = HashSet::new();
    for pixel in pixels.chunks_exact(channels).take(total) {
        let rgb = match channels {
            1 | 2 => [pixel[0]; 3],
            _ => [pixel[0], pixel[1], pixel[2]],
        };
        if rgb != [0, 0, 0] {
            non_black += 1;
        }
        colors.insert(rgb);
    }
    let percent = if total == 0 {
        0.0
    } else {
        non_black as f64 * 100.0 / total as f64
    };
    println!("pixels: {total}");
    println!("non-black: {non_black} ({percent:.2}%)");
    println!("colours: {}", colors.len());
    Ok(())
}
