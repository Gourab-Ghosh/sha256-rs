use sha256sum::sha256_reader_hex;
use std::{env, fs::File, io, process::ExitCode};

fn main() -> ExitCode {
    let files: Vec<_> = env::args().skip(1).collect();

    if files.is_empty() {
        let stdin = io::stdin();
        let input = stdin.lock();
        let hash = match sha256_reader_hex(input) {
            Ok(hash) => hash,
            Err(error) => {
                eprintln!("sha256sum: failed to read from stdin: {error}");
                return ExitCode::FAILURE;
            }
        };

        println!("{hash}  -");
        return ExitCode::SUCCESS;
    }

    let mut exit_code = ExitCode::SUCCESS;

    for file in files {
        match File::open(&file).and_then(sha256_reader_hex) {
            Ok(hash) => println!("{hash}  {file}"),
            Err(error) => {
                eprintln!("sha256sum: {file}: {error}");
                exit_code = ExitCode::FAILURE;
            }
        }
    }

    exit_code
}
