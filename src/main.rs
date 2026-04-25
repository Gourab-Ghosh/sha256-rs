use std::{
    env, fs,
    io::{self, Read},
    process::ExitCode,
};

use sha256sum::sha256_hex;

fn main() -> ExitCode {
    let files: Vec<_> = env::args().skip(1).collect();

    if files.is_empty() {
        let mut input = Vec::new();
        if let Err(error) = io::stdin().read_to_end(&mut input) {
            eprintln!("sha256sum: failed to read from stdin: {error}");
            return ExitCode::FAILURE;
        }

        println!("{}  -", sha256_hex(&input));
        return ExitCode::SUCCESS;
    }

    let mut exit_code = ExitCode::SUCCESS;

    for file in files {
        match fs::read(&file) {
            Ok(input) => println!("{}  {file}", sha256_hex(&input)),
            Err(error) => {
                eprintln!("sha256sum: {file}: {error}");
                exit_code = ExitCode::FAILURE;
            }
        }
    }

    exit_code
}
