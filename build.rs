use std::path::Path;

#[allow(dead_code)]
#[derive(Debug)]
enum BuildError {
    Io(std::io::Error),
    EnvVar(std::env::VarError),
}

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BuildError::Io(error) => write!(f, "I/O error: {error}"),
            BuildError::EnvVar(error) => write!(f, "Environment variable error: {error}"),
        }
    }
}

impl From<std::io::Error> for BuildError {
    fn from(error: std::io::Error) -> Self {
        BuildError::Io(error)
    }
}

impl From<std::env::VarError> for BuildError {
    fn from(error: std::env::VarError) -> Self {
        BuildError::EnvVar(error)
    }
}

fn generate_primes<const N: usize>() -> [u32; N] {
    if N == 0 {
        return [0; N];
    }

    let mut primes = [0; N];
    primes[0] = 2;
    if N == 1 {
        return primes;
    }

    let mut i = 1;

    for possible_prime in (primes[i - 1] + 1).. {
        if primes[..i]
            .iter()
            .copied()
            .take_while(|p| p * p <= possible_prime)
            .all(|p| possible_prime % p != 0)
        {
            primes[i] = possible_prime;
            i += 1;
            if i == N {
                break;
            }
        }
        primes[i] = possible_prime;
    }

    primes
}

fn main() -> Result<(), BuildError> {
    let initial_hash_values = generate_primes::<8>()
        .into_iter()
        .map(|p| ((p as f64).sqrt().fract() * 2.0_f64.powi(32)) as u32)
        .collect::<Vec<_>>();
    let round_constants = generate_primes::<64>()
        .into_iter()
        .map(|p| ((p as f64).cbrt().fract() * 2.0_f64.powi(32)) as u32)
        .collect::<Vec<_>>();

    std::fs::write(
        Path::new(&std::env::var("OUT_DIR")?).join("sha256sum.rs"),
        format!(
            "const INITIAL_HASH_VALUES: [u32; 8] = {:#?};\nconst ROUND_CONSTANTS: [u32; 64] = {:#?};",
            initial_hash_values, round_constants
        ),
    ).map_err(BuildError::Io)
}
