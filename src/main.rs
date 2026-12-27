#![forbid(unsafe_code)]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = perlrs::execute_cli(&args);
    std::process::exit(code);
}
