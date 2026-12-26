#[cfg_attr(target_os = "macos", link_section = "__TEXT,__text_hot,regular,pure_instructions")]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = perlrs::execute_cli(&args);
    std::process::exit(code);
}
