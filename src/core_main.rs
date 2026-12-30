//! nsh-core — full implementation binary, updated independently.
//! Invoked either directly or via the nsh shim.

fn main() -> anyhow::Result<()> {
    if nsh::shim::run_wrap_command() {
        return Ok(());
    }

    // `head` and `grep -q` stop reading when they have enough. That is no fault of nsh, but
    // println! panics then. The daemon must not end on SIGPIPE, so the signal stays ignored.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        let message = panic.payload().downcast_ref::<String>();
        if message.is_some_and(|text| text.starts_with("failed printing to stdout: Broken pipe")) {
            std::process::exit(141);
        }
        default_hook(panic);
    }));
    nsh::main_inner()
}
