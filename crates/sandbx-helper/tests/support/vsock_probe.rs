//! Tries to open an `AF_VSOCK` stream socket. Test-only.
//!
//! vsock reaches the hypervisor host without passing through the network namespace, so with
//! network withheld `socket` itself must be refused. The raw errno is printed: `EPERM` is the
//! filter's, where a kernel without vsock answers `EAFNOSUPPORT`.

use std::process::ExitCode;

use nix::sys::socket::{AddressFamily, SockFlag, SockType, socket};

fn main() -> ExitCode {
    match socket(
        AddressFamily::Vsock,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC,
        None,
    ) {
        Ok(_) => {
            println!("SUCCEEDED");
            ExitCode::SUCCESS
        }
        Err(errno) => {
            println!("{}", errno as i32);
            ExitCode::FAILURE
        }
    }
}
