use std::panic::{AssertUnwindSafe, catch_unwind, set_hook};

use mhfe_core::Password;

fn main() {
    let password = Password::new("public \u{fb01}xture").unwrap();
    let initially_closed = password.is_closed();
    if cfg!(unix) {
        assert!(initially_closed);
    }

    let result: Result<(), &str> = password.read(|bytes| {
        assert_eq!(bytes, b"public fixture");
        Err("synthetic caller error")
    });
    assert_eq!(result, Err("synthetic caller error"));
    assert_eq!(password.is_closed(), initially_closed);
    assert!(password.read(|bytes| bytes == b"public fixture"));
    println!("1 returned error preserves the password and its protection state");

    set_hook(Box::new(|_| {}));
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        password.read(|bytes| {
            assert_eq!(bytes, b"public fixture");
            panic!("synthetic caller panic")
        })
    }));
    let payload = unwound.unwrap_err();
    assert_eq!(payload.downcast_ref::<&str>(), Some(&"synthetic caller panic"));
    assert_eq!(password.is_closed(), initially_closed);
    assert!(password.read(|bytes| bytes == b"public fixture"));
    std::thread::scope(|scope| {
        scope
            .spawn(|| assert!(password.read(|bytes| bytes == b"public fixture")))
            .join()
            .unwrap();
    });
    println!("2 unwind restores protection and permits later reads on both threads");
}
