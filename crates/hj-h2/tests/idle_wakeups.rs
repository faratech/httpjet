//! An idle io_uring thread sleeps until its earliest timer is due. Timer wheels file a
//! deadline more than 64 ms away in a slot that starts earlier, and upstream monoio wakes
//! at that start as well, only to file the timer again.

use std::time::Duration;

/// How often this thread has given up the CPU to wait for something.
fn waits() -> i64 {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: `getrusage` fills the structure it is given, and every bit pattern of a
    // zeroed `rusage` is valid.
    let usage = unsafe {
        assert_eq!(libc::getrusage(libc::RUSAGE_THREAD, usage.as_mut_ptr()), 0);
        usage.assume_init()
    };
    usage.ru_nvcsw as i64
}

#[test]
fn a_timer_wakes_an_idle_thread_once() {
    // 300 ms after the start of the wheel lie 44 ms inside a slot. Three tries, because
    // the host may make the thread wait for something else.
    let fewest = (0..3)
        .map(|_| {
            let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
                .enable_timer()
                .build()
                .unwrap();
            runtime.block_on(async {
                let before = waits();
                monoio::time::sleep(Duration::from_millis(300)).await;
                waits() - before
            })
        })
        .min();
    assert_eq!(fewest, Some(1));
}
