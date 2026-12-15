// SPDX-License-Identifier: GPL-3.0-or-later
use anzu_abi::{
    errno::{EAGAIN, EINVAL},
    uapi::EPOLLERR,
    uffd::*,
};
use anzu_runtime::{uffd::Userfaultfd, waitq::Pollable};

#[test]
fn before_api_read() {
    let fd = Userfaultfd::new(UFFD_O_NONBLOCK | UFFD_USER_MODE_ONLY).unwrap();
    let mut b = [0; UFFD_MSG_SIZE];
    let before = fd.read(&mut b, None);
    let mut api = uffdio_api {
        api: UFFD_API,
        features: UFFD_FEATURE_SIGBUS,
        ioctls: 0,
    };
    fd.api(&mut api).unwrap();
    assert_eq!(fd.read(&mut b, None), Err(EAGAIN));
    assert_eq!(before, Err(EINVAL));
}
#[test]
fn blocking_poll_after_api() {
    let fd = Userfaultfd::new(UFFD_USER_MODE_ONLY).unwrap();
    let mut api = uffdio_api {
        api: UFFD_API,
        features: UFFD_FEATURE_SIGBUS,
        ioctls: 0,
    };
    fd.api(&mut api).unwrap();
    let a = fd.poll_events();
    fd.set_nonblock(true);
    let b = fd.poll_events();
    fd.set_nonblock(false);
    assert_eq!([a, b, fd.poll_events()], [EPOLLERR, 0, EPOLLERR]);
}

#[test]
fn blocking_read_only_waits_after_api() {
    use anzu_abi::errno::{EBADF, EINTR};
    use anzu_runtime::waitq::Waiter;
    let fd = Userfaultfd::new(UFFD_USER_MODE_ONLY).unwrap();
    let waiter = Waiter::new();
    waiter.interrupt();
    let mut buf = [0; UFFD_MSG_SIZE];
    assert_eq!(fd.poll_events(), EPOLLERR);
    assert_eq!(fd.read(&mut buf, Some(&waiter)), Err(EINVAL));
    fd.api(&mut uffdio_api {
        api: UFFD_API,
        features: UFFD_FEATURE_SIGBUS,
        ioctls: 0,
    })
    .unwrap();
    assert_eq!(fd.poll_events(), EPOLLERR);
    assert_eq!(fd.read(&mut buf, Some(&waiter)), Err(EINTR));
    fd.set_nonblock(true);
    assert_eq!(fd.poll_events(), 0);
    assert_eq!(fd.read(&mut buf[..1], None), Err(EINVAL));
    assert_eq!(fd.read(&mut buf, None), Err(EAGAIN));
    fd.close();
    assert_eq!(fd.poll_events(), EPOLLERR);
    assert_eq!(fd.read(&mut buf, None), Err(EBADF));
}
