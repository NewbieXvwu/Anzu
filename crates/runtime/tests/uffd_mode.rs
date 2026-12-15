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
