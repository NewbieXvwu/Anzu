// SPDX-License-Identifier: GPL-3.0-or-later
use anzu_abi::{
    errno::{EAGAIN, ENOMEM},
    uffd::*,
};
use anzu_runtime::uffd::{DEFAULT_PAGE_SIZE as P, Page, Registry, Userfaultfd};
use std::sync::Arc;

#[test]
fn partial_backend_result() {
    let u = Arc::new(Userfaultfd::new(UFFD_USER_MODE_ONLY).unwrap());
    u.api(&mut uffdio_api {
        api: UFFD_API,
        features: UFFD_FEATURE_SIGBUS,
        ioctls: 0,
    })
    .unwrap();
    let r = Registry::new();
    r.register(&u, P, 4 * P, UFFDIO_REGISTER_MODE_MISSING, |_| true)
        .unwrap();
    let mut c = uffdio_copy {
        dst: P,
        src: 8 * P,
        len: 2 * P,
        mode: 0,
        copy: 0,
    };
    let mut z = uffdio_zeropage {
        range: uffdio_range {
            start: 3 * P,
            len: 2 * P,
        },
        mode: 0,
        zeropage: 0,
    };
    let a = r.ioctl_copy(
        &u,
        &mut c,
        |dst, _, _| if dst == P { Ok(()) } else { Err(ENOMEM) },
    );
    let b = r.ioctl_zeropage(
        &u,
        &mut z,
        |dst, _| if dst == 3 * P { Ok(()) } else { Err(ENOMEM) },
    );
    assert_eq!((c.copy, z.zeropage), (P as i64, P as i64));
    assert_eq!(
        [1, 2, 3, 4].map(|i| r.state(i * P)),
        [Page::Present, Page::Missing, Page::Present, Page::Missing]
    );
    assert_eq!([a, b], [Err(EAGAIN); 2]);
}
