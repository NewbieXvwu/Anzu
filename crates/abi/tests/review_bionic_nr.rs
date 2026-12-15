// SPDX-License-Identifier: GPL-3.0-or-later
#[test]
fn arm64_numbers_from_pinned_bionic() {
    let expected = [
        (463, "setxattrat"),
        (464, "getxattrat"),
        (465, "listxattrat"),
        (466, "removexattrat"),
        (467, "open_tree_attr"),
        (468, "file_getattr"),
        (469, "file_setattr"),
        (470, "listns"),
        (471, "rseq_slice_yield"),
    ];
    let gaps: Vec<_> = expected
        .into_iter()
        .filter(|&(n, name)| anzu_abi::syscall_name(n) != Some(name))
        .collect();
    assert!(gaps.is_empty(), "missing from syscall table: {gaps:?}");
}
