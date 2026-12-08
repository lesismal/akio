
// M13-T23 training build only: write the PGO profile every second, so a run that HttpArena ends with
// `docker stop` (SIGTERM, `panic = "abort"`, no exit handlers) keeps its counters. Two files per
// process, written in turn, so a write cut by the stop leaves the other one whole. `T23_PROF` names
// the directory; unset, nothing runs.
fn t23_profile_writer() {
    unsafe extern "C" {
        fn __llvm_profile_write_file() -> i32;
        fn __llvm_profile_set_filename(name: *const std::ffi::c_char);
    }
    let Ok(dir) = std::env::var("T23_PROF") else { return };
    let start = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let names: Vec<std::ffi::CString> = (0..2)
        .map(|i| std::ffi::CString::new(format!("{dir}/akio-{start}-{i}.profraw")).unwrap())
        .collect();
    std::thread::spawn(move || {
        let mut i = 0;
        loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
            unsafe {
                __llvm_profile_set_filename(names[i].as_ptr());
                __llvm_profile_write_file();
            }
            i ^= 1;
        }
    });
}
