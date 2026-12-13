//! Single-process counter control. Only the three existing positive fixtures
//! and libFuzzer's initial empty callback are permitted in this build.
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

const A: &[u8] = &[0, 0, 0, 3, 23, 13, 2, 0, 0, 0, 1, 1, 0, 0];
const B: &[u8] = &[0, 1, 0, 3, 23, 13, 2, 0, 0, 0, 1, 1, 0, 0];
const C: &[u8] = &[0, 0, 0, 1, 42, 1, 2, 0, 0, 0, 1, 0, 0, 0, 2, 1, 0, 0];

fn label(data: &[u8]) -> char {
    match data {
        [] => 'E',
        A => 'A',
        B => 'B',
        C => 'C',
        _ => panic!("unexpected record counter fixture"),
    }
}

pub fn completed(data: &[u8], trace: &serde_json::Value) {
    static CALLS: AtomicUsize = AtomicUsize::new(0);
    let n = CALLS.fetch_add(1, Relaxed) + 1;
    assert!(n <= 12 && trace["accepted"] == true);
    let steps = trace["steps"].as_array().unwrap();
    eprintln!("CONTROL callback {n} {} {}", label(data), steps.len());
}

libfuzzer_sys::fuzz_mutator!(
    |data: &mut [u8], size: usize, max_size: usize, _seed: u32| {
        static ATTEMPTS: AtomicUsize = AtomicUsize::new(0);
        let n = ATTEMPTS.fetch_add(1, Relaxed) + 1;
        assert!(n <= 16 && max_size >= A.len());
        let before = label(&data[..size]);
        assert_ne!(before, 'E');
        // Deliberate zero-size result exercises the dispatcher's retry path.
        if n % 2 == 1 {
            eprintln!("CONTROL retry {n} {before}");
            return 0;
        }
        let next = if before == 'A' { B } else { A };
        data[..next.len()].copy_from_slice(next);
        eprintln!("CONTROL applied {n} {before} {}", label(next));
        next.len()
    }
);
