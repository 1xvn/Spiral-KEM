#![no_main]
mod record_checks;
#[cfg(feature = "record-count-control")]
mod record_count;
mod record_model;
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _trace = record_checks::record(data);
    #[cfg(feature = "record-count-control")]
    record_count::completed(data, &_trace);
});
