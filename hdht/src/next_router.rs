pub mod connection;
use rand::Rng;
use std::sync::atomic::{AtomicU32, Ordering};

// TODO: swap this with rng thing later. We increment now bc we're debugging stuff.
// TODO: even better make udx stream api like (half_stream, local_id) = socket.new_stream()
#[derive(Debug)]
pub struct StreamIdMaker {
    counter: AtomicU32,
}

impl StreamIdMaker {
    // TODO use RNG to pick id
    pub fn new() -> Self {
        Self {
            counter: AtomicU32::new(rand::thread_rng().r#gen()),
        }
    }
    pub fn new_id(&self) -> u32 {
        self.counter.fetch_add(1u32, Ordering::Relaxed)
    }
}
