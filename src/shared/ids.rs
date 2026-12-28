use rand::Rng;

pub(crate) fn random_hex(bytes_len: usize) -> String {
    let mut rng = rand::thread_rng();
    let mut out = String::with_capacity(bytes_len * 2);
    for _ in 0..bytes_len {
        let b: u8 = rng.gen();
        out.push_str(&format!("{:02x}", b));
    }
    out
}
