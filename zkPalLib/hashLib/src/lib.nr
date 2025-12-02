#[export]
fn poseidon2(inputs: [Field; 2]) -> Field {
    std::hash::poseidon::bn254::hash_2(inputs)
}

#[export]
fn poseidon4(inputs: [Field; 4]) -> Field {
    std::hash::poseidon::bn254::hash_4(inputs)
}
