use starknet::ContractAddress;
#[derive(Copy, Drop, Serde)]
struct TransactParam {
    root_ids: Span<felt252>,
    root_hashes: Span<felt252>,
    nullifier_hashes: Span<felt252>,
    new_commitments: Span<felt252>,
    amount_out: u256,
    token_out: ContractAddress,
    recipient_withdraw: ContractAddress,
}

#[starknet::interface]
trait IZkPal<TContractState> {
    fn set_verifier(ref self: TContractState, verifier: ContractAddress);
    fn set_zkp_verifier(ref self: TContractState, zkp_verifier: ContractAddress);
    fn set_supported_tokens(
        ref self: TContractState, tokens: Span<ContractAddress>, is_support: bool,
    );
    fn shield(ref self: TContractState, commitment: felt252, token: ContractAddress, amount: u256);
    fn transact(
        ref self: TContractState, input: TransactParam, zkp: Span<felt252>, proof: Span<felt252>,
    );
    fn unshield(
        ref self: TContractState, input: TransactParam, zkp: Span<felt252>, proof: Span<felt252>,
    );
    fn get_verifier(self: @TContractState) -> ContractAddress;
    fn get_zkp_verifier(self: @TContractState) -> ContractAddress;
    fn is_supported_token(self: @TContractState, token: ContractAddress) -> bool;
    fn get_current_tree_id(self: @TContractState) -> u256;
    fn is_spent(self: @TContractState, nullifier_hash: felt252) -> bool;
    fn is_known_commitment(self: @TContractState, commitment: felt252) -> bool;
}

#[starknet::interface]
trait IUltraStarknetZKHonkVerifier<TContractState> {
    fn verify_ultra_starknet_zk_honk_proof(
        self: @TContractState, full_proof_with_hints: Span<felt252>,
    ) -> Option<Span<u256>>;
}

#[starknet::contract]
mod ZkPal {
    use core::array::ArrayTrait;
    use core::num::traits::Zero;
    use core::poseidon::poseidon_hash_span;
    use openzeppelin::access::ownable::OwnableComponent;
    use openzeppelin::token::erc20::interface::{IERC20Dispatcher, IERC20DispatcherTrait};
    use starknet::storage::{
        Map, MutableVecTrait, StoragePathEntry, StoragePointerReadAccess, StoragePointerWriteAccess,
        Vec,
    };
    use starknet::{ContractAddress, get_caller_address, get_contract_address};
    use super::{
        IUltraStarknetZKHonkVerifierDispatcher, IUltraStarknetZKHonkVerifierDispatcherTrait, IZkPal,
        TransactParam,
    };

    const TREE_DEPTH: u32 = 16;
    const MAX_LEAVES_PER_TREE: u256 = 65536; // 1M leaves

    component!(path: OwnableComponent, storage: ownable, event: OwnableEvent);

    // ========================= STRUCTS =========================
    #[derive(Copy, Drop, Serde, starknet::Store)]
    struct Tree {
        root: felt252,
        next_leaf_index: u256,
        exists: bool,
    }

    // ========================= EVENTS =========================
    #[event]
    #[derive(Drop, starknet::Event)]
    enum Event {
        NewTreeCreated: NewTreeCreated,
        NewLeafInserted: NewLeafInserted,
        AssetShielded: AssetShielded,
        TransactEmitted: TransactEmitted,
        AssestUnshielded: AssestUnshielded,
        #[flat]
        OwnableEvent: OwnableComponent::Event,
    }

    #[derive(Drop, starknet::Event)]
    struct NewTreeCreated {
        #[key]
        tree_id: u256,
        root: felt252,
    }

    #[derive(Drop, starknet::Event)]
    struct NewLeafInserted {
        #[key]
        tree_id: u256,
        #[key]
        leaf_index: u256,
        root: felt252,
    }

    #[derive(Drop, starknet::Event)]
    struct AssetShielded {
        #[key]
        commitment: felt252,
        #[key]
        token: ContractAddress,
        amount: u256,
    }

    #[derive(Copy, Drop, starknet::Event)]
    struct TransactEmitted {
        #[key]
        tree_id: u256,
        nullifier_hash: Span<felt252>,
        new_commitments: Span<felt252>,
    }

    #[derive(Copy, Drop, starknet::Event)]
    struct AssestUnshielded {
        #[key]
        tree_id: u256,
        #[key]
        nullifier_hashes: Span<felt252>,
        token: ContractAddress,
        to: ContractAddress,
        amount: u256,
        new_commitments: Span<felt252>,
    }

    #[storage]
    struct Storage {
        supported_tokens: Map<ContractAddress, bool>,
        verifier: ContractAddress, // Verifier contract
        trees: Map<u256, Tree>, // tree_id -> Tree
        zeros: Map<u256, Vec<felt252>>, // tree_id -> Fixed-size array for zeros[0..TREE_DEPTH]
        filled_subtrees: Map<u256, Vec<felt252>>, // tree_id -> filled_subtrees[0..TREE_DEPTH]
        tree_count: u256, // Total trees created
        root_history: Map<(u256, felt252), bool>, // (tree_id, root) -> have seen root
        current_tree_id: u256,
        nullifiers: Map<felt252, bool>,
        commitments: Map<felt252, bool>,
        zkp_verifier: ContractAddress, // validator who will verify zk proof with input
        #[substorage(v0)]
        ownable: OwnableComponent::Storage,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        token: ContractAddress,
        verifier: ContractAddress,
        zkp_verifier: ContractAddress,
        owner: ContractAddress,
    ) {
        self.supported_tokens.entry(token).write(true);
        self.verifier.write(verifier);
        self.zkp_verifier.write(zkp_verifier);
        let mut tree_count = self.tree_count.read();
        tree_count = tree_count + 1;
        self.tree_count.write(tree_count);
        self.create_new_tree();
        self.ownable.initializer(owner);
    }

    // ========================= EXTERNAL FUNCTIONS =========================
    #[abi(embed_v0)]
    impl OwnableMixinImpl = OwnableComponent::OwnableMixinImpl<ContractState>;

    #[abi(embed_v0)]
    impl ZkPalImpl of super::IZkPal<ContractState> {
        fn set_verifier(ref self: ContractState, verifier: ContractAddress) {
            self.ownable.assert_only_owner();
            self.verifier.write(verifier);
        }

        fn set_zkp_verifier(ref self: ContractState, zkp_verifier: ContractAddress) {
            self.ownable.assert_only_owner();
            self.zkp_verifier.write(zkp_verifier);
        }

        fn set_supported_tokens(
            ref self: ContractState, tokens: Span<ContractAddress>, is_support: bool,
        ) {
            self.ownable.assert_only_owner();
            for token in tokens {
                self.supported_tokens.entry(*token).write(is_support);
            }
        }

        fn is_supported_token(self: @ContractState, token: ContractAddress) -> bool {
            self.supported_tokens.entry(token).read()
        }

        fn get_current_tree_id(self: @ContractState) -> u256 {
            self.current_tree_id.read()
        }

        fn shield(
            ref self: ContractState, commitment: felt252, token: ContractAddress, amount: u256,
        ) {
            assert(self.supported_tokens.entry(token).read(), 'Token not supported');
            assert(amount != 0, 'Amount cannot be 0');
            assert(!self.commitments.entry(commitment).read(), 'Commitment already exists');

            let sender = get_caller_address();
            let erc20 = IERC20Dispatcher { contract_address: token };
            erc20.transfer_from(sender, get_contract_address(), amount);

            self.commitments.entry(commitment).write(true);
            self.insert_leaf(commitment);
            self.emit(AssetShielded { commitment, token, amount });
        }

        fn transact(
            ref self: ContractState, input: TransactParam, zkp: Span<felt252>, proof: Span<felt252>,
        ) {
            let zkVerifier = IUltraStarknetZKHonkVerifierDispatcher {
                contract_address: self.verifier.read(),
            };
            let verify = zkVerifier.verify_ultra_starknet_zk_honk_proof(zkp);
            assert(verify.is_some(), 'Invalid zk proof');
            // TODO: Verify proof

            // validate input
            self.validate_transact_input(input);
            let nullifier_hashes = input.nullifier_hashes;
            let new_commitments = input.new_commitments;

            for new_commitment in new_commitments {
                if *new_commitment != 0 {
                    self.insert_leaf(*new_commitment);
                }
            }

            self
                .emit(
                    TransactEmitted {
                        tree_id: self.get_current_tree_id(),
                        nullifier_hash: nullifier_hashes,
                        new_commitments: new_commitments,
                    },
                );
        }

        fn unshield(
            ref self: ContractState, input: TransactParam, zkp: Span<felt252>, proof: Span<felt252>,
        ) {
            let zkVerifier = IUltraStarknetZKHonkVerifierDispatcher {
                contract_address: self.verifier.read(),
            };
            let verify = zkVerifier.verify_ultra_starknet_zk_honk_proof(zkp);
            assert(verify.is_some(), 'Invalid zk proof');

            // TODO: Verify proof

            // validate input
            self.validate_transact_input(input);

            let amount = input.amount_out;
            let recipient = input.recipient_withdraw;
            let token_address = input.token_out;

            assert(amount > 0, 'Amount cannot be 0');
            let new_commitments = input.new_commitments;
            for new_commitment in new_commitments {
                if *new_commitment != 0 {
                    self.insert_leaf(*new_commitment);
                }
            }

            let erc20 = IERC20Dispatcher { contract_address: token_address };
            erc20.transfer(recipient, amount);

            self
                .emit(
                    AssestUnshielded {
                        tree_id: self.current_tree_id.read(),
                        nullifier_hashes: input.nullifier_hashes,
                        token: token_address,
                        to: recipient,
                        amount,
                        new_commitments: input.new_commitments,
                    },
                );
        }

        fn get_verifier(self: @ContractState) -> ContractAddress {
            self.verifier.read()
        }

        fn get_zkp_verifier(self: @ContractState) -> ContractAddress {
            self.zkp_verifier.read()
        }

        fn is_spent(self: @ContractState, nullifier_hash: felt252) -> bool {
            self.nullifiers.entry(nullifier_hash).read()
        }

        fn is_known_commitment(self: @ContractState, commitment: felt252) -> bool {
            self.commitments.entry(commitment).read()
        }
    }

    // ========================= INTERNAL FUNCTIONS =========================
    impl InternalImpl = OwnableComponent::InternalImpl<ContractState>;

    #[generate_trait]
    impl InternalZkPalImpl of IInternalZkPal {
        fn create_new_tree(ref self: ContractState) {
            let tree_id = self.tree_count.read();
            let mut tree = Tree { root: 0, next_leaf_index: 0, exists: true };

            let mut zeros = ArrayTrait::<felt252>::new();
            // Init zeros with Poseidon
            zeros.append(0);
            let mut i = 1;
            while i < TREE_DEPTH {
                let prev = *zeros.at(i - 1);
                zeros.append(poseidon_hash_span(array![prev, prev].span()));
                i += 1;
            }

            tree.root = *zeros.at(TREE_DEPTH - 1);
            self.trees.entry(tree_id).write(tree);

            for i in zeros.span() {
                self.zeros.entry(tree_id).push(*i);
            }
            self.root_history.entry((tree_id, tree.root)).write(true);
            self.filled_subtrees.entry(tree_id).push(*zeros.at(0));
            self.current_tree_id.write(tree_id);

            self.emit(NewTreeCreated { tree_id, root: tree.root });
        }

        fn insert_leaf(ref self: ContractState, leaf: felt252) -> u256 {
            let mut tree = self.trees.entry(self.current_tree_id.read()).read();
            let mut next_index = tree.next_leaf_index;
            if next_index >= MAX_LEAVES_PER_TREE {
                self.create_new_tree();
                tree = self.trees.entry(self.current_tree_id.read()).read();
                next_index = tree.next_leaf_index;
            }
            // Insert logic (simplified; use full Merkle lib )
            let mut current_hash = leaf;
            let mut current_index = next_index;
            let mut i: u32 = 0;
            while i < TREE_DEPTH {
                if current_index % 2 == 0 {
                    self.filled_subtrees.entry(self.current_tree_id.read()).push(current_hash);
                    current_hash =
                        poseidon_hash_span(
                            array![
                                current_hash,
                                self.zeros.entry(self.current_tree_id.read()).at(i.into()).read(),
                            ]
                                .span(),
                        );
                    break;
                } else {
                    current_hash =
                        poseidon_hash_span(
                            array![
                                self
                                    .filled_subtrees
                                    .entry(self.current_tree_id.read())
                                    .at(i.into())
                                    .read(),
                                current_hash,
                            ]
                                .span(),
                        );
                }
                current_index /= 2;
                i += 1;
            }
            tree.root = current_hash;
            tree.next_leaf_index = next_index + 1;
            self.trees.entry(self.current_tree_id.read()).write(tree);
            self.root_history.entry((self.current_tree_id.read(), tree.root)).write(true);

            self
                .emit(
                    NewLeafInserted {
                        tree_id: self.current_tree_id.read(),
                        leaf_index: next_index,
                        root: tree.root,
                    },
                );
            next_index
        }

        fn validate_transact_input(ref self: ContractState, input: TransactParam) {
            let root_ids = input.root_ids;
            let root_hashes = input.root_hashes;
            let nullifier_hashes = input.nullifier_hashes;

            assert(root_ids.len() > 0 && root_ids.len() <= 4, 'Invalid root id length');

            assert(root_hashes.len() == root_ids.len(), 'Invalid root length');

            for i in 0..root_ids.len() {
                let root_id: u256 = (*root_ids[i]).into();
                let root_hash = *root_hashes[i];
                assert(self.root_history.entry((root_id, root_hash)).read(), 'Root not in history');
            }

            assert(nullifier_hashes.len() == root_ids.len(), 'Invalid nullifier hash length');
            for nullifier_hash in nullifier_hashes {
                assert(!self.nullifiers.entry(*nullifier_hash).read(), 'Nullifier already spent');
                self.nullifiers.entry(*nullifier_hash).write(true);
            }

            if input.amount_out != 0 {
                assert(self.supported_tokens.entry(input.token_out).read(), 'Token not supported');
                assert(!input.recipient_withdraw.is_zero(), 'Amount cannot be 0');
            }
        }
    }
}
