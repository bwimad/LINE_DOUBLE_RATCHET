use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};

use hkdf::Hkdf;
use sha2::Sha256;
use rand::rng;
use x25519_dalek as x25519;
use std::mem;

struct User {
    name: &'static str,

    // Sndr DH keypair used for the asymmetric ratchet
    sending_x25519_secret_key: x25519::StaticSecret,
    sending_x25519_public_key: x25519::PublicKey,
    // Rcvr DH public key that is sent in message headers
    receiving_x25519_public_key: Option<x25519::PublicKey>,

    root_key: [u8; 32],
    chain_key_sending: [u8; 32],
    chain_key_receiving: [u8; 32],

    sending_counter: u64,
    receiving_counter: u64,
}

struct UserLINEv2 {
    name: &'static str,

    // Sndr DH keypair
    sending_x25519_secret_key: x25519::StaticSecret,
    sending_x25519_public_key: x25519::PublicKey,
    // Rcvr DH public key that is sent in message headers
    receiving_x25519_public_key: Option<x25519::PublicKey>,
    root_key: [u8; 32],
    sending_counter: u64,
    receiving_counter: u64,
}

struct Message {
    header: MessageHeader,
    ciphertext: Vec<u8>,
}

struct MessageHeader {
    x25519_public_key: x25519::PublicKey,
    counter: u64,
    nonce: [u8; 12],
}

struct MessageLINEv2 {
    header: MessageHeaderLinev2,
    ciphertext: Vec<u8>,
}
struct MessageHeaderLinev2 {
    nonce: [u8; 12],
    salt: [u8; 16],
}
impl User {
    fn new(name: &'static str) -> User {
        // state.DHs = GENERATE_DH()
        let sending_x25519_secret_key = x25519::StaticSecret::random_from_rng(&mut rng());
        let sending_x25519_public_key = x25519::PublicKey::from(&sending_x25519_secret_key);

        return User {
            name,
            sending_x25519_secret_key,
            sending_x25519_public_key,
            receiving_x25519_public_key: None,
            root_key: [0u8; 32],
            chain_key_sending: [0u8; 32],
            chain_key_receiving: [0u8; 32],
            sending_counter: 0,
            receiving_counter: 0,
        };
    }



    // RatchetEncrypt(state, plaintext, AD)
    fn send_message(&mut self, message: &str, aad_data: &[u8]) -> Message {

        let (new_chain_key_sending, message_key) = kdf_chain_key(&self.chain_key_sending);
        self.chain_key_sending = new_chain_key_sending;


        // 96-bit random nonce (unique per message key)
        let nonce: [u8; 12] = rand::random();

        // header = HEADER(state.DHs, state.PN, state.Ns)
        let header = MessageHeader {
            x25519_public_key: self.sending_x25519_public_key,
            counter: self.sending_counter,
            nonce,
        };

        // ENCRYPT(mk, plaintext, AD || header)
        let cipher = Aes256Gcm::new_from_slice(&message_key).expect("32-byte key");
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: message.as_bytes(),
                    aad: aad_data,
                },
            )
            .unwrap();

        //println!("> {} is sending [{}]: {message}", self.name, self.sending_counter);
        println!("Size of header: {} bytes", mem::size_of_val(&header));
        let message = Message { header, ciphertext };


        println!("Serialized length: {}", self.sending_x25519_public_key.to_bytes().len());

        self.sending_counter += 1;

        return message;
    }

    fn receive_message(&mut self, message: Message, aad_data: &[u8]) {
        // TODO: handle situations where messages arrive out-of-order by comparing receiving_counter with message.counter

        // if the sender has sent a new Diffie-Hellman public key, perform the Diffie-Hellman ratchet
        if self.receiving_x25519_public_key != Some(message.header.x25519_public_key) {
            // state.DHr = header.dh
            self.receiving_x25519_public_key = Some(message.header.x25519_public_key);

            // state.RK, state.CKr = KDF_RK(state.RK, DH(state.DHs, state.DHr))
            (self.root_key, self.chain_key_receiving) = kdf_root_key(
                &self.root_key,
                self.sending_x25519_secret_key
                    .diffie_hellman(&self.receiving_x25519_public_key.unwrap()),
            );

            // generate a new Diffie-Hellman keypair
            // state.DHs = GENERATE_DH()
            self.sending_x25519_secret_key = x25519::StaticSecret::random_from_rng(&mut rng());
            self.sending_x25519_public_key = x25519::PublicKey::from(&self.sending_x25519_secret_key);

            // state.RK, state.CKs = KDF_RK(state.RK, DH(state.DHs, state.DHr))
            (self.root_key, self.chain_key_sending) = kdf_root_key(
                &self.root_key,
                self.sending_x25519_secret_key
                    .diffie_hellman(&self.receiving_x25519_public_key.unwrap()),
            );
        }

        // state.CKr, mk = KDF_CK(state.CKr)
        let (chain_key_receiving, message_key) = kdf_chain_key(&self.chain_key_receiving);
        self.chain_key_receiving = chain_key_receiving;

        //  DECRYPT(mk, ciphertext, CONCAT(AD, header))
        let cipher = Aes256Gcm::new_from_slice(&message_key).expect("32-byte key");
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&message.header.nonce),
                Payload {
                    msg: &message.ciphertext,
                    aad: aad_data,
                },
            )
            .unwrap(); // unwrap only for the demo
        let message_plaintext = String::from_utf8(plaintext).unwrap(); // unwrap only for the demo

        println!("< {} received [{}]: {message_plaintext}", self.name, self.receiving_counter);
        self.receiving_counter += 1;
    }
}
impl UserLINEv2 {
    fn new(name: &'static str) -> UserLINEv2 {
        // state.DHs = GENERATE_DH()
        let sending_x25519_secret_key = x25519::StaticSecret::random_from_rng(&mut rng());
        let sending_x25519_public_key = x25519::PublicKey::from(&sending_x25519_secret_key);

        return UserLINEv2 {
            name,
            sending_x25519_secret_key,
            sending_x25519_public_key,
            receiving_x25519_public_key: None,
            root_key: [0u8; 32],
            sending_counter: 0,
            receiving_counter: 0,
        };
    }
    fn send_LINEv2_message(&mut self,message: &str, aad_data: &[u8]) -> MessageLINEv2 {
        let salt: [u8; 16] = rand::random();

        let (message_key) = kdf_key(&self.root_key, &salt);
        self.root_key = message_key;
        //println!("{:?}", self.root_key);



        // 96-bit random nonce (unique per message key)
        let nonce: [u8; 12] = rand::random();

        // header = HEADER(state.DHs, state.PN, state.Ns)
        let header = MessageHeaderLinev2 {
            nonce,
            salt,
        };

        // ENCRYPT(mk, plaintext, AD || header)
        let cipher = Aes256Gcm::new_from_slice(&message_key).expect("32-byte key");

        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: message.as_bytes(),
                    aad: aad_data,
                },
            )
            .unwrap();

        //println!("> {} is sending [{}]: {message}", self.name, self.sending_counter);

        let message = MessageLINEv2 { header, ciphertext };

        println!("Size of message Line: {} bytes", mem::size_of_val(&message));
        println!("Serialized length pk: {}", self.sending_x25519_public_key.to_bytes().len());
        self.sending_counter += 1;

        return message;

    }
    fn receive_LINEv2_message(&mut self, message: MessageLINEv2, aad_data: &[u8]) {
        // TODO: handle situations where messages arrive out-of-order by comparing receiving_counter with message.counter
        // state.CKr, mk = KDF_CK(state.CKr)
        let (message_key) = kdf_key(&self.root_key, &message.header.salt);
        self.root_key = message_key;
        //println!("{:?}", self.root_key);

        //  DECRYPT(mk, ciphertext, CONCAT(AD, header))
        let cipher = Aes256Gcm::new_from_slice(&message_key).expect("32-byte key");
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&message.header.nonce),
                Payload {
                    msg: &message.ciphertext,
                    aad: aad_data,
                },
            )
            .unwrap(); // unwrap only for the demo
        let message_plaintext = String::from_utf8(plaintext).unwrap(); // unwrap only for the demo

        println!("< {} received [{}]: {message_plaintext}", self.name, self.receiving_counter);
        self.receiving_counter += 1;
    }
}

fn kdf_root_key(key: &[u8; 32], shared_secret: x25519::SharedSecret) -> ([u8; 32], [u8; 32]) {
    // salt = previous root key; IKM = DH shared secret
    let hk = Hkdf::<Sha256>::new(Some(key), shared_secret.as_bytes());

    // Derive 64 bytes and split into two 32-byte keys
    let mut okm = [0u8; 64];
    hk.expand(b"DOUBLE_RATCHET_KDF_ROOT_KEY", &mut okm)
        .expect("OKM length should be supported");

    let mut root_key = [0u8; 32];
    let mut chain_key = [0u8; 32];
    root_key.copy_from_slice(&okm[..32]);
    chain_key.copy_from_slice(&okm[32..64]);

    (root_key, chain_key)
}

fn kdf_chain_key(key: &[u8]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(None, key);

    let mut next_chain_key = [0u8; 32];
    hk.expand(b"DOUBLE_RATCHET_KDF_CHAIN_KEY/next", &mut next_chain_key).unwrap();

    let mut message_key = [0u8; 32];
    hk.expand(b"DOUBLE_RATCHET_KDF_CHAIN_KEY/message", &mut message_key).unwrap();

    (next_chain_key, message_key)
}

fn kdf_key(key: &[u8], salt: &[u8] ) -> ( [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Option::from(salt), key);


    let mut message_key = [0u8; 32];
    hk.expand(b"enc_key", &mut message_key).unwrap();

    (message_key)
}

fn init_alice(alice: &mut User, shared_key: [u8; 32], bob_x25519_public_key: x25519::PublicKey) {
    // state.DHr = bob_dh_public_key
    alice.receiving_x25519_public_key = Some(bob_x25519_public_key);

    // state.RK, state.CKs = KDF_RK(SK, DH(state.DHs, state.DHr))
    (alice.root_key, alice.chain_key_sending) = kdf_root_key(
        &shared_key,
        alice
            .sending_x25519_secret_key
            .diffie_hellman(&alice.receiving_x25519_public_key.unwrap()),
    );
    //println!("{:?}", alice.root_key);
    //println!("{:?}", alice.chain_key_sending);
}

fn init_bob(bob: &mut User, shared_key: [u8; 32]) {
    // state.RK = SK
    bob.root_key = shared_key;
    println!("{:?}", bob.root_key);
}

fn init_charlie(charlie: &mut UserLINEv2,  salt: &[u8], dave_x25519_public_key: x25519::PublicKey) {
    // state.DHr = bob_dh_public_key
    charlie.receiving_x25519_public_key = Some(dave_x25519_public_key);

    let shared_key = charlie.sending_x25519_secret_key.diffie_hellman(&charlie.receiving_x25519_public_key.unwrap());
    let shared_bytes: [u8; 32] = shared_key.to_bytes();

    println!("Charlie's shared key:");
    println!("{:?}", shared_bytes);

    // state.RK, state.CKs = KDF_RK(SK, DH(state.DHs, state.DHr))
    charlie.root_key = kdf_key(
        &salt, &shared_bytes,
    );
}

fn init_dave(dave: &mut UserLINEv2,  salt: &[u8], charlie_x25519_public_key: x25519::PublicKey) {
    dave.receiving_x25519_public_key = Some(charlie_x25519_public_key);

    // Dave computes DH with his private key and Charlie's public key
    let dh_shared = dave
        .sending_x25519_secret_key
        .diffie_hellman(&dave.receiving_x25519_public_key.unwrap());
    let dh_bytes = dh_shared.to_bytes();

    println!("Dave's shared key:");
    println!("{:?}", dh_bytes);

    // Derive root key
    dave.root_key = kdf_key(salt, &dh_bytes);
}

fn main() {
    let shared_key = [0u8; 32]; // The shared key
    let salt = [0u8; 128];
    let aad_data = b"alice_identity_public_key || bob_identity_public_key ";

    let mut alice = User::new("Alice");
    let mut bob = User::new("Bob");

    init_alice(&mut alice, shared_key, bob.sending_x25519_public_key);
    init_bob(&mut bob, shared_key);

    let message1 = alice.send_message("Hello", aad_data);
    bob.receive_message(message1, aad_data);

    let message2 = bob.send_message("World!", aad_data);
    alice.receive_message(message2, aad_data);

    let message3 = alice.send_message("I'm", aad_data);
    let message4 = alice.send_message("Alice", aad_data);

    bob.receive_message(message3, aad_data);
    bob.receive_message(message4, aad_data);

    let message5 = bob.send_message("I'm Bob", aad_data);
    alice.receive_message(message5, aad_data);

    ///////////////////////////////////////////////////////////////////////////////////

    let aad_data_linev2 = b"charlie_identity_public_key || dave_identity_public_key";

    let mut charlie = UserLINEv2::new("Charlie");
    let mut dave = UserLINEv2::new("Dave");

    init_charlie(&mut charlie, &salt, dave.sending_x25519_public_key);
    init_dave(&mut dave, &salt, charlie.sending_x25519_public_key);

    let messageLN1 = charlie.send_LINEv2_message("Hello", aad_data_linev2);
    dave.receive_LINEv2_message(messageLN1, aad_data_linev2);

    let messageLN2 = dave.send_LINEv2_message("World!", aad_data_linev2);
    charlie.receive_LINEv2_message(messageLN2, aad_data_linev2);

    let messageLN3 = charlie.send_LINEv2_message("I'm", aad_data_linev2);
    let messageLN4 = charlie.send_LINEv2_message("Charlie", aad_data_linev2);

    dave.receive_LINEv2_message(messageLN3, aad_data_linev2);
    dave.receive_LINEv2_message(messageLN4, aad_data_linev2);

    let messageLN5 = dave.send_LINEv2_message("I'm Dave", aad_data_linev2);
    charlie.receive_LINEv2_message(messageLN5, aad_data_linev2);

}