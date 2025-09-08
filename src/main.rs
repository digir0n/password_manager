use std::collections::HashMap;
use std::marker::PhantomData;
use aes_gcm::{Aes256Gcm, Key, Nonce};
use aes_gcm::aead::{Aead, KeyInit};
use rand_core::RngCore;
use rand_core::OsRng;
use base64::{Engine as _, engine::general_purpose};
use serde::{Serialize, Deserialize};
use argon2::{Argon2, password_hash::{rand_core, SaltString, PasswordHasher, PasswordVerifier}, PasswordHash, Params as Argon2Params};
use argon2::password_hash::Salt;
use std::fs;
use std::path::Path;
use std::io::{self, Write};
use std::env;

#[derive(Clone)]
struct Locked;
#[derive(Clone)]
struct Unlocked;

// PasswordManager<Locked> != PasswordManager<Unlocked>
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PasswordManager<State = Locked> {
    master_pass_hash: String,
    passwords: HashMap<String, (String, String)>,
    #[serde(skip)] // Don't serialize the encryption key
    encryption_key: Option<Key<Aes256Gcm>>,
    state: PhantomData<State>,
}

impl PasswordManager<Locked> {
    pub fn unlock(self, master_pass: String) -> Result<PasswordManager<Unlocked>, String> {
        let password_hash = PasswordHash::new(&self.master_pass_hash)
            .map_err(|e| format!("Error parsing stored master password hash: {}", e))?;
        let argon2 = Argon2::default();
        match argon2.verify_password(master_pass.as_bytes(), &password_hash) {
            Ok(_) => {
                let mut key_bytes = [0u8; 32];
                let salt_value: Salt = password_hash.salt.ok_or("Salt not found in master password hash.".to_owned())?;
                let salt_bytes = salt_value.as_ref().as_bytes();

                // Extract Argon2Params from the stored hash for key derivation
                let config: Argon2Params = (&password_hash).try_into()
                    .map_err(|e| format!("Error extracting Argon2 parameters from hash: {}", e))?;

                let argon2 = Argon2::new(
                    argon2::Algorithm::Argon2id,
                    argon2::Version::V0x13,
                    config,
                );

                argon2.hash_password_into(master_pass.as_bytes(), salt_bytes, &mut key_bytes)
                    .map_err(|e| format!("Key derivation error: {}", e))?;

                Ok(PasswordManager {
                    master_pass_hash: self.master_pass_hash,
            passwords: self.passwords,
                    encryption_key: Some(*Key::<Aes256Gcm>::from_slice(&key_bytes)),
            state: PhantomData,
                })
            },
            Err(e) => Err(format!("Error verifying password: {}", e)),
        }
    }
}

impl PasswordManager<Unlocked> {
    pub fn lock(self) -> PasswordManager<Locked> {
        PasswordManager {
            master_pass_hash: self.master_pass_hash,
            passwords: self.passwords,
            encryption_key: None,
            state: PhantomData,
        }
    }

    pub fn list_passwords(&self) -> &HashMap<String, (String, String)> {
        &self.passwords
    }

    pub fn add_password(&mut self, username: String, password: String) -> Result<(), String> {
        let (ciphertext, nonce) = self.encrypt_password(&password)?;
        self.passwords.insert(username, (ciphertext, nonce));
        Ok(())
    }

    pub fn encrypt_password(&self, password: &str) -> Result<(String, String), String> {
        let key = self.encryption_key.as_ref().ok_or("PasswordManager not unlocked.".to_owned())?;
        let cipher = Aes256Gcm::new(key);

        let mut rng = OsRng;
        let mut nonce_bytes = [0u8; 12];
        rng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher.encrypt(nonce, password.as_bytes())
            .map_err(|e| format!("Encryption error: {}", e))?;

        Ok((
            general_purpose::STANDARD.encode(&ciphertext),
            general_purpose::STANDARD.encode(&nonce_bytes),
        ))
    }

    pub fn decrypt_password(&self, username: &str) -> Result<String, String> {
        let (ciphertext_b64, nonce_b64) = self.passwords.get(username)
            .ok_or(format!("Password for user '{}' not found.", username))?;

        let key = self.encryption_key.as_ref().ok_or("PasswordManager not unlocked.".to_owned())?;
        let cipher = Aes256Gcm::new(key);

        let ciphertext_bytes = general_purpose::STANDARD.decode(ciphertext_b64)
            .map_err(|e| format!("Base64 decode error (ciphertext): {}", e))?;
        let nonce_bytes = general_purpose::STANDARD.decode(nonce_b64)
            .map_err(|e| format!("Base64 decode error (nonce): {}", e))?;
        let nonce = Nonce::from_slice(&nonce_bytes);

        let plaintext_bytes = cipher.decrypt(nonce, ciphertext_bytes.as_ref())
            .map_err(|e| format!("Decryption error: {}", e))?;

        String::from_utf8(plaintext_bytes)
            .map_err(|e| format!("UTF-8 conversion error: {}", e))
    }
}

impl PasswordManager {
    pub fn new(master_pass: String) -> Result<Self, String> {
        let mut rng = rand_core::OsRng;
        let salt = SaltString::generate(&mut rng);
        let argon2 = Argon2::default();
        let master_pass_hash = argon2.hash_password(master_pass.as_bytes(), &salt)
            .map_err(|e| format!("Failed to hash master password: {}", e))?
            .to_string();

        Ok(PasswordManager {
            master_pass_hash,
            passwords: Default::default(),
            encryption_key: None,
            state: PhantomData,
        })
    }
}

fn main() {
    let _args: Vec<String> = env::args().collect();
    let data_file = "password_manager.json";

    let mut manager: Option<PasswordManager<Locked>> = None;
    let mut unlocked_manager: Option<PasswordManager<Unlocked>> = None;

    if !Path::new(data_file).exists() {
        println!("No existing password manager found. Creating a new one.");
        io::stdout().flush().unwrap();

        // Simulate "new" command flow
        print!("Enter a new master password: ");
        io::stdout().flush().unwrap();
        let mut master_pass = String::new();
        io::stdin().read_line(&mut master_pass).unwrap();
        let master_pass = master_pass.trim().to_owned();

        match PasswordManager::new(master_pass) {
            Ok(new_manager) => {
                manager = Some(new_manager);
                // New manager created, will be prompted to unlock by the main loop
            },
            Err(e) => eprintln!("Error creating new password manager: {}", e),
        }
    } else {
        let json = fs::read_to_string(data_file)
            .unwrap_or_else(|e| {
                eprintln!("Failed to read from file {}: {}", data_file, e);
                std::process::exit(1);
            });
        let loaded_manager: PasswordManager<Locked> = serde_json::from_str(&json)
            .unwrap_or_else(|e| {
                eprintln!("Failed to deserialize password manager: {}", e);
                std::process::exit(1);
            });
        manager = Some(loaded_manager);
        // New initial prompt handling
        loop {
            print!("Enter command (u - unlock/n - new/q - quit): ");
            io::stdout().flush().unwrap();
            let mut command = String::new();
            io::stdin().read_line(&mut command).unwrap();
            let command = command.trim();

            match command {
                "u" => {
                    if let Some(locked_manager) = manager.take() {
                        print!("Enter master password to unlock: ");
                        io::stdout().flush().unwrap();
                        let mut master_pass = String::new();
                        io::stdin().read_line(&mut master_pass).unwrap();
                        let master_pass = master_pass.trim().to_owned();

                        let locked_manager_clone = locked_manager.clone();
                        match locked_manager_clone.unlock(master_pass) {
                            Ok(unlocked) => {
                                unlocked_manager = Some(unlocked);
                                println!("Password manager unlocked.");
                                break; // Exit this inner loop and proceed to main loop
                            },
                            Err(e) => {
                                eprintln!("Unlock failed: {}", e);
                                manager = Some(locked_manager); // Put it back if unlock fails
                            }
                        }
                    }
                },
                "n" => {
                    println!("Creating a new password manager will overwrite the existing one. Are you sure? (y/N): ");
                    io::stdout().flush().unwrap();
                    let mut confirmation = String::new();
                    io::stdin().read_line(&mut confirmation).unwrap();
                    if confirmation.trim().to_lowercase() == "y" {
                        print!("Enter a new master password: ");
                        io::stdout().flush().unwrap();
                        let mut master_pass = String::new();
                        io::stdin().read_line(&mut master_pass).unwrap();
                        let master_pass = master_pass.trim().to_owned();

                        match PasswordManager::new(master_pass) {
                            Ok(new_manager) => {
                                manager = Some(new_manager);
                                unlocked_manager = None; // Ensure it's locked after creation
                                break; // Exit this inner loop and proceed to main loop
                            },
                            Err(e) => eprintln!("Error creating new password manager: {}", e),
                        }
                    } else {
                        println!("New manager creation cancelled.");
                    }
                },
                "q" => {
                    println!("Exiting.");
                    return; // Exit the program
                },
                _ => println!("Unknown command."),
            }
        }
    }

    loop {
        let prompt = if unlocked_manager.is_some() {
            "Enter command (l - list/a - add/q - quit): "
        } else if manager.is_some() {
            "Enter command (u - unlock/n - new/q - quit): "
        } else {
            "Enter command (new/quit): "
        };

        print!("{}", prompt);
        io::stdout().flush().unwrap();

        let mut command = String::new();
        io::stdin().read_line(&mut command).unwrap();
        let command = command.trim();

        let command = match command {
            "n" => "new",
            "u" => "unlock",
            "l" => "list",
            "a" => "add",
            "q" => "quit",
            _ => command,
        };

        match command {
            "new" => {
                if manager.is_some() || unlocked_manager.is_some() {
                    println!("Manager already exists. Please quit and restart to create a new one.");
                    continue;
                }
                print!("Enter a new master password: ");
                io::stdout().flush().unwrap();
                let mut master_pass = String::new();
                io::stdin().read_line(&mut master_pass).unwrap();
                let master_pass = master_pass.trim().to_owned();

                match PasswordManager::new(master_pass) {
                    Ok(new_manager) => {
                        manager = Some(new_manager);
                        println!("New password manager created. Please unlock.");
                    },
                    Err(e) => eprintln!("Error creating new password manager: {}", e),
                }
            },
            "unlock" => {
                if let Some(locked_manager) = manager.take() {
                    print!("Enter master password to unlock: ");
                    io::stdout().flush().unwrap();
                    let mut master_pass = String::new();
                    io::stdin().read_line(&mut master_pass).unwrap();
                    let master_pass = master_pass.trim().to_owned();

                    let locked_manager_clone = locked_manager.clone();
                    match locked_manager_clone.unlock(master_pass) {
                        Ok(unlocked) => {
                            unlocked_manager = Some(unlocked);
                            println!("Password manager unlocked.");
                        },
                        Err(e) => {
                            eprintln!("Unlock failed: {}", e);
                            manager = Some(locked_manager); // Put it back if unlock fails
                        }
                    }
                } else if unlocked_manager.is_some() {
                    println!("Manager is already unlocked.");
                } else {
                    println!("No manager to unlock. Create a new one or load from file.");
                }
            },
            "add" => {
                if let Some(ref mut um) = unlocked_manager {
                    print!("Enter username: ");
                    io::stdout().flush().unwrap();
                    let mut username = String::new();
                    io::stdin().read_line(&mut username).unwrap();
                    let username = username.trim().to_owned();

                    print!("Enter password: ");
                    io::stdout().flush().unwrap();
                    let mut password = String::new();
                    io::stdin().read_line(&mut password).unwrap();
                    let password = password.trim().to_owned();

                    match um.add_password(username, password) {
                        Ok(_) => println!("Password added."),
                        Err(e) => eprintln!("Error adding password: {}", e),
                    }
                } else {
                    println!("Manager is locked. Please unlock first.");
                }
            },
            "list" => {
                if let Some(ref um) = unlocked_manager {
                    println!("Passwords:");
                    println!("{:<20} {:<20}", "Username", "Password");
                    println!("{:-<20} {:-<20}", "", "");
                    for (username, _) in um.list_passwords() {
                        match um.decrypt_password(&username) {
                            Ok(password) => println!("{:<20} {:<20}", username, password),
                            Err(e) => eprintln!("Error decrypting password for {}: {}", username, e),
                        }
                    }
                } else {
                    println!("Manager is locked. Please unlock first.");
                }
            },
            "quit" => {
                // Autosave before exiting
                if let Some(ref um) = unlocked_manager {
                    let locked_temp = um.clone().lock(); // Clone to keep unlocked_manager for further use
                    let json = serde_json::to_string_pretty(&locked_temp)
                        .map_err(|e| format!("Failed to serialize password manager: {}", e));
                    match json.and_then(|j| fs::write(data_file, j).map_err(|e| format!("Failed to write to file {}: {}", data_file, e))) {
                        Ok(_) => println!("Password manager saved."),
                        Err(e) => eprintln!("Error saving password manager on quit: {}", e),
                    }
                } else if let Some(ref m) = manager {
                    let json = serde_json::to_string_pretty(&m)
                        .map_err(|e| format!("Failed to serialize password manager: {}", e));
                    match json.and_then(|j| fs::write(data_file, j).map_err(|e| format!("Failed to write to file {}: {}", data_file, e))) {
                        Ok(_) => println!("Password manager saved."),
                        Err(e) => eprintln!("Error saving password manager on quit: {}", e),
                    }
                }
                println!("Exiting.");
                break;
            },
            _ => println!("Unknown command."),
        }
    }
}
