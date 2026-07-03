# Discord Token Extractor

A robust, efficient, and lightweight Rust utility designed to automatically extract and validate Discord authentication tokens from local Chromium storage databases on Windows.

> [!WARNING]
> This utility is designed strictly for authorized security auditing, system diagnostics, and educational purposes. Do not run this program on devices without explicit authorization from the owner, and never expose or share authorization tokens publicly.

## Features

- **Multi-Client Detection**: Scans directories for standard Discord, Discord Public Test Build (PTB), and Discord Canary.
- **DPAPI Decryption**: Decrypts the master key from the Chromium-based `Local State` file using the Windows Data Protection API (DPAPI).
- **Safe Database Access**: Prevents file access locks by copying active LevelDB files to a temporary directory before scanning.
- **Regex Extraction**: Employs robust pattern matching to identify both legacy plain-text tokens and modern AES-GCM encrypted tokens.
- **Verification Engine**: Validates retrieved tokens directly against the Discord API to query and return account status (Username, ID, and Global Name).
- **Secure Display**: Masked token presentation in logs to prevent accidental exposure of raw tokens in console logs.

## Security Architecture

The utility uses a modern security workflow to safely access Discord storage:

```mermaid
graph TD
    A[Start Extractor] --> B{Check Installed Clients}
    B -- Found --> C[Read Local State JSON]
    B -- Not Found --> End[Skip Client]
    C --> D[Decode Base64 Master Key]
    D --> E[Decrypt Master Key via Windows DPAPI]
    E --> F[Copy LevelDB Files to Temp Directory]
    F --> G[Scan LevelDB Binary Content via Regex]
    G --> H[Decrypt Encrypted Token via AES-256-GCM]
    H --> I[Validate Token via Discord API]
    I --> J[Display Masked Results]
```

## Getting Started

### Prerequisites

- **Operating System**: Windows (required for DPAPI interoperability).
- **Rust Toolchain**: Rust 1.70.0 or later (installed via [rustup](https://rustup.rs/)).

### Installation

Clone the repository and build the binary:

```bash
git clone https://github.com/your-username/discord_token_extractor.git
cd discord_token_extractor
cargo build --release
```

### Usage

Run the compiled executable to perform extraction:

```bash
cargo run --release
```

The output will display the detected Discord instances, retrieve any found tokens, mask them, and verify whether they are active:

```text
=== Discord Token Extractor ===

🔍 Scanning Discord...
   → Found 1 token(s)
⏭️  Discord PTB is not installed.
⏭️  Discord Canary is not installed.

✅ Found 1 token(s)

--- Token 1 ---
Source: Discord
Token: mfa.abc123xyz...9876543210
✅ Active: JohnDoe (123456789012345678)
```

## Project Structure

- `src/main.rs`: Entry point. Coordinates extraction, secure token masking, and Discord API validation.
- `src/token.rs`: Core engine. Manages file system scanning, LevelDB copying, regex matching, and token decryption.
- `src/dpapi.rs`: FFI bindings and thin wrapper over Windows API (`CryptUnprotectData`).

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
