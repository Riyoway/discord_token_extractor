//! Discord Token Extractor
//!
//! Automatically extracts tokens from local storage of various Discord clients on Windows.
//! Supported Clients: Discord, Discord PTB, Discord Canary

mod dpapi;
mod token;

use anyhow::Result;
use token::TokenExtractor;

#[tokio::main]
async fn main() -> Result<()> {
    println!("=== Discord Token Extractor ===\n");

    let extractor = TokenExtractor::new();

    // Extract tokens from all installed Discord clients
    let tokens = extractor.extract_all_tokens()?;

    if tokens.is_empty() {
        println!("❌ No tokens found.");
        println!("\nPossible reasons:");
        println!("  - Discord is not installed");
        println!("  - You have never logged into Discord on this machine");
        println!("  - Discord has changed its storage encryption format");
        return Ok(());
    }

    println!("✅ Found {} token(s)\n", tokens.len());

    // Validate each found token
    for (i, token_info) in tokens.iter().enumerate() {
        println!("--- Token {} ---", i + 1);
        println!("Source: {}", token_info.source);

        let display_token = if token_info.token.len() > 30 {
            format!(
                "{}...{}",
                &token_info.token[..20],
                &token_info.token[token_info.token.len() - 10..]
            )
        } else {
            "🔒 [Malformed or too short]".to_string()
        };
        println!("Token: {}", display_token);

        // Validate token validity against Discord API
        match validate_token(&token_info.token).await {
            Ok(user) => {
                let name = user.global_name.unwrap_or(user.username);
                println!("✅ Active: {} ({})", name, user.id);
            }
            Err(e) => {
                println!("❌ Inactive or expired: {}", e);
            }
        }
        println!();
    }

    Ok(())
}

#[derive(Debug, serde::Deserialize)]
struct DiscordUser {
    id: String,
    username: String,
    global_name: Option<String>,
}

async fn validate_token(token: &str) -> Result<DiscordUser> {
    let client = reqwest::Client::new();
    let response = client
        .get("https://discord.com/api/v9/users/@me")
        .header("Authorization", token)
        .header(
            "User-Agent",
            "DiscordBot (https://github.com/discord-rs/discord.rs, 0.1.0)",
        )
        .send()
        .await?;

    if !response.status().is_success() {
        anyhow::bail!("API returned status {}", response.status());
    }

    let user: DiscordUser = response.json().await?;
    Ok(user)
}
