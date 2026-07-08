//! Nyarl CLI — 后端调试客户端
//!
//! `nyarl cli` 启动交互式 REPL，直接调后端函数

#![allow(clippy::indexing_slicing, clippy::map_clone)]

use std::io::{self, Write, BufRead};

pub fn run(port: u16) -> Result<(), String> {
    println!("Nyarl CLI v3.0.0 — port {}", port);
    println!("Type 'help' for commands, 'quit' to exit.\n");

    let stdin = io::stdin();
    let mut stdout = io::stdout();

    loop {
        print!("nyarl> ");
        stdout.flush().map_err(|e| format!("io: {e}"))?;

        let mut line = String::new();
        stdin.lock().read_line(&mut line).map_err(|e| format!("io: {e}"))?;
        let line = line.trim().to_string();
        if line.is_empty() { continue; }

        let parts: Vec<&str> = line.splitn(2, ' ').collect();
        let cmd = parts.first().copied().unwrap_or("");
        let _arg = parts.get(1).copied().unwrap_or("");

        match cmd {
            "quit" | "exit" => {
                println!("Bye.");
                break;
            }
            "help" => {
                println!("Commands:");
                println!("  status            — Show identity, key, network status");
                println!("  send <text>       — Send message to selected room");
                println!("  history           — Load and display room history");
                println!("  rooms             — List all rooms");
                println!("  switch <idx>      — Switch to room by index");
                println!("  quit/exit         — Exit");
            }
            "" => {}
            _ => {
                println!("Unknown command: {cmd}. Type 'help'.");
            }
        }
    }

    Ok(())
}
