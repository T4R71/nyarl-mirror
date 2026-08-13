const DEFAULT_RELAY_PORT: u16 = 9000;

enum RelayMode {
    Manager {
        port: u16,
    },
    RoomProcess {
        port: u16,
        room_id_hex: String,
        config_json: String,
    },
}

fn parse_port(value: &str) -> Result<u16, String> {
    let port = value
        .parse::<u16>()
        .map_err(|_| "port must be an integer between 1 and 65535".to_owned())?;
    if port == 0 {
        return Err("port must be between 1 and 65535".into());
    }
    Ok(port)
}

fn parse_args() -> Result<RelayMode, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [] => Ok(RelayMode::Manager {
            port: DEFAULT_RELAY_PORT,
        }),
        [flag, port] if flag == "--port" => Ok(RelayMode::Manager {
            port: parse_port(port)?,
        }),
        [flag, port, room_id_hex] if flag == "--room-process" => {
            Ok(RelayMode::RoomProcess {
                port: parse_port(port)?,
                room_id_hex: room_id_hex.clone(),
                config_json: String::new(),
            })
        }
        [flag, port, room_id_hex, config_json] if flag == "--room-process" => {
            Ok(RelayMode::RoomProcess {
                port: parse_port(port)?,
                room_id_hex: room_id_hex.clone(),
                config_json: config_json.clone(),
            })
        }
        _ => Err(
            "usage: nyarl-relay [--port PORT]\n       nyarl-relay --room-process PORT ROOM_ID [CONFIG]"
                .into(),
        ),
    }
}

fn main() {
    nyarl::network::secure::secure_init();

    let mode = match parse_args() {
        Ok(mode) => mode,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("cannot create relay runtime: {error}");
            std::process::exit(1);
        }
    };

    let result = match mode {
        RelayMode::Manager { port } => runtime.block_on(nyarl::network::relay::run_manager(port)),
        RelayMode::RoomProcess {
            port,
            room_id_hex,
            config_json,
        } => {
            runtime.block_on(nyarl::network::relay::room::run_room_process(
                port,
                &room_id_hex,
                &config_json,
            ));
            Ok(())
        }
    };

    if let Err(error) = result {
        eprintln!("relay failed: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::parse_port;

    #[test]
    fn relay_port_rejects_zero_and_out_of_range_values() {
        assert!(parse_port("0").is_err());
        assert!(parse_port("65536").is_err());
        assert_eq!(parse_port("9000").unwrap(), 9000);
    }
}
