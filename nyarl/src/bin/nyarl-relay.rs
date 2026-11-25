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

fn parse_args(args: &[String]) -> Result<RelayMode, String> {
    match args {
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
            "usage: nyarl-relay [--data-root PATH] [--port PORT]\n       \
             nyarl-relay [--data-root PATH] --room-process PORT ROOM_ID [CONFIG]"
                .into(),
        ),
    }
}

/// 从参数里取出 `--data-root PATH` / `--data-root=PATH`，其余参数按原顺序返回。
fn split_data_root(args: Vec<String>) -> Result<(Option<std::path::PathBuf>, Vec<String>), String> {
    let mut root = None;
    let mut rest = Vec::with_capacity(args.len());
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if let Some(value) = arg.strip_prefix("--data-root=") {
            if value.is_empty() {
                return Err("--data-root requires a path".into());
            }
            root = Some(std::path::PathBuf::from(value));
        } else if arg == "--data-root" {
            let value = iter.next().ok_or("--data-root requires a path")?;
            root = Some(std::path::PathBuf::from(value));
        } else {
            rest.push(arg);
        }
    }
    Ok((root, rest))
}

fn main() {
    nyarl::network::secure::secure_init();

    // 数据根先装好：relay 的长期身份密钥跟它走，房间子进程从环境继承同一个根。
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (data_root_arg, args) = match split_data_root(args) {
        Ok(split) => split,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };
    let root = nyarl::brand::resolve_data_root(data_root_arg);
    nyarl::brand::set_data_root(&root);
    std::env::set_var(nyarl::brand::DATA_ROOT_ENV, &root);

    let mode = match parse_args(&args) {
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
    use super::{parse_port, split_data_root};

    #[test]
    fn relay_port_rejects_zero_and_out_of_range_values() {
        assert!(parse_port("0").is_err());
        assert!(parse_port("65536").is_err());
        assert_eq!(parse_port("9000").unwrap(), 9000);
    }

    #[test]
    fn data_root_flag_is_split_out_of_the_relay_arguments() {
        let args = vec![
            "--data-root".to_owned(),
            "D:/relay-root".to_owned(),
            "--port".to_owned(),
            "9100".to_owned(),
        ];
        let (root, rest) = split_data_root(args).expect("split data root");
        assert_eq!(root, Some(std::path::PathBuf::from("D:/relay-root")));
        assert_eq!(rest, vec!["--port".to_owned(), "9100".to_owned()]);

        let (root, rest) = split_data_root(vec!["--data-root=D:/inline".to_owned()])
            .expect("split inline data root");
        assert_eq!(root, Some(std::path::PathBuf::from("D:/inline")));
        assert!(rest.is_empty());

        assert!(split_data_root(vec!["--data-root".to_owned()]).is_err());
    }
}
