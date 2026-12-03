use std::net::{Ipv4Addr, SocketAddr};

const DEFAULT_RELAY_PORT: u16 = 9000;

enum RelayMode {
    Board { bind: SocketAddr },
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
        [flag] if flag == "--board" => Ok(RelayMode::Board {
            bind: (Ipv4Addr::LOCALHOST, DEFAULT_RELAY_PORT).into(),
        }),
        [flag, value] if flag == "--board" => {
            let bind = if value.contains(':') {
                let address: SocketAddr = value
                    .parse()
                    .map_err(|_| "expected IP:PORT or [IPv6]:PORT")?;
                if address.port() == 0 {
                    return Err("port must be between 1 and 65535".into());
                }
                address
            } else {
                (Ipv4Addr::LOCALHOST, parse_port(value)?).into()
            };
            Ok(RelayMode::Board { bind })
        }
        [] => Ok(RelayMode::Board {
            bind: (Ipv4Addr::LOCALHOST, DEFAULT_RELAY_PORT).into(),
        }),
        _ => Err("usage: nyarl-relay [--data-root PATH] --board [PORT|IP:PORT]".into()),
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

const USAGE: &str = concat!(
    "usage: nyarl-relay [--data-root PATH] --board [PORT|IP:PORT]",
    "\n  --data-root PATH  data root directory",
    "\n  --version         print version and exit",
    "\n  --help            print this help and exit\n",
);

fn print_version_or_help(args: &[String]) -> bool {
    for arg in args {
        match arg.as_str() {
            "--version" => {
                println!("nyarl {}", env!("CARGO_PKG_VERSION"));
                return true;
            }
            "--help" => {
                print!("{USAGE}");
                return true;
            }
            _ => {}
        }
    }
    false
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if print_version_or_help(&args) {
        return;
    }
    nyarl::network::secure::secure_init();

    // 数据根先装好：中继证书身份与房间数据都跟着它走。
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
        RelayMode::Board { bind } => runtime.block_on(nyarl::network::board::serve_at(bind)),
    };

    if let Err(error) = result {
        eprintln!("relay failed: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_args, parse_port, split_data_root, RelayMode};

    #[test]
    fn board_listener_preserves_loopback_and_accepts_explicit_network_interfaces() {
        for (value, expected) in [
            ("9000", "127.0.0.1:9000"),
            ("0.0.0.0:9111", "0.0.0.0:9111"),
            ("[::1]:9000", "[::1]:9000"),
        ] {
            let RelayMode::Board { bind } = parse_args(&["--board".into(), value.into()]).unwrap();
            assert_eq!(bind.to_string(), expected);
        }
        assert!(parse_args(&["--board".into(), "0.0.0.0:0".into()]).is_err());
    }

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
            "--board".to_owned(),
            "9100".to_owned(),
        ];
        let (root, rest) = split_data_root(args).expect("split data root");
        assert_eq!(root, Some(std::path::PathBuf::from("D:/relay-root")));
        assert_eq!(rest, vec!["--board".to_owned(), "9100".to_owned()]);

        let (root, rest) = split_data_root(vec!["--data-root=D:/inline".to_owned()])
            .expect("split inline data root");
        assert_eq!(root, Some(std::path::PathBuf::from("D:/inline")));
        assert!(rest.is_empty());

        assert!(split_data_root(vec!["--data-root".to_owned()]).is_err());
    }
}
