// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//! `sentinel-sim`: runs a mesh scenario and prints a JSON report.
//!
//! Usage: `sentinel-sim [--preset NAME] [--nodes N] [--duration S] [--seed X]
//! [--range M] [--loss P] [--messages N] [--fake-alert N] [--tamper N]
//! [--flood N] [--replay N] [--blackhole N]`
//!
//! Presets: `baseline`, `adversarial`, `dense-city`, `sparse-rural`.

use sentinel_sim::{Attackers, Config, Sim};

fn preset(name: &str) -> Option<Config> {
    let base = Config::default();
    Some(match name {
        "baseline" => base,
        "adversarial" => Config {
            attackers: Attackers {
                fake_alert: 5,
                tamper: 10,
                flood: 5,
                replay: 5,
                blackhole: 10,
            },
            ..base
        },
        "dense-city" => Config {
            nodes: 500,
            width_m: 1000.0,
            height_m: 1000.0,
            ..base
        },
        "sparse-rural" => Config {
            nodes: 150,
            width_m: 4000.0,
            height_m: 4000.0,
            duration_s: 4 * 3600,
            ..base
        },
        _ => return None,
    })
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cfg = Config::default();
    let mut i = 0;
    while i < args.len() {
        let (k, v) = (
            args[i].as_str(),
            args.get(i + 1).map(String::as_str).unwrap_or(""),
        );
        let num = |s: &str| s.parse::<f64>().unwrap_or_else(|_| usage(k));
        match k {
            "--preset" => cfg = preset(v).unwrap_or_else(|| usage(k)),
            "--nodes" => cfg.nodes = num(v) as usize,
            "--duration" => cfg.duration_s = num(v) as u64,
            "--seed" => cfg.seed = num(v) as u64,
            "--range" => cfg.range_m = num(v),
            "--loss" => cfg.loss = num(v),
            "--messages" => cfg.messages = num(v) as usize,
            "--copies" => cfg.spray_copies = num(v) as u16,
            "--width" => {
                cfg.width_m = num(v);
                cfg.height_m = num(v);
            }
            "--fake-alert" => cfg.attackers.fake_alert = num(v) as usize,
            "--tamper" => cfg.attackers.tamper = num(v) as usize,
            "--flood" => cfg.attackers.flood = num(v) as usize,
            "--replay" => cfg.attackers.replay = num(v) as usize,
            "--blackhole" => cfg.attackers.blackhole = num(v) as usize,
            _ => usage(k),
        }
        i += 2;
    }
    let report = Sim::new(cfg.clone()).run();
    let out = serde_json::json!({ "config": cfg, "report": report });
    match serde_json::to_string_pretty(&out) {
        Ok(s) => println!("{s}"),
        Err(_) => std::process::exit(1),
    }
}

fn usage<T>(arg: &str) -> T {
    eprintln!("sentinel-sim: invalid argument {arg}; see the source header for usage");
    std::process::exit(2)
}
