
use clap::Parser;
use pocsuite_rust::cli::CliArgs;
use pocsuite_rust::poc_engine::{PocEngine, list_pocs, PocResult};
use pocsuite_rust::output::{format_json, format_plain, format_summary};
use std::collections::HashMap;


#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = CliArgs::parse();
    
    if args.list {
        println!("{:<40} {:<50} {}", "NAME", "DESCRIPTION", "SEVERITY");
        println!("{}", "-".repeat(100));
        for (name, desc, sev) in list_pocs() {
            println!("{:<40} {:<50} {}", name, desc, sev);
        }
        return Ok(());
    }
    
    let module = match &args.module {
        Some(m) => m.clone(),
        None => {
            println!("pocsuite-rust: remote vulnerability testing framework");
            println!("Usage: pocsuite-rust -u <url> -m <module> [options]");
            println!("Use -l to list available POCs");
            return Ok(());
        }
    };
    
    let targets = args.get_targets();
    if targets.is_empty() {
        println!("No targets specified. Use -u <url> or -f <file>");
        return Ok(());
    }
    
    if args.verbose {
        eprintln!("[*] Target(s): {}", targets.len());
        eprintln!("[*] POC: {}", module);
        eprintln!("[*] Threads: {}", args.threads);
    }
    
    let engine = PocEngine::new(args.timeout, args.user_agent.as_deref());
    
    let mut data = HashMap::new();
    if let Some(ref d) = args.data {
        for pair in d.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                data.insert(k.to_string(), v.to_string());
            }
        }
    }
    
    let mut results: Vec<PocResult> = Vec::new();
    
    for target in &targets {
        match engine.execute(&module, target, &data).await {
            Ok(result) => {
                if args.json {
                    println!("{}", format_json(&result));
                } else {
                    println!("{}", format_plain(&result));
                }
                results.push(result);
            }
            Err(e) => {
                let result = PocResult {
                    poc_name: module.clone(),
                    target: target.clone(),
                    success: false,
                    severity: "Error".into(),
                    detail: format!("Error: {}", e),
                    response_status: None,
                };
                if args.json {
                    println!("{}", format_json(&result));
                } else {
                    println!("{}", format_plain(&result));
                }
                results.push(result);
            }
        }
    }
    
    println!("{}", format_summary(&results));
    
    if let Some(ref file) = args.output {
        let output: Vec<String> = results.iter().map(|r| {
            if args.json { format_json(r) } else { format_plain(r) }
        }).collect();
        std::fs::write(file, output.join("\n") + "\n")?;
    }
    
    Ok(())
}
