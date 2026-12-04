
use clap::Parser;

#[derive(Debug, Clone, Default, Parser)]
#[command(
    name = "pocsuite-rust",
    version,
    about = "Remote vulnerability testing framework with POC engine — port of Pocsuite3"
)]
pub struct CliArgs {
    /// Target URL
    #[arg(short = 'u', long)]
    pub url: Option<String>,

    /// Target from file
    #[arg(short = 'f', long)]
    pub input_file: Option<String>,

    /// POC module name
    #[arg(short = 'm', long)]
    pub module: Option<String>,

    /// List available POCs
    #[arg(short = 'l', long)]
    pub list: bool,

    /// Data for the POC
    #[arg(short = 'd', long)]
    pub data: Option<String>,

    /// Output file
    #[arg(short = 'o', long)]
    pub output: Option<String>,

    /// JSON output
    #[arg(long)]
    pub json: bool,

    /// Verbose
    #[arg(short = 'v', long)]
    pub verbose: bool,

    /// Timeout in seconds
    #[arg(long, default_value_t = 10)]
    pub timeout: u64,

    /// Threads
    #[arg(short = 't', long, default_value_t = 5)]
    pub threads: usize,

    /// User-Agent
    #[arg(short = 'a', long)]
    pub user_agent: Option<String>,
}

impl CliArgs {
    pub fn get_targets(&self) -> Vec<String> {
        let mut targets = Vec::new();
        if let Some(ref url) = self.url {
            targets.push(url.clone());
        }
        if let Some(ref file) = self.input_file {
            if let Ok(content) = std::fs::read_to_string(file) {
                for line in content.lines() {
                    let line = line.trim();
                    if !line.is_empty() && !line.starts_with('#') {
                        targets.push(line.to_string());
                    }
                }
            }
        }
        targets
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_get_targets_single() {
        let args = CliArgs {
            url: Some("http://example.com".to_string()),
            ..Default::default()
        };
        assert_eq!(args.get_targets().len(), 1);
    }
}
