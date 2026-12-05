use anyhow::{bail, Context, Result};
use std::process::{Command, Output};

pub fn run(program: &str, args: &[&str]) -> Result<Output> {
    Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("running {program} {}", args.join(" ")))
}

pub fn stdout(program: &str, args: &[&str]) -> Result<String> {
    let out = run(program, args)?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
                bail!("{program} {} failed: {}", args.join(" "), err.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn check(program: &str, args: &[&str]) -> Result<()> {
    let out = run(program, args)?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
                bail!("{program} {} failed: {}", args.join(" "), err.trim());
    }
    Ok(())
}

pub fn try_run(program: &str, args: &[&str]) -> bool {
    run(program, args)
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn json(program: &str, args: &[&str]) -> Result<serde_json::Value> {
    let text = stdout(program, args)?;
    serde_json::from_str(&text).with_context(|| format!("parsing JSON from {program} {}", args.join(" ")))
}
