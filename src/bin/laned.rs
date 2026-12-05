#[tokio::main]
async fn main() {
    if let Err(e) = lane::daemon::run().await {
        eprintln!("laned: {e:#}");
        std::process::exit(1);
    }
}
