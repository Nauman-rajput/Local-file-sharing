mod app;
mod domains;
mod infrastructure;
mod shared;

#[cfg(test)]
mod tests;

#[tokio::main]
async fn main() {
    app::bootstrap::run().await;
}
