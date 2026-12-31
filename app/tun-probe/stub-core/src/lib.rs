pub mod outbound {
    use async_trait::async_trait;

    #[async_trait]
    pub trait Outbound: Send + Sync {
        async fn connect_tcp(&self, target: &str) -> Result<(), String>;
    }
}
