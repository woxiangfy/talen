use talen::{Variant, main_with_variant};

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    main_with_variant(Variant::Full).await
}
