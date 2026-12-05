//! Blob object storage.
//!
//! The relay keeps blob *records* in Postgres and blob *bytes* in an object
//! store: a local directory by default, or S3-compatible storage (MinIO, R2)
//! when `BLOB_BACKEND=s3`. Either way the store only ever sees ciphertext and
//! is untrusted (THREAT-MODEL.md §2). The state flag in Postgres, not the
//! object's lifetime, enforces one-view retrieval (PROTOCOL.md 8.1).

use std::sync::Arc;

use object_store::local::LocalFileSystem;
use object_store::path::Path as ObjPath;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload};

/// Shared handle to the configured object store.
pub type BlobStore = Arc<dyn ObjectStore>;

/// A store rooted at a local directory, created if missing.
pub fn local(dir: &str) -> std::io::Result<BlobStore> {
    std::fs::create_dir_all(dir)?;
    let fs = LocalFileSystem::new_with_prefix(dir).map_err(std::io::Error::other)?;
    Ok(Arc::new(fs))
}

/// An S3-compatible store configured from the standard `AWS_*` environment
/// variables plus `S3_ENDPOINT` and `S3_BUCKET`.
pub fn s3_from_env() -> Result<BlobStore, object_store::Error> {
    let mut builder = object_store::aws::AmazonS3Builder::from_env()
        .with_bucket_name(std::env::var("S3_BUCKET").unwrap_or_else(|_| "ephemera".into()));
    if let Ok(endpoint) = std::env::var("S3_ENDPOINT") {
        builder = builder
            .with_endpoint(endpoint)
            .with_allow_http(true)
            .with_virtual_hosted_style_request(false);
    }
    Ok(Arc::new(builder.build()?))
}

/// The object path for a storage key.
pub fn path(key: &str) -> ObjPath {
    ObjPath::from(format!("blobs/{key}"))
}

/// Write bytes under `key`.
pub async fn put(store: &BlobStore, key: &str, bytes: bytes::Bytes) -> object_store::Result<()> {
    store
        .put(&path(key), PutPayload::from(bytes))
        .await
        .map(|_| ())
}

/// Read the bytes under `key`.
pub async fn get(store: &BlobStore, key: &str) -> object_store::Result<bytes::Bytes> {
    store.get(&path(key)).await?.bytes().await
}

/// Delete `key`. Deleting a missing object is not an error.
pub async fn delete(store: &BlobStore, key: &str) -> object_store::Result<()> {
    match store.delete(&path(key)).await {
        Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
        Err(e) => Err(e),
    }
}
