//! Linux global allocator selection (`mimalloc` default, optional `tikv-jemallocator`).

#[cfg(all(
    target_os = "linux",
    feature = "mimalloc-alloc",
    not(feature = "jemalloc-alloc")
))]
#[global_allocator]
static GLOBAL_ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(all(target_os = "linux", feature = "jemalloc-alloc"))]
#[global_allocator]
static GLOBAL_ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// Returns the compile-time active global allocator identifier.
pub fn active_allocator_name() -> &'static str {
    #[cfg(all(
        target_os = "linux",
        feature = "mimalloc-alloc",
        not(feature = "jemalloc-alloc")
    ))]
    {
        "mimalloc"
    }
    #[cfg(all(target_os = "linux", feature = "jemalloc-alloc"))]
    {
        "jemalloc"
    }
    #[cfg(not(all(
        target_os = "linux",
        any(feature = "mimalloc-alloc", feature = "jemalloc-alloc")
    )))]
    {
        "system"
    }
}
