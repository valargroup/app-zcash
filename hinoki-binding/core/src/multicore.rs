//! What the prover takes from halo2's `multicore` module, on the device's one core.

/// The device runs one thread.
pub fn current_num_threads() -> usize {
    1
}

/// Halo2's name for a reduction that std's and rayon's iterators share.
pub(crate) trait TheBestReduce: Iterator + Sized {
    /// [`Iterator::reduce`].
    fn the_best_reduce(
        self,
        _identity: impl Fn() -> Self::Item,
        op: impl Fn(Self::Item, Self::Item) -> Self::Item,
    ) -> Option<Self::Item> {
        self.reduce(op)
    }
}

impl<I: Iterator> TheBestReduce for I {}

/// The parts of rayon's prelude the prover uses, run in order.
pub(crate) mod prelude {
    use core::slice::ChunksExact;

    /// Rayon's `IntoParallelIterator`.
    pub(crate) trait IntoParallelIterator: IntoIterator + Sized {
        /// Iterates in order.
        fn into_par_iter(self) -> Self::IntoIter {
            self.into_iter()
        }
    }

    impl<I: IntoIterator> IntoParallelIterator for I {}

    /// Rayon's `ParallelSlice`.
    pub(crate) trait ParallelSlice<T> {
        /// [`slice::chunks_exact`].
        fn par_chunks_exact(&self, size: usize) -> ChunksExact<'_, T>;
    }

    impl<T> ParallelSlice<T> for [T] {
        fn par_chunks_exact(&self, size: usize) -> ChunksExact<'_, T> {
            self.chunks_exact(size)
        }
    }

    /// Rayon's `par_iter_mut`, for the hash batches of a 64-bit Arm host.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) trait IntoParallelRefMutIterator<T> {
        /// [`slice::iter_mut`].
        fn par_iter_mut(&mut self) -> core::slice::IterMut<'_, T>;
    }

    #[cfg(not(target_arch = "wasm32"))]
    impl<T> IntoParallelRefMutIterator<T> for [T] {
        fn par_iter_mut(&mut self) -> core::slice::IterMut<'_, T> {
            self.iter_mut()
        }
    }
}
