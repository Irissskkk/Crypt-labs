#include "test_rbtree_allocator.h"
#include <iostream>
#include <cstdlib>

RedBlackTreeAllocator::RedBlackTreeAllocator() 
    : root(nullptr), totalAllocated(0) {
}

RedBlackTreeAllocator::~RedBlackTreeAllocator() {
    // Cleanup implementation
}

void* RedBlackTreeAllocator::allocate(size_t size) {
    void* memory = malloc(size);
    if (memory) {
        totalAllocated += size;
    }
    return memory;
}

void RedBlackTreeAllocator::deallocate(void* ptr) {
    free(ptr);
}

size_t RedBlackTreeAllocator::getAllocatedSize() const {
    return totalAllocated;
}