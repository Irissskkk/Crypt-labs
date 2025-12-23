#include <iostream>
#include "rbtree_allocator.h"

int main() {
    RedBlackTreeAllocator allocator;
    void* ptr = allocator.allocate(1024);
    std::cout << "Memory allocated at: " << ptr << std::endl;
    allocator.deallocate(ptr);
    return 0;
}
