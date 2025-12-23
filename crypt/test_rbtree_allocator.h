#ifndef TEST_RBTREE_ALLOCATOR_H
#define TEST_RBTREE_ALLOCATOR_H

#include <memory>
#include <cstddef>

class RedBlackTreeAllocator {
private:
    struct Node {
        void* data;
        bool isRed;
        Node* left;
        Node* right;
        Node* parent;
    };
    
    Node* root;
    size_t totalAllocated;
    
public:
    RedBlackTreeAllocator();
    ~RedBlackTreeAllocator();
    
    void* allocate(size_t size);
    void deallocate(void* ptr);
    size_t getAllocatedSize() const;
};

#endif