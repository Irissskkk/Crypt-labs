#ifndef RBTREE_ALLOCATOR_H
#define RBTREE_ALLOCATOR_H

class RedBlackTreeAllocator {
private:
    struct Node {
        void* memory_block;
        size_t size;
        bool is_allocated;
        bool color; // RED/BLACK
        Node* left, *right, *parent;
    };

    Node* root;

public:
    RedBlackTreeAllocator();
    ~RedBlackTreeAllocator();
    void* allocate(size_t size);
    void deallocate(void* ptr);
    void printMemoryMap() const;
};

#endif
