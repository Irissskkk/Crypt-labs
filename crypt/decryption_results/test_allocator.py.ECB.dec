#!/usr/bin/env python3
"""
Test script for Red-Black Tree Allocator
Confidential testing framework
"""

import sys

class MemoryBlock:
    def __init__(self, size):
        self.size = size
        self.data = bytearray(size)

def test_allocation():
    blocks = []
    for i in range(100):
        block = MemoryBlock(1024 * (i + 1))
        blocks.append(block)
    return blocks

if __name__ == "__main__":
    test_allocation()
