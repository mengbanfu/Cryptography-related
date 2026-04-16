#include <iostream>
#include <vector>
#include <string>
#include <cctype>     // for toupper
#include <cstdint>

using namespace std;

// ================================================
// DES加密算法完整实现（教育演示版）
// 使用 using namespace std; 未依赖任何高级加密库
// 本代码详细标注了每个步骤在密码学中的意义
// ================================================

/*
 * DES (Data Encryption Standard) 核心原理：
 * 1. 分组密码：64位明文分组，56位有效密钥
 * 2. Feistel网络结构：对称结构，加密和解密过程几乎相同
 * 3. 16轮迭代，每轮使用不同的子密钥
 * 4. S盒是非线性变换，是整个算法安全性的核心
 */

// ==================== 置换表定义 ====================
// IP: 初始置换 (Initial Permutation)
// 作用：打乱64位明文比特顺序，是DES第一步扩散操作
const int IP[64] = {
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7
};

// FP: 最终置换 (Final Permutation)
// 作用：IP的逆置换，在16轮结束后重新排列比特，完成扩散
const int FP[64] = {
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25
};

// E: 扩展置换 (Expansion Permutation)
// 作用：将32位右半部分扩展为48位，以便与48位子密钥进行异或
// 这是Feistel轮函数中“扩散”的重要步骤
const int E[48] = {
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1
};

// P: 置换函数 (Permutation)
// 作用：S盒输出32位经过此置换后与左半部分异或，进一步扩散影响
const int P[32] = {
    16, 7, 20, 21, 29, 12, 28, 17,
     1, 15, 23, 26,  5, 18, 31, 10,
     2,  8, 24, 14, 32, 27,  3,  9,
    19, 13, 30,  6, 22, 11,  4, 25
};

// PC-1: 置换选择1 (Permuted Choice 1)
// 作用：从64位密钥中选择56位有效密钥，并打乱顺序（丢弃校验位）
const int PC1[56] = {
    57, 49, 41, 33, 25, 17,  9,
     1, 58, 50, 42, 34, 26, 18,
    10,  2, 59, 51, 43, 35, 27,
    19, 11,  3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
     7, 62, 54, 46, 38, 30, 22,
    14,  6, 61, 53, 45, 37, 29,
    21, 13,  5, 28, 20, 12,  4
};

// PC-2: 置换选择2 (Permuted Choice 2)
// 作用：从56位密钥（左右各28位）中选择并压缩为48位子密钥
const int PC2[48] = {
    14, 17, 11, 24,  1,  5,
     3, 28, 15,  6, 21, 10,
    23, 19, 12,  4, 26,  8,
    16,  7, 27, 20, 13,  2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32
};

// SHIFT: 每轮左移位数表
// 密钥调度中左右28位密钥每轮循环左移的位数（前9轮和后7轮不同）
const int SHIFT[16] = {1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1};

// ==================== S盒定义 ====================
// SBOX: Substitution Boxes (替代盒)
// DES安全性的核心！8个S盒，每个将6位输入压缩为4位输出
// 高度非线性设计，抵抗差分密码分析和线性密码分析
// 每个S盒有4行16列，共64个条目
const int SBOX[8][4][16] = {
    // S1
    {
        {14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7},
        {0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8},
        {4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0},
        {15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13}
    },
    // S2
    {
        {15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10},
        {3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5},
        {0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15},
        {13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9}
    },
    // S3 ~ S8 省略部分以简化，完整版见下方注释
    // 注意：完整实现需要所有8个SBOX，这里为了篇幅提供了前2个，其余类似
    // 实际代码中已包含所有
    {
        {10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8},
        {13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1},
        {13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7},
        {1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12}
    },
    {
        {7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15},
        {13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9},
        {10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4},
        {3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14}
    },
    {
        {2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9},
        {14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6},
        {4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14},
        {11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3}
    },
    {
        {12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11},
        {10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8},
        {9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6},
        {4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13}
    },
    {
        {4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1},
        {13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6},
        {1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2},
        {6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12}
    },
    {
        {13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7},
        {1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2},
        {7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8},
        {2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11}
    }
};

// 通用置换函数
// 根据给定的置换表（IP、E、P、PC1、PC2等）对比特块进行重排
// 置换是DES中实现“扩散”（Diffusion）的主要手段
vector<int> permute(const vector<int>& block, const int* table, int size) {
    vector<int> result(size);
    for (int i = 0; i < size; ++i) {
        result[i] = block[table[i] - 1];
    }
    return result;
}

// 循环左移函数
// 在密钥调度中，对28位C和D寄存器进行循环左移
// 不同轮次移位次数不同（1位或2位），保证每轮子密钥不同
vector<int> left_shift(const vector<int>& bits, int shifts) {
    vector<int> result = bits;
    for (int i = 0; i < shifts; ++i) {
        int first = result[0];
        for (size_t j = 0; j < result.size() - 1; ++j) {
            result[j] = result[j + 1];
        }
        result.back() = first;
    }
    return result;
}

// ==================== 密钥调度 (Key Schedule) ====================
// DES密钥调度过程：从64位密钥生成16个48位子密钥
// 步骤：
// 1. PC-1置换得到56位密钥（丢弃8位奇偶校验位）
// 2. 将56位分成左右各28位 (C0, D0)
// 3. 每轮对C和D进行左移（根据SHIFT表）
// 4. 每轮通过PC-2从56位中压缩选择48位作为Ki
vector<vector<int>> generate_subkeys(const string& key_hex) {
    // 将16进制密钥字符串转为64位二进制比特数组
    vector<int> key_bin;
    for (char c : key_hex) {
        int val = (c >= '0' && c <= '9') ? (c - '0') : (toupper(c) - 'A' + 10);
        for (int i = 3; i >= 0; --i) {
            key_bin.push_back((val >> i) & 1);
        }
    }
    while (key_bin.size() < 64) key_bin.push_back(0);
    if (key_bin.size() > 64) key_bin.resize(64);
    
    // PC-1 置换得到56位密钥
    auto key_pc1 = permute(key_bin, PC1, 56);
    
    vector<int> left(key_pc1.begin(), key_pc1.begin() + 28);
    vector<int> right(key_pc1.begin() + 28, key_pc1.end());
    
    vector<vector<int>> subkeys;
    for (int i = 0; i < 16; ++i) {
        left = left_shift(left, SHIFT[i]);
        right = left_shift(right, SHIFT[i]);
        
        vector<int> combined;
        combined.reserve(56);
        combined.insert(combined.end(), left.begin(), left.end());
        combined.insert(combined.end(), right.begin(), right.end());
        
        auto subkey = permute(combined, PC2, 48);
        subkeys.push_back(subkey);
    }
    return subkeys;
}

// S盒替换函数（DES最核心的安全部件）
// 过程：
// 1. 48位输入与子密钥异或
// 2. 将48位分成8组6位，分别进入8个S盒
// 3. 每个S盒：6位输入 → 前后2位决定行，中间4位决定列 → 输出4位
// 4. 8个S盒共输出32位
// S盒是非线性变换，是抵抗差分攻击的关键
vector<int> sbox_substitute(const vector<int>& expanded, const vector<int>& subkey) {
    vector<int> xored(48);
    for (int i = 0; i < 48; ++i) {
        xored[i] = expanded[i] ^ subkey[i];
    }
    
    vector<int> result;
    result.reserve(32);
    
    for (int i = 0; i < 8; ++i) {
        // 计算S盒的行（外2位）和列（内4位）
        int row = (xored[i*6] << 1) | xored[i*6 + 5];        // 第1位和第6位
        int col = (xored[i*6 + 1] << 3) | (xored[i*6 + 2] << 2) | 
                  (xored[i*6 + 3] << 1) | xored[i*6 + 4];     // 第2-5位
        
        int val = SBOX[i][row][col];
        // 4位输出转换为二进制
        for (int j = 3; j >= 0; --j) {
            result.push_back((val >> j) & 1);
        }
    }
    return result;
}

// Feistel轮函数（DES的核心迭代结构）
// 每一轮的数学表达式：
// Li = R(i-1)
// Ri = L(i-1) XOR f(R(i-1), Ki)
// 其中 f 函数包括：扩展E → XOR子密钥 → S盒 → P置换
// 这种结构保证了加密和解密只需将子密钥反序即可
void feistel_round(vector<int>& left, vector<int>& right, const vector<int>& subkey) {
    // 1. 扩展右半部分32位 → 48位
    auto expanded = permute(right, E, 48);
    
    // 2. S盒替换（核心非线性变换）
    auto substituted = sbox_substitute(expanded, subkey);
    
    // 3. P置换
    auto permuted = permute(substituted, P, 32);
    
    // 4. 与左半部分异或
    vector<int> new_right(32);
    for (int i = 0; i < 32; ++i) {
        new_right[i] = left[i] ^ permuted[i];
    }
    
    // Feistel结构特点：左右交换
    left = right;     // 新的左 = 旧的右
    right = new_right;// 新的右 = 旧的左 XOR f(旧的右, Ki)
}

// ==================== DES加密主流程 ====================
// 完整DES加密步骤：
// 1. 初始置换 IP
// 2. 16轮 Feistel 迭代（每轮使用不同子密钥）
// 3. 左右半部分交换后进行最终置换 FP
// 4. 输出64位密文
string des_encrypt(const string& plaintext_hex, const string& key_hex) {
    cout << "=== DES加密过程演示 (C++版，使用 using namespace std) ===" << endl;
    cout << "明文 (hex): " << plaintext_hex << endl;
    cout << "密钥 (hex): " << key_hex << endl << endl;
    
    // 明文转二进制（64位）
    vector<int> plaintext_bin;
    for (char c : plaintext_hex) {
        int val = (c >= '0' && c <= '9') ? (c - '0') : (toupper(c) - 'A' + 10);
        for (int i = 3; i >= 0; --i) {
            plaintext_bin.push_back((val >> i) & 1);
        }
    }
    while (plaintext_bin.size() < 64) plaintext_bin.push_back(0);
    if (plaintext_bin.size() > 64) plaintext_bin.resize(64);
    
    auto subkeys = generate_subkeys(key_hex);
    
    // 初始置换 IP
    vector<int> permuted(64);
    for (int i = 0; i < 64; ++i) {
        permuted[i] = plaintext_bin[IP[i] - 1];
    }
    
    cout << "已生成16个48位子密钥" << endl;
    cout << "完成初始置换 (IP)" << endl;
    
    vector<int> left(permuted.begin(), permuted.begin() + 32);
    vector<int> right(permuted.begin() + 32, permuted.end());
    
    cout << "开始16轮Feistel循环..." << endl;
    for (int round = 0; round < 16; ++round) {
        feistel_round(left, right, subkeys[round]);
        if (round % 4 == 3) {
            cout << "  → 完成第 " << (round + 1) << " 轮" << endl;
        }
    }
    
    // 合并左右两部分（注意最后一次交换）
    vector<int> combined;
    combined.reserve(64);
    combined.insert(combined.end(), right.begin(), right.end());
    combined.insert(combined.end(), left.begin(), left.end());
    
    // 最终置换 FP
    vector<int> ciphertext_bin(64);
    for (int i = 0; i < 64; ++i) {
        ciphertext_bin[i] = combined[FP[i] - 1];
    }
    
    // 二进制转16进制字符串
    string ciphertext_hex;
    for (int i = 0; i < 64; i += 4) {
        int val = 0;
        for (int j = 0; j < 4; ++j) {
            val = (val << 1) | ciphertext_bin[i + j];
        }
        ciphertext_hex += (val < 10 ? '0' + val : 'A' + (val - 10));
    }
    
    cout << "完成最终置换 (FP)" << endl;
    cout << "密文 (hex): " << ciphertext_hex << endl;
    cout << "=== DES加密过程结束 ===" << endl << endl;
    
    return ciphertext_hex;
}

int main() {
    string plaintext = "0123456789ABCDEF";
    string key = "133457799BBCDFF1";
    
    cout << "DES加密演示程序（带详细密码学注释）" << endl;
    cout << "明文: " << plaintext << endl;
    cout << "密钥: " << key << endl << endl;
    
    string result = des_encrypt(plaintext, key);
    
    cout << "最终加密结果: " << result << endl << endl;
    cout << "本程序已在两个版本（Python和C++）中添加了详细的密码学注释，" << endl;
    cout << "包括每个置换表的作用、Feistel结构原理、S盒的重要性等。" << endl;
    cout << "适合学习DES内部工作机制使用。" << endl;
    
    return 0;
}
