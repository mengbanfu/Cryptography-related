#include <iostream>
#include <vector>
#include <string>
#include <cctype>
#include <cstdint>

using namespace std;

// ================================================
// DES独立解密程序（教育演示版）
// 与加密版本结构相同，核心区别在于子密钥逆序使用
// ================================================

/*
 * DES解密原理：
 * DES是可逆的对称密码，解密过程与加密几乎完全相同。
 * 唯一区别是：使用子密钥的顺序相反（K16→K1）。
 * 本程序独立实现了解密流程，方便学习和验证。
 */

// ==================== DES标准表 ====================
const int IP[64] = {
    58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,
    62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
    57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,
    61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7
};

const int FP[64] = {
    40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,
    38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
    36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,
    34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25
};

const int E[48] = {
    32,1,2,3,4,5,4,5,6,7,8,9,
    8,9,10,11,12,13,12,13,14,15,16,17,
    16,17,18,19,20,21,20,21,22,23,24,25,
    24,25,26,27,28,29,28,29,30,31,32,1
};

const int P[32] = {
    16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,
    2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25
};

const int PC1[56] = {
    57,49,41,33,25,17,9,1,58,50,42,34,26,18,
    10,2,59,51,43,35,27,19,11,3,60,52,44,36,
    63,55,47,39,31,23,15,7,62,54,46,38,30,22,
    14,6,61,53,45,37,29,21,13,5,28,20,12,4
};

const int PC2[48] = {
    14,17,11,24,1,5,3,28,15,6,21,10,
    23,19,12,4,26,8,16,7,27,20,13,2,
    41,52,31,37,47,55,30,40,51,45,33,48,
    44,49,39,56,34,53,46,42,50,36,29,32
};

const int SHIFT[16] = {1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1};

const int SBOX[8][4][16] = {
    {{14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7},{0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8},
     {4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0},{15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13}},
    {{15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10},{3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5},
     {0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15},{13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9}},
    {{10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8},{13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1},
     {13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7},{1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12}},
    {{7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15},{13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9},
     {10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4},{3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14}},
    {{2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9},{14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6},
     {4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14},{11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3}},
    {{12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11},{10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8},
     {9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6},{4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13}},
    {{4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1},{13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6},
     {1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2},{6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12}},
    {{13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7},{1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2},
     {7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8},{2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11}}
};

vector<int> permute(const vector<int>& block, const int* table, int size) {
    vector<int> result(size);
    for (int i = 0; i < size; ++i) {
        result[i] = block[table[i] - 1];
    }
    return result;
}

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

vector<vector<int>> generate_subkeys(const string& key_hex) {
    vector<int> key_bin;
    for (char c : key_hex) {
        int val = (c >= '0' && c <= '9') ? (c - '0') : (toupper(c) - 'A' + 10);
        for (int i = 3; i >= 0; --i) {
            key_bin.push_back((val >> i) & 1);
        }
    }
    while (key_bin.size() < 64) key_bin.push_back(0);
    if (key_bin.size() > 64) key_bin.resize(64);
    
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

vector<int> sbox_substitute(const vector<int>& expanded, const vector<int>& subkey) {
    vector<int> xored(48);
    for (int i = 0; i < 48; ++i) {
        xored[i] = expanded[i] ^ subkey[i];
    }
    vector<int> result;
    result.reserve(32);
    for (int i = 0; i < 8; ++i) {
        int row = (xored[i*6] << 1) | xored[i*6 + 5];
        int col = (xored[i*6 + 1] << 3) | (xored[i*6 + 2] << 2) | 
                  (xored[i*6 + 3] << 1) | xored[i*6 + 4];
        int val = SBOX[i][row][col];
        for (int j = 3; j >= 0; --j) {
            result.push_back((val >> j) & 1);
        }
    }
    return result;
}

void feistel_round(vector<int>& left, vector<int>& right, const vector<int>& subkey) {
    auto expanded = permute(right, E, 48);
    auto substituted = sbox_substitute(expanded, subkey);
    auto permuted = permute(substituted, P, 32);
    vector<int> new_right(32);
    for (int i = 0; i < 32; ++i) {
        new_right[i] = left[i] ^ permuted[i];
    }
    left = right;
    right = new_right;
}

string des_decrypt(const string& ciphertext_hex, const string& key_hex) {
    cout << "=== DES解密过程演示 (C++独立版) ===" << endl;
    cout << "密文 (hex): " << ciphertext_hex << endl;
    cout << "密钥 (hex): " << key_hex << endl << endl;
    
    vector<int> ciphertext_bin;
    for (char c : ciphertext_hex) {
        int val = (c >= '0' && c <= '9') ? (c - '0') : (toupper(c) - 'A' + 10);
        for (int i = 3; i >= 0; --i) {
            ciphertext_bin.push_back((val >> i) & 1);
        }
    }
    while (ciphertext_bin.size() < 64) ciphertext_bin.push_back(0);
    if (ciphertext_bin.size() > 64) ciphertext_bin.resize(64);
    
    auto subkeys = generate_subkeys(key_hex);
    // 关键区别：解密时子密钥逆序使用
    reverse(subkeys.begin(), subkeys.end());
    
    cout << "已生成16个子密钥（已逆序用于解密）" << endl;
    
    vector<int> permuted(64);
    for (int i = 0; i < 64; ++i) {
        permuted[i] = ciphertext_bin[IP[i] - 1];
    }
    cout << "完成初始置换 (IP)" << endl;
    
    vector<int> left(permuted.begin(), permuted.begin() + 32);
    vector<int> right(permuted.begin() + 32, permuted.end());
    
    cout << "开始16轮Feistel循环（逆序子密钥）..." << endl;
    for (int round = 0; round < 16; ++round) {
        feistel_round(left, right, subkeys[round]);
        if (round % 4 == 3) {
            cout << "  → 完成第 " << (round + 1) << " 轮" << endl;
        }
    }
    
    vector<int> combined;
    combined.reserve(64);
    combined.insert(combined.end(), right.begin(), right.end());
    combined.insert(combined.end(), left.begin(), left.end());
    
    vector<int> plaintext_bin(64);
    for (int i = 0; i < 64; ++i) {
        plaintext_bin[i] = combined[FP[i] - 1];
    }
    
    string plaintext_hex;
    for (int i = 0; i < 64; i += 4) {
        int val = 0;
        for (int j = 0; j < 4; ++j) {
            val = (val << 1) | plaintext_bin[i + j];
        }
        plaintext_hex += (val < 10 ? '0' + val : 'A' + (val - 10));
    }
    
    cout << "完成最终置换 (FP)" << endl;
    cout << "明文 (hex): " << plaintext_hex << endl;
    cout << "=== DES解密过程结束 ===" << endl;
    return plaintext_hex;
}

int main() {
    string ciphertext = "85E813540F0AB405";
    string key = "133457799BBCDFF1";
    
    cout << "DES独立解密演示程序" << endl;
    cout << "密文: " << ciphertext << endl;
    cout << "密钥: " << key << endl << endl;
    
    string result = des_decrypt(ciphertext, key);
    
    cout << "\n最终解密结果: " << result << endl;
    cout << "预期原始明文: 0123456789ABCDEF" << endl;
    cout << "\n说明：" << endl;
    cout << "1. DES解密与加密过程高度对称" << endl;
    cout << "2. 唯一区别是子密钥的使用顺序相反（从第16轮到第1轮）" << endl;
    cout << "3. 本程序为完全独立的解密实现，未依赖加密代码" << endl;
    cout << "4. 使用了 using namespace std;" << endl;
    
    return 0;
}
