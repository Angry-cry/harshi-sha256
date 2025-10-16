#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <vector>
#include <cstdint>
using namespace std;

inline uint32_t rrot(uint32_t v, uint32_t n){ return (v >> n) | (v << (32 - n)); }
inline uint32_t choose_bit(uint32_t x, uint32_t y, uint32_t z){ return (x & y) ^ (~x & z); }
inline uint32_t majority_bit(uint32_t x, uint32_t y, uint32_t z){ return (x & y) ^ (x & z) ^ (y & z); }
inline uint32_t big_s0(uint32_t x){ return rrot(x,2) ^ rrot(x,13) ^ rrot(x,22); }
inline uint32_t big_s1(uint32_t x){ return rrot(x,6) ^ rrot(x,11) ^ rrot(x,25); }
inline uint32_t small_s0(uint32_t x){ return rrot(x,7) ^ rrot(x,18) ^ (x >> 3); }
inline uint32_t small_s1(uint32_t x){ return rrot(x,17) ^ rrot(x,19) ^ (x >> 10); }

const uint32_t round_keys[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

vector<uint8_t> build_padding(const string& s){
    uint64_t bit_len = static_cast<uint64_t>(s.size()) * 8ULL;
    vector<uint8_t> out(s.begin(), s.end());
    out.push_back(0x80);

    do{
        if((out.size() % 64) == 56) break;
        out.push_back(0x00);
    }while(true);

    int i = 7;
    do{
        out.push_back(static_cast<uint8_t>((bit_len >> (i*8)) & 0xFF));
        --i;
    }while(i >= 0);

    return out;
}

void crunch_block(const vector<uint8_t>& input_block, uint32_t compression_state[8]){
    uint32_t working_words[64];
    int i = 0;

    do{
        size_t j = static_cast<size_t>(i) * 4;
        working_words[i] =
            (static_cast<uint32_t>(input_block[j])   << 24) |
            (static_cast<uint32_t>(input_block[j+1]) << 16) |
            (static_cast<uint32_t>(input_block[j+2]) << 8)  |
            (static_cast<uint32_t>(input_block[j+3]));
        ++i;
    }while(i < 16);

    do{
        working_words[i] = small_s1(working_words[i-2]) + working_words[i-7] + small_s0(working_words[i-15]) + working_words[i-16];
        ++i;
    }while(i < 64);

    uint32_t stage_one   = compression_state[0];
    uint32_t stage_two   = compression_state[1];
    uint32_t stage_three = compression_state[2];
    uint32_t stage_four  = compression_state[3];
    uint32_t stage_five  = compression_state[4];
    uint32_t stage_six   = compression_state[5];
    uint32_t stage_seven = compression_state[6];
    uint32_t stage_eight = compression_state[7];

    i = 0;
    do{
        uint32_t mix_primary   = stage_eight + big_s1(stage_five) + choose_bit(stage_five, stage_six, stage_seven) + round_keys[i] + working_words[i];
        uint32_t mix_secondary = big_s0(stage_one) + majority_bit(stage_one, stage_two, stage_three);

        stage_eight = stage_seven;
        stage_seven = stage_six;
        stage_six   = stage_five;
        stage_five  = stage_four + mix_primary;
        stage_four  = stage_three;
        stage_three = stage_two;
        stage_two   = stage_one;
        stage_one   = mix_primary + mix_secondary;

        ++i;
    }while(i < 64);

    compression_state[0] += stage_one;
    compression_state[1] += stage_two;
    compression_state[2] += stage_three;
    compression_state[3] += stage_four;
    compression_state[4] += stage_five;
    compression_state[5] += stage_six;
    compression_state[6] += stage_seven;
    compression_state[7] += stage_eight;
}

string sha256_text(const string& src){
    uint32_t compression_state[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };

    vector<uint8_t> padded = build_padding(src);

    size_t idx = 0;
    do{
        vector<uint8_t> input_block(padded.begin()+idx, padded.begin()+idx+64);
        crunch_block(input_block, compression_state);
        idx += 64;
    }while(idx < padded.size());

    stringstream hash_output;
    int k = 0;
    do{
        hash_output << hex << nouppercase << setw(8) << setfill('0') << compression_state[k];
        ++k;
    }while(k < 8);

    return hash_output.str();
}

string read_file_all(const string& path){
    ifstream f(path, ios::in | ios::binary);
    if(!f.is_open()){
        cerr << "could not open: " << path << endl;
        exit(EXIT_FAILURE);
    }
    stringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

int main(){
    string file_name = "harshiproj.txt";
    string data = read_file_all(file_name);
    string result = sha256_text(data);
    cout << "hash256: " << result << endl;
    return 0;
}
