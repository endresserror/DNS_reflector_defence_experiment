#include <iostream>
#include <vector>
#include <string>
#include <chrono>
#include <thread>
#include <random>
#include <unordered_map>
#include <fstream>
#include <algorithm>
#include <memory>
#include <atomic>
#include <mutex>
#include <queue>
#include <sstream>

struct DNSQuery {
    std::string source_ip;
    std::string domain;
    uint16_t query_type;
    size_t response_size;
    std::chrono::steady_clock::time_point timestamp;
    bool is_attack;
    
    DNSQuery(const std::string& ip, const std::string& d, uint16_t type, size_t size, bool attack = false)
        : source_ip(ip), domain(d), query_type(type), response_size(size),
          timestamp(std::chrono::steady_clock::now()), is_attack(attack) {}
};

struct Stats {
    std::atomic<uint64_t> total{0};
    std::atomic<uint64_t> blocked{0};
    std::atomic<uint64_t> allowed{0};
    std::atomic<uint64_t> bytes_in{0};
    std::atomic<uint64_t> bytes_out{0};
    std::atomic<uint64_t> spoofed_ips{0};
    std::atomic<uint64_t> high_amplification{0};
    std::atomic<uint64_t> false_positives{0};
    std::atomic<uint64_t> successful_attacks{0};
};

class RateLimiter {
private:
    std::unordered_map<std::string, std::queue<std::chrono::steady_clock::time_point>> requests;
    std::mutex mutex_;
    const size_t max_requests = 10;
    const std::chrono::seconds window{1};
    
public:
    bool allow(const std::string& ip) {
        std::lock_guard<std::mutex> lock(mutex_);
        auto now = std::chrono::steady_clock::now();
        auto& reqs = requests[ip];
        
        while (!reqs.empty() && (now - reqs.front()) > window) {
            reqs.pop();
        }
        
        if (reqs.size() >= max_requests) return false;
        
        reqs.push(now);
        return true;
    }
};

class DNSServer {
private:
    RateLimiter limiter;
    Stats stats;
    std::ofstream log;
    std::mutex log_mutex;
    
    // より精密だが完璧ではない偽装IP検出
    bool is_likely_spoofed(const std::string& ip) {
        // RFC1918 プライベートIP範囲
        if (ip.find("192.168.") == 0 || ip.find("10.") == 0 || 
            (ip.find("172.") == 0 && ip.length() > 4)) {
            std::string subnet = ip.substr(4, 2);
            int subnet_num = std::stoi(subnet);
            if (subnet_num >= 16 && subnet_num <= 31) return true;
        }
        
        // RFC5737 テスト用IP範囲
        if (ip.find("203.0.113.") == 0 || ip.find("192.0.2.") == 0 || 
            ip.find("198.51.100.") == 0) {
            return true;
        }
        
        // その他の明らかに不正なもの
        if (ip.find("127.") == 0 || ip.find("169.254.") == 0) return true;
        if (ip.find("224.") == 0 || ip.find("239.") == 0) return true;
        
        return false;
    }
    
    void log_event(const std::string& action, const DNSQuery& query, const std::string& reason = "") {
        std::lock_guard<std::mutex> lock(log_mutex);
        if (log.is_open()) {
            log << "[" << action << "] " << query.source_ip << " -> " << query.domain;
            if (query.query_type == 255) log << " (ANY)";
            else if (query.query_type == 16) log << " (TXT)";
            else if (query.query_type == 43) log << " (DS/DNSSEC)";
            
            if (!reason.empty()) log << " (" << reason << ")";
            if (action == "BLOCKED" && query.response_size > 1000) {
                log << " - Amplification: " << (query.response_size / 64) << "x";
            }
            
            // 攻撃の成功/失敗を記録
            if (query.is_attack) {
                log << " [ATTACK:" << (action == "ALLOWED" ? "SUCCESS" : "BLOCKED") << "]";
            }
            log << "\n";
            log.flush();
        }
    }
    
public:
    DNSServer() {
        log.open("dns_defense_log.txt");
    }
    
    ~DNSServer() {
        if (log.is_open()) log.close();
    }
    
    bool process(const DNSQuery& query) {
        stats.total++;
        stats.bytes_in += 64;
        
        bool blocked = false;
        std::string block_reason;
        
        // 1. IPスプーフィング検出（完璧ではない）
        if (is_likely_spoofed(query.source_ip)) {
            blocked = true;
            block_reason = "Likely spoofed IP";
            stats.spoofed_ips++;
        }
        
        // 2. レート制限チェック
        if (!blocked && !limiter.allow(query.source_ip)) {
            blocked = true;
            block_reason = "Rate limit exceeded";
        }
        
        // 3. DNS増幅攻撃検出（閾値ベースで回避可能）
        size_t amplification_ratio = query.response_size / 64;
        if (!blocked && amplification_ratio > 15) {  // 閾値を上げて回避しやすく
            blocked = true;
            block_reason = "High amplification - " + std::to_string(amplification_ratio) + "x";
            stats.high_amplification++;
        }
        
        // 4. クエリタイプチェック（より緩い条件）
        if (!blocked && 
            ((query.query_type == 255 && query.response_size > 3000) ||
             (query.query_type == 16 && query.response_size > 2000) ||
             (query.query_type == 43 && query.response_size > 2500))) {
            blocked = true;
            block_reason = "Suspicious query type";
            stats.high_amplification++;
        }
        
        if (blocked) {
            stats.blocked++;
            if (!query.is_attack) {
                stats.false_positives++;  // 正当なクエリを誤ってブロック
            }
            log_event("BLOCKED", query, block_reason);
            return false;
        } else {
            stats.allowed++;
            stats.bytes_out += query.response_size;
            if (query.is_attack) {
                stats.successful_attacks++;  // 攻撃が通過してしまった
            }
            log_event("ALLOWED", query);
            return true;
        }
    }
    
    void print_stats() const {
        std::cout << "=== Attack Defense Statistics ===" << std::endl;
        std::cout << "Total queries: " << stats.total.load() << std::endl;
        std::cout << "Blocked: " << stats.blocked.load() << " (" 
                  << (stats.total.load() > 0 ? (static_cast<double>(stats.blocked.load()) / stats.total.load() * 100) : 0) 
                  << "%)" << std::endl;
        std::cout << "Allowed: " << stats.allowed.load() << " ("
                  << (stats.total.load() > 0 ? (static_cast<double>(stats.allowed.load()) / stats.total.load() * 100) : 0)
                  << "%)" << std::endl;
        std::cout << "Successful attacks: " << stats.successful_attacks.load() << " (BYPASSED DEFENSE)" << std::endl;
        std::cout << "False positives: " << stats.false_positives.load() << " (legitimate blocked)" << std::endl;
        std::cout << "Spoofed IP blocks: " << stats.spoofed_ips.load() << std::endl;
        std::cout << "High amplification blocks: " << stats.high_amplification.load() << std::endl;
        
        if (stats.bytes_in.load() > 0) {
            double actual_amp = static_cast<double>(stats.bytes_out.load()) / stats.bytes_in.load();
            std::cout << "Achieved amplification: " << actual_amp << "x" << std::endl;
            
            if (stats.successful_attacks.load() > 0) {
                std::cout << "Defense bypassed by " << stats.successful_attacks.load() << " attacks" << std::endl;
            }
        }
        
        std::cout << "=================================" << std::endl;
    }
};

class AdvancedAttackSimulator {
public:
    std::random_device rd;
    std::mt19937 gen;
    
private:
    // 実際の公開IPを模倣した攻撃（検出困難）
    std::vector<std::string> legitimate_looking_ips = {
        // 実際の公開DNS/CDNプロバイダのIP範囲を模倣
        "8.8.8.100", "8.8.4.200",           // Google DNS風
        "1.1.1.50", "1.0.0.150",             // Cloudflare風
        "208.67.222.100", "208.67.220.150",  // OpenDNS風
        "77.88.8.100", "77.88.8.200",       // Yandex DNS風
        "149.112.112.50", "149.112.112.150", // Quad9風
        
        // 大手ISPのIP範囲を模倣
        "202.12.27.100", "202.12.27.150",   // NTT
        "210.173.160.50", "210.173.160.100", // IIJ
        "210.196.3.100", "210.196.3.200",   // KDDI
        
        // 海外の主要ISP風
        "71.6.216.100", "71.6.216.200",     // Comcast風
        "108.174.10.50", "108.174.10.150",  // AT&T風
    };
    
    // 攻撃回避用の標的ドメイン
    std::vector<std::string> evasive_targets = {
        ".", "isc.org", "google.com", "cloudflare.com",
        "example.org", "test.example.net"
    };
    
    // 正当に見せかける低増幅攻撃用
    std::vector<std::string> subtle_targets = {
        "example.com", "google.com", "yahoo.com", "microsoft.com"
    };
    
    std::vector<std::string> legitimate_resolvers = {
        "8.8.8.8", "1.1.1.1", "208.67.222.222", "9.9.9.9"
    };
    
    std::vector<std::string> legitimate_domains = {
        "example.com", "google.com", "github.com", "stackoverflow.com",
        "wikipedia.org", "mozilla.org", "apache.org", "python.org"
    };
    
    // 実際のIPアドレスを生成（より現実的な分散）
    std::string generate_realistic_public_ip() {
        std::uniform_int_distribution<> first_octet_dist(0, 100);
        int choice = first_octet_dist(gen);
        
        if (choice < 30) {
            // アジア太平洋地域のIP範囲を模倣
            std::uniform_int_distribution<> octet_dist(1, 254);
            return "202." + std::to_string(octet_dist(gen)) + "." + 
                   std::to_string(octet_dist(gen)) + "." + std::to_string(octet_dist(gen));
        } else if (choice < 60) {
            // 北米のIP範囲を模倣
            std::uniform_int_distribution<> octet_dist(1, 254);
            return "208." + std::to_string(octet_dist(gen)) + "." + 
                   std::to_string(octet_dist(gen)) + "." + std::to_string(octet_dist(gen));
        } else {
            // ヨーロッパのIP範囲を模倣
            std::uniform_int_distribution<> octet_dist(1, 254);
            return "185." + std::to_string(octet_dist(gen)) + "." + 
                   std::to_string(octet_dist(gen)) + "." + std::to_string(octet_dist(gen));
        }
    }
    
public:
    AdvancedAttackSimulator() : gen(rd()) {}
    
    // より高度な回避型攻撃
    std::vector<DNSQuery> generate_evasive_attack(size_t count) {
        std::vector<DNSQuery> queries;
        
        std::uniform_int_distribution<> evasion_strategy(0, 100);
        std::uniform_int_distribution<> target_dist(0, evasive_targets.size() - 1);
        
        for (size_t i = 0; i < count; ++i) {
            std::string source_ip;
            std::string target_domain = evasive_targets[target_dist(gen)];
            uint16_t query_type;
            size_t response_size;
            
            int strategy = evasion_strategy(gen);
            
            if (strategy < 40) {
                // 戦略1: 正当なIPを偽装（最も検出困難）
                std::uniform_int_distribution<> legit_dist(0, legitimate_looking_ips.size() - 1);
                source_ip = legitimate_looking_ips[legit_dist(gen)];
                query_type = 255;  // ANY
                response_size = 2500 + (gen() % 1500);  // 2.5-4KB
            } else if (strategy < 65) {
                // 戦略2: 閾値以下の増幅攻撃（検出回避）
                source_ip = generate_realistic_public_ip();
                query_type = 16;   // TXT
                response_size = 800 + (gen() % 600);   // 0.8-1.4KB (低増幅で回避)
            } else if (strategy < 80) {
                // 戦略3: 分散IP攻撃（レート制限回避）
                source_ip = generate_realistic_public_ip();
                query_type = 255;  // ANY
                response_size = 1500 + (gen() % 1000); // 1.5-2.5KB
            } else {
                // 戦略4: 正当なクエリに偽装
                source_ip = generate_realistic_public_ip();
                std::uniform_int_distribution<> subtle_dist(0, subtle_targets.size() - 1);
                target_domain = subtle_targets[subtle_dist(gen)];
                query_type = 1;    // A record (正当に見せかけ)
                response_size = 200 + (gen() % 300);  // でも実際は増幅
            }
            
            queries.emplace_back(source_ip, target_domain, query_type, response_size, true);
        }
        
        return queries;
    }
    
    // レート制限回避攻撃（大量分散IP）
    std::vector<DNSQuery> generate_distributed_evasion(size_t count, size_t num_sources) {
        std::vector<DNSQuery> queries;
        
        // 大量の異なるIPを生成
        std::vector<std::string> attack_sources;
        for (size_t i = 0; i < num_sources; ++i) {
            attack_sources.push_back(generate_realistic_public_ip());
        }
        
        std::uniform_int_distribution<> source_dist(0, attack_sources.size() - 1);
        std::uniform_int_distribution<> target_dist(0, evasive_targets.size() - 1);
        
        for (size_t i = 0; i < count; ++i) {
            std::string source_ip = attack_sources[source_dist(gen)];
            std::string target = evasive_targets[target_dist(gen)];
            
            // 閾値以下だが有効な増幅攻撃
            queries.emplace_back(source_ip, target, 255, 900 + (gen() % 400), true);  // 14x増幅以下
        }
        
        return queries;
    }
    
    // 正当なトラフィック生成（一部が誤検知される可能性）
    std::vector<DNSQuery> generate_legitimate_traffic(size_t count) {
        std::vector<DNSQuery> queries;
        std::uniform_int_distribution<> resolver_dist(0, legitimate_resolvers.size() - 1);
        std::uniform_int_distribution<> domain_dist(0, legitimate_domains.size() - 1);
        std::uniform_int_distribution<> query_variation(0, 100);
        
        for (size_t i = 0; i < count; ++i) {
            std::string resolver_ip = legitimate_resolvers[resolver_dist(gen)];
            std::string domain = legitimate_domains[domain_dist(gen)];
            
            int variation = query_variation(gen);
            uint16_t query_type;
            size_t response_size;
            
            if (variation < 70) {
                // 通常のAレコードクエリ
                query_type = 1;
                response_size = 64 + (gen() % 64);
            } else if (variation < 85) {
                // 正当なAAAAレコードクエリ
                query_type = 28;
                response_size = 76 + (gen() % 52);
            } else if (variation < 95) {
                // 正当なMXレコードクエリ
                query_type = 15;
                response_size = 128 + (gen() % 128);
            } else {
                // 正当だが大きなTXTクエリ（誤検知されやすい）
                query_type = 16;
                response_size = 800 + (gen() % 1200);  // 防御システムに誤検知される可能性
            }
            
            queries.emplace_back(resolver_ip, domain, query_type, response_size, false);
        }
        
        return queries;
    }
};

void run_realistic_adversarial_experiments() {
    std::cout << "Advanced DNS Amplification Attack vs Defense" << std::endl;
    std::cout << "Realistic Adversarial Security Experiment" << std::endl;
    std::cout << "=========================================" << std::endl;
    
    AdvancedAttackSimulator sim;
    
    // Test 1: 高度な回避型攻撃
    std::cout << "\n[Test 1] Advanced Evasive Attack" << std::endl;
    DNSServer server1;
    auto evasive_attacks = sim.generate_evasive_attack(3000);
    
    auto start = std::chrono::steady_clock::now();
    for (const auto& q : evasive_attacks) {
        server1.process(q);
    }
    auto end = std::chrono::steady_clock::now();
    
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
    std::cout << "Processing time: " << duration.count() << "ms" << std::endl;
    server1.print_stats();
    
    // Test 2: 現実的混合環境（誤検知含む）
    std::cout << "\n[Test 2] Realistic Mixed Environment" << std::endl;
    DNSServer server2;
    auto legit = sim.generate_legitimate_traffic(2000);
    auto mixed_attacks = sim.generate_evasive_attack(3000);
    
    std::vector<DNSQuery> mixed;
    mixed.insert(mixed.end(), legit.begin(), legit.end());
    mixed.insert(mixed.end(), mixed_attacks.begin(), mixed_attacks.end());
    std::shuffle(mixed.begin(), mixed.end(), sim.gen);
    
    start = std::chrono::steady_clock::now();
    for (const auto& q : mixed) {
        server2.process(q);
    }
    end = std::chrono::steady_clock::now();
    
    duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
    std::cout << "Processing time: " << duration.count() << "ms" << std::endl;
    server2.print_stats();
    
    // Test 3: 大規模分散回避攻撃
    std::cout << "\n[Test 3] Large-scale Distributed Evasion" << std::endl;
    DNSServer server3;
    auto distributed = sim.generate_distributed_evasion(8000, 1000);  // 1000の異なるIP
    
    start = std::chrono::steady_clock::now();
    for (const auto& q : distributed) {
        server3.process(q);
    }
    end = std::chrono::steady_clock::now();
    
    duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start);
    std::cout << "Processing time: " << duration.count() << "ms" << std::endl;
    server3.print_stats();
    
    // Test 4: 持続的低強度攻撃
    std::cout << "\n[Test 4] Persistent Low-intensity Attack" << std::endl;
    DNSServer server4;
    
    // 低い頻度で長時間攻撃を継続
    for (int wave = 0; wave < 20; ++wave) {
        auto wave_attacks = sim.generate_distributed_evasion(200, 50);
        for (const auto& q : wave_attacks) {
            server4.process(q);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    
    server4.print_stats();
}

int main() {
    std::cout << "Advanced DNS Defense Research - Adversarial Testing" << std::endl;
    std::cout << "Sophisticated Attack Patterns vs Multi-layer Defense" << std::endl;
    std::cout << "Educational and Research Use Only" << std::endl;
    std::cout << "===================================================" << std::endl;
    
    try {
        run_realistic_adversarial_experiments();
        std::cout << "\nAdversarial experiment completed." << std::endl;
        std::cout << "Attack success/failure analysis: dns_defense_log.txt" << std::endl;
        
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << std::endl;
        return 1;
    }
}