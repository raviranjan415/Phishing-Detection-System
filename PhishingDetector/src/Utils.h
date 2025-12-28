#ifndef UTILS_H
#define UTILS_H

#include <string>
#include <vector>
#include <ctime>
#include <sstream>
#include <iomanip>

namespace PhishingDetector {

enum class RiskLevel {
    LEGITIMATE,
    SUSPICIOUS,
    PHISHING
};

struct AnalysisResult {
    std::string input;
    int riskScore; // 0 to 100
    RiskLevel level;
    std::vector<std::string> indicators;
    std::string timestamp;

    std::string getRiskLevelString() const {
        switch (level) {
            case RiskLevel::LEGITIMATE: return "Legitimate";
            case RiskLevel::SUSPICIOUS: return "Suspicious";
            case RiskLevel::PHISHING: return "Phishing";
            default: return "Unknown";
        }
    }

    static std::string getCurrentTimestamp() {
        auto t = std::time(nullptr);
        auto tm = *std::localtime(&t);
        std::ostringstream oss;
        oss << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
        return oss.str();
    }
};

} // namespace PhishingDetector

#endif // UTILS_H
